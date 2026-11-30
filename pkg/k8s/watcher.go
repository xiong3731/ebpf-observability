// Package k8s 负责从 Kubernetes 同步元数据，事件热路径不调用 API。
package k8s

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"sort"
	"sync"
	"time"

	identitycache "ebpf-observability/pkg/cache" // 导入别名：我们自己的身份索引。

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	appslisters "k8s.io/client-go/listers/apps/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/rest"
	toolscache "k8s.io/client-go/tools/cache" // client-go 的 informer 工具，与身份索引区分。
	"k8s.io/client-go/tools/clientcmd"
)

// NewClient 在 Pod 内使用 ServiceAccount；本机调试遵循 KUBECONFIG / ~/.kube/config。
func NewClient() (kubernetes.Interface, error) {
	// Pod 内读取 ServiceAccount token、CA 和 API Server 地址。
	cfg, err := rest.InClusterConfig()
	if errors.Is(err, rest.ErrNotInCluster) {
		// 本机调试：按默认规则加载 kubeconfig；空 Overrides 表示不覆盖配置。
		loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
		overrides := &clientcmd.ConfigOverrides{}
		kubeconfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, overrides)
		cfg, err = kubeconfig.ClientConfig()
	}
	if err != nil {
		return nil, fmt.Errorf("加载 Kubernetes 配置: %w", err)
	}
	return kubernetes.NewForConfig(cfg) // 创建客户端；后面的 List/Watch 才真正发请求。
}

// Watcher：API List/Watch → informer 本地缓存 → 身份索引。
type Watcher struct {
	nodeName string                          // Kubernetes 节点名，用于筛选本节点 Pod。
	nodeIP   netip.Addr                      // 本节点 IP，用于归类为 node 身份。
	index    *identitycache.Index            // 事件富化线程最终查询的 IP → 身份索引。
	local    informers.SharedInformerFactory // 管理本节点 Pod informer。
	global   informers.SharedInformerFactory // 管理全局 Namespace 和 owner informer。
	// Lister 只查 informer 的本地缓存，不会逐次请求 API Server。
	pods   corelisters.PodLister
	ns     corelisters.NamespaceLister
	rs     appslisters.ReplicaSetLister
	deploy appslisters.DeploymentLister
	sts    appslisters.StatefulSetLister
	ds     appslisters.DaemonSetLister
	synced []toolscache.InformerSynced // 保存各 informer 的“初始缓存是否就绪”检查函数。
	dirty  chan struct{}               // 只通知需要刷新，不携带具体对象。
	cancel context.CancelFunc          // 通知 informer 和刷新 goroutine 退出。
	wg     sync.WaitGroup              // 等待刷新 goroutine 结束。
}

// NewWatcher 只构造对象、注册回调；Start 才启动后台同步。
func NewWatcher(client kubernetes.Interface, nodeName, nodeIP string, index *identitycache.Index) (*Watcher, error) {
	if nodeName == "" {
		return nil, fmt.Errorf("NODE_NAME 不能为空，必须是 Kubernetes 节点名")
	}
	var ip netip.Addr
	var err error
	if nodeIP != "" {
		// 把字符串变成可比较、可作为 map key 的 IP 类型；不做网络请求。
		ip, err = netip.ParseAddr(nodeIP)
		if err != nil {
			return nil, fmt.Errorf("NODE_IP 无效: %w", err)
		}
	}
	w := &Watcher{
		nodeName: nodeName,
		nodeIP:   ip,
		index:    index,
		dirty:    make(chan struct{}, 1),
	}

	// API Server 按节点筛选 Pod。client-go 发起 List/Watch 前调用此函数。
	nodeSelector := fields.OneTermEqualSelector("spec.nodeName", nodeName).String()
	filterPodsByNode := func(options *metav1.ListOptions) {
		options.FieldSelector = nodeSelector
	}
	podFilterOption := informers.WithTweakListOptions(filterPodsByNode)
	// 定期 resync 关闭，正常的 List/Watch 和重连照常运行。
	const resyncPeriod = 0
	w.local = informers.NewSharedInformerFactoryWithOptions(client, resyncPeriod, podFilterOption)
	// 这组不加节点过滤：Deployment、RS 等资源没有 spec.nodeName 字段。
	w.global = informers.NewSharedInformerFactory(client, resyncPeriod)
	// 按 API 组和版本选资源；这里是在准备 informer，不是在获取 Pod 列表。
	pods := w.local.Core().V1().Pods()
	namespaces := w.global.Core().V1().Namespaces()
	apps := w.global.Apps().V1()
	replicaSets := apps.ReplicaSets()
	deployments := apps.Deployments()
	statefulSets := apps.StatefulSets()
	daemonSets := apps.DaemonSets()
	// 保存本地缓存的查询入口，供 reconcile / workload 使用。
	w.pods = pods.Lister()
	w.ns = namespaces.Lister()
	w.rs = replicaSets.Lister()
	w.deploy = deployments.Lister()
	w.sts = statefulSets.Lister()
	w.ds = daemonSets.Lister()

	// 回调只标记“需要刷新”，不会并发修改身份索引。
	requestRefresh := func() {
		select {
		case w.dirty <- struct{}{}: // 空结构体只作为一个“需要刷新”的标记。
		default: // 容量 1，合并连续的变更通知。
		}
	}
	// 不用回调参数中的对象：稍后统一读取缓存的最新状态，而非逐条回放变更。
	// any 表示任意类型；UpdateFunc 的两个参数分别是更新前、更新后的对象。
	handler := toolscache.ResourceEventHandlerFuncs{
		AddFunc: func(_ any) {
			requestRefresh()
		},
		UpdateFunc: func(_, _ any) {
			requestRefresh()
		},
		DeleteFunc: func(_ any) {
			requestRefresh()
		},
	}
	resourceInformers := []toolscache.SharedIndexInformer{
		pods.Informer(),
		namespaces.Informer(),
		replicaSets.Informer(),
		deployments.Informer(),
		statefulSets.Informer(),
		daemonSets.Informer(),
	}
	for _, informer := range resourceInformers {
		// 在启动前注册，初始 List 得到的对象也会触发 Add 回调。
		if _, err := informer.AddEventHandler(handler); err != nil {
			return nil, fmt.Errorf("注册 informer handler: %w", err)
		}
		// 没有 ()：保存方法供之后调用，而不是现在检查同步结果。
		w.synced = append(w.synced, informer.HasSynced)
	}
	return w, nil
}

// Start 等初始缓存同步和首份索引就绪后才返回；必须在挂载 BPF 前调用。
// 一个 Watcher 只启动一次，调用方通过 Close 等待后台任务退出。
func (w *Watcher) Start(ctx context.Context) error {
	// 子 context：既响应 agent 的退出，也允许 Watcher 自己 Close。
	watchCtx, cancelWatch := context.WithCancel(ctx)
	w.cancel = cancelWatch
	stopWatching := watchCtx.Done()
	// 启动已注册的 informer，持续 List/Watch 并维护各自的本地缓存。
	w.local.Start(stopWatching)
	w.global.Start(stopWatching)
	// 60 秒只限制初始同步的等待时间，不是运行 60 秒就关闭 informer。
	syncCtx, cancelSync := context.WithTimeout(watchCtx, 60*time.Second)
	defer cancelSync()
	// ... 将检查函数切片展开为参数；所有初始缓存就绪后才往下执行。
	cacheReady := toolscache.WaitForCacheSync(syncCtx.Done(), w.synced...)
	if !cacheReady {
		w.Close()
		return fmt.Errorf("informer 初始同步失败（检查 API 连通性和 RBAC）: %w", syncCtx.Err())
	}
	// 首次构建身份索引，保证 Start 返回时可直接查询。
	if err := w.reconcile(); err != nil {
		w.Close()
		return err
	}
	w.wg.Add(1)
	go w.refreshIndexOnChange(watchCtx)
	slog.Info("Kubernetes 元数据已就绪", "node", w.nodeName, "pod_scope", "本节点")
	return nil
}

// 由一个 goroutine 串行刷新索引。刷新期间的新变化可以留下下一个标记。
func (w *Watcher) refreshIndexOnChange(ctx context.Context) {
	defer w.wg.Done()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.dirty:
			if err := w.reconcile(); err != nil {
				slog.Error("身份索引刷新失败，保留上次快照", "err", err)
			}
		}
	}
}

func (w *Watcher) Close() {
	if w.cancel == nil {
		return
	}
	w.cancel()         // 先关闭 stop channel，让后台任务有条件退出。
	w.local.Shutdown() // 等待 factory 管理的 informer 停止。
	w.global.Shutdown()
	w.wg.Wait() // 最后等自己的刷新 worker 停止。
}

// reconcile 从最新缓存重建整份快照；这是元数据变更路径，不是逐包路径。
func (w *Watcher) reconcile() error {
	// Everything 表示不按 label 过滤；缓存本身已经只包含本节点 Pod。
	pods, err := w.pods.List(labels.Everything())
	if err != nil {
		return fmt.Errorf("读取 Pod 本地缓存: %w", err)
	}
	// informer 列表顺序不确定；IP 短暂重复时让创建时间较新的 Pod 优先。
	sort.Slice(pods, func(i, j int) bool {
		if pods[i].CreationTimestamp.Equal(&pods[j].CreationTimestamp) {
			return string(pods[i].UID) < string(pods[j].UID)
		}
		return pods[i].CreationTimestamp.Before(&pods[j].CreationTimestamp)
	})
	entries := make([]identitycache.Entry, 0, len(pods)+1)
	for _, pod := range pods {
		// hostNetwork 与节点共用 IP，不能把节点流量误归给某个 Pod。
		// 已结束的 Pod 不再占用 IP 身份；删除中的运行态 Pod 暂时保留。
		if pod.Spec.NodeName != w.nodeName || pod.Spec.HostNetwork {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		// PodIPs 支持双栈。旧对象可能只提供 PodIP。
		podIPs := pod.Status.PodIPs
		if len(podIPs) == 0 {
			podIPs = []corev1.PodIP{{IP: pod.Status.PodIP}}
		}
		var ips []netip.Addr
		for _, podIP := range podIPs {
			ip, err := netip.ParseAddr(podIP.IP)
			if err != nil {
				continue
			}
			// Unmap 统一 IPv4 的两种表示，以便排除节点 IP。
			if ip.Unmap() == w.nodeIP.Unmap() {
				continue
			}
			ips = append(ips, ip)
		}
		if len(ips) == 0 {
			// 尚未分配 IP 的 Pod 还不能参与 IP 查询。
			continue
		}
		kind, name := w.workload(pod)
		// Clone 复制 labels map，不把 informer 共享对象的可变 map 直接交给读者。
		id := identitycache.Identity{
			UID:          string(pod.UID),
			Namespace:    pod.Namespace,
			Pod:          pod.Name,
			WorkloadKind: kind,
			WorkloadName: name,
			Labels:       maps.Clone(pod.Labels),
		}
		if namespace, err := w.ns.Get(pod.Namespace); err == nil {
			id.NamespaceLabels = maps.Clone(namespace.Labels)
		}
		entries = append(entries, identitycache.Entry{IPs: ips, Identity: id})
	}
	if w.nodeIP.IsValid() {
		// 节点 IP 单独归为 node；不尝试区分共用该 IP 的 hostNetwork Pod。
		nodeIdentity := identitycache.Identity{
			UID:  "node/" + w.nodeName,
			Node: w.nodeName,
		}
		entries = append(entries, identitycache.Entry{
			IPs:      []netip.Addr{w.nodeIP},
			Identity: nodeIdentity,
		})
	}
	ipCount := w.index.Replace(entries) // 整份替换，也会移除已删除 Pod 的旧 IP。
	slog.Info("身份索引已刷新", "node", w.nodeName, "ip_count", ipCount)
	return nil
}

// owner 必须是 controller 引用，并与本地对象的 UID 匹配。
// 任何中间对象缺失或同名重建，都退化成 Pod 身份，保留这条流量。
func (w *Watcher) workload(pod *corev1.Pod) (string, string) {
	fallbackKind, fallbackName := "Pod", pod.Name
	owner := metav1.GetControllerOf(pod) // 只取 controller=true 的直接 owner。
	if owner == nil || owner.UID == "" || owner.APIVersion != "apps/v1" {
		return fallbackKind, fallbackName
	}
	switch owner.Kind {
	case "ReplicaSet":
		// Deployment 管理 Pod 通常隔着一层 ReplicaSet，需要查两跳。
		rs, err := w.rs.ReplicaSets(pod.Namespace).Get(owner.Name)
		if err != nil || rs.UID != owner.UID { // 同名重建对象的 UID 不同，不能误认。
			break
		}
		parent := metav1.GetControllerOf(rs)
		if parent == nil || parent.Kind != "Deployment" || parent.APIVersion != "apps/v1" || parent.UID == "" {
			break
		}
		deployment, err := w.deploy.Deployments(pod.Namespace).Get(parent.Name)
		if err == nil && deployment.UID == parent.UID {
			return "Deployment", deployment.Name
		}
	case "StatefulSet":
		// StatefulSet / DaemonSet 是 Pod 的直接 owner，查一跳即可。
		sts, err := w.sts.StatefulSets(pod.Namespace).Get(owner.Name)
		if err == nil && sts.UID == owner.UID {
			return "StatefulSet", sts.Name
		}
	case "DaemonSet":
		ds, err := w.ds.DaemonSets(pod.Namespace).Get(owner.Name)
		if err == nil && ds.UID == owner.UID {
			return "DaemonSet", ds.Name
		}
	}
	return fallbackKind, fallbackName
}
