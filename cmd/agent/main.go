//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -type packet_event -type observation_point bpf ../../bpf/flow.bpf.c

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	identitycache "ebpf-observability/pkg/cache"
	"ebpf-observability/pkg/fallback"
	"ebpf-observability/pkg/k8s"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/vishvananda/netlink"
)

const (
	// pollInterval 是接口全量 dump 的周期。调试时可临时改成 5 * time.Second。
	pollInterval = 30 * time.Second
	// probeIP 只用于让内核回答"默认路由走哪块网卡"，不会真的发包。
	probeIP = "8.8.8.8"
)

// linkClass 是接口在 Layer 0 里的角色。
type linkClass string

const (
	classPod       linkClass = "POD"
	classNode      linkClass = "NODE"
	classSkipSlave linkClass = "SKIP(slave)"
	classSkipLoop  linkClass = "SKIP(loopback)"
	classSkipOther linkClass = "SKIP(other)"
)

// endpointKey 是内核视角的接口身份（retina types_linux.go:163）。
// 不用 ifindex：netnsid 会被内核回收复用，三元组能区分重建的接口。
type endpointKey struct {
	name  string
	mac   string
	netns int
}

func keyOf(a *netlink.LinkAttrs) endpointKey {
	return endpointKey{name: a.Name, mac: a.HardwareAddr.String(), netns: a.NetNsID}
}

func (k endpointKey) logArgs() []any {
	return []any{"iface", k.name, "mac", k.mac, "netnsid", k.netns}
}

type attachment struct {
	ingress link.Link
	egress  link.Link
}

type attacher struct {
	mu   sync.Mutex
	have map[endpointKey]*attachment
}

func newAttacher() *attacher {
	return &attacher{have: make(map[endpointKey]*attachment)}
}

// attachLocked 幂等挂载 ingress + egress。调用者必须持有 at.mu。
func (at *attacher) attachLocked(l netlink.Link, class linkClass, objs *bpfObjects) error {
	a := l.Attrs()
	k := keyOf(a)
	if _, ok := at.have[k]; ok {
		return nil
	}

	// 同一个 ingress hook，在 Pod 口和节点口代表不同的观测位置。
	var ingressProgram, egressProgram *ebpf.Program
	switch class {
	case classPod:
		ingressProgram = objs.EndpointIngress
		egressProgram = objs.EndpointEgress
	case classNode:
		ingressProgram = objs.HostIngress
		egressProgram = objs.HostEgress
	default:
		return fmt.Errorf("不支持的接口分类: %s", class)
	}

	ingress, err := link.AttachTCX(link.TCXOptions{
		Interface: a.Index,
		Program:   ingressProgram,
		Attach:    ebpf.AttachTCXIngress,
		Anchor:    link.Head(), // 先于策略程序执行，被丢弃的包也能看到
	})
	if err != nil {
		return fmt.Errorf("attach ingress: %w", err)
	}

	egress, err := link.AttachTCX(link.TCXOptions{
		Interface: a.Index,
		Program:   egressProgram,
		Attach:    ebpf.AttachTCXEgress,
		Anchor:    link.Head(),
	})
	if err != nil {
		_ = ingress.Close()
		return fmt.Errorf("attach egress: %w", err)
	}

	at.have[k] = &attachment{ingress: ingress, egress: egress}
	return nil
}

// detachLocked 幂等卸载。先删表项再 Close；Close 失败只记日志，
// 否则"接口已被内核回收"这类正常情况会让 key 永远卡在 have 里。
func (at *attacher) detachLocked(k endpointKey) {
	am, ok := at.have[k]
	if !ok {
		return
	}
	delete(at.have, k)

	if err := am.ingress.Close(); err != nil {
		slog.Warn("关闭 ingress link 失败", append(k.logArgs(), "err", err)...)
	}
	if err := am.egress.Close(); err != nil {
		slog.Warn("关闭 egress link 失败", append(k.logArgs(), "err", err)...)
	}
}

func (at *attacher) closeAll() {
	at.mu.Lock()
	defer at.mu.Unlock()
	for k := range at.have {
		at.detachLocked(k)
	}
}

// sync 执行一轮 dump → 分类 → diff → attach/detach。
func (at *attacher) sync(links []netlink.Link, nodeIface string, objs *bpfObjects) {
	at.mu.Lock()
	defer at.mu.Unlock()

	type target struct {
		link  netlink.Link
		class linkClass
	}
	want := make(map[endpointKey]target)
	for _, l := range links {
		if c := classify(l, nodeIface); c == classPod || c == classNode {
			want[keyOf(l.Attrs())] = target{link: l, class: c}
		}
	}

	for k, t := range want {
		if _, ok := at.have[k]; ok {
			continue
		}
		if err := at.attachLocked(t.link, t.class, objs); err != nil {
			// 不记入 have，下一轮自然重试
			slog.Error("挂载失败", append(k.logArgs(), "class", t.class, "err", err)...)
			continue
		}
		slog.Info("endpoint created",
			append(k.logArgs(), "class", t.class, "ifindex", t.link.Attrs().Index)...)
	}

	for k := range at.have {
		if _, ok := want[k]; ok {
			continue
		}
		at.detachLocked(k)
		slog.Info("endpoint deleted", k.logArgs()...)
	}
}

func run() error {
	// informer 等后台任务，它们也需要知道什么时候退出
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// 初始元数据同步完成后才开始采集，避免启动时全是 unknown。
	client, err := k8s.NewClient()
	if err != nil {
		return err
	}
	index := identitycache.New()
	// Downward API 注入 NODE_NAME / NODE_IP；Watcher 负责填表，富化线程负责查表。
	nodeName := os.Getenv("NODE_NAME")
	nodeIP := os.Getenv("NODE_IP")
	metadata, err := k8s.NewWatcher(client, nodeName, nodeIP, index)
	if err != nil {
		return err
	}
	if err := metadata.Start(ctx); err != nil { // 等初始缓存和首份身份索引就绪。
		return err
	}
	defer metadata.Close()

	// 首次加载规则，之后主循环定期检查 ConfigMap 挂载的文件。
	fallbackPath := os.Getenv("FALLBACK_CONFIG")
	fallbackFile := fallback.NewFile(fallbackPath)
	reloadFallbackRules(fallbackFile)

	objs := &bpfObjects{}
	if err := loadBpfObjects(objs, nil); err != nil {
		return fmt.Errorf("加载 BPF: %w", err)
	}
	defer objs.Close()
	slog.Info("BPF 程序已加载")

	at := newAttacher()
	defer at.closeAll()

	// 只算一次：某轮 RouteGet 临时失败不应该导致节点口被卸载
	nodeIface, err := defaultOutgoingIface()
	if err != nil {
		slog.Warn("未找到默认出接口，只观测 Pod 流量", "err", err)
	} else {
		slog.Info("默认出接口", "iface", nodeIface)
	}

	links, err := netlink.LinkList()
	if err != nil {
		return fmt.Errorf("LinkList: %w", err)
	}
	logInventory(links, nodeIface)

	// 先打开 reader，再挂载程序，避免启动期间无人读取。
	reader, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		return fmt.Errorf("打开 ringbuf: %w", err)
	}
	readerErr := make(chan error, 1)
	// 用户态队列：ringbuf 读取线程只解码和入队，慢日志交给另一个 goroutine。
	eventQueue := make(chan bpfPacketEvent, 1024)
	var enrichDrops atomic.Uint64 // 用户态队列满的次数，区别于内核 event_drops。
	// 子 context 方便读取报错时也能单独停止富化任务。
	enrichCtx, cancelEnricher := context.WithCancel(ctx)
	var enrichWG sync.WaitGroup
	enrichWG.Add(1)
	go func() {
		defer enrichWG.Done()
		logEvents(enrichCtx, eventQueue, index, fallbackFile)
	}()
	var readerWG sync.WaitGroup
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		err := readEvents(reader, eventQueue, &enrichDrops)
		readerErr <- err
	}()
	defer func() {
		// 先停止产生事件，再 Close 唤醒阻塞读取，等待 goroutine 退出。
		at.closeAll()
		if err := reader.Close(); err != nil {
			slog.Warn("关闭 ringbuf 失败", "err", err)
		}
		readerWG.Wait()
		cancelEnricher() // 读取已停止，再通知富化任务退出；剩余队列不保证清空。
		enrichWG.Wait()
	}()
	slog.Info("ringbuf 已就绪", "mode", "逐包教学模式", "capacity_bytes", reader.BufferSize())
	at.sync(links, nodeIface, objs)

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	statsTicker := time.NewTicker(5 * time.Second)
	defer statsTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("收到退出信号，开始卸载")
			return nil
		case err := <-readerErr:
			if err != nil {
				return err
			}
			return fmt.Errorf("ringbuf 读取意外结束")
		case <-statsTicker.C:
			reloadFallbackRules(fallbackFile)
			logEventDrops(objs.EventDrops)
			slog.Info("富化队列状态", "queued", len(eventQueue), "capacity", cap(eventQueue),
				"enrich_dropped_total", enrichDrops.Load())
		case <-ticker.C:
			links, err := netlink.LinkList()
			if err != nil {
				slog.Error("LinkList 失败，下一轮重试", "err", err)
				continue
			}
			at.sync(links, nodeIface, objs)
		}
	}
}

func reloadFallbackRules(file *fallback.File) {
	changed, err := file.Reload()
	if err != nil {
		slog.Warn("兜底规则加载失败，保留上次有效配置", "err", err)
		return
	}
	if changed {
		slog.Info("兜底规则已加载")
	}
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))
	if err := run(); err != nil {
		slog.Error("agent 退出", "err", err)
		os.Exit(1)
	}
}

func logInventory(links []netlink.Link, nodeIface string) {
	counts := make(map[linkClass]int)
	for _, l := range links {
		a := l.Attrs()
		c := classify(l, nodeIface)
		counts[c]++
		slog.Info("link",
			"ifindex", a.Index,
			"name", a.Name,
			"type", l.Type(),
			"mac", a.HardwareAddr.String(),
			"netnsid", a.NetNsID,
			"parent", a.ParentIndex,
			"master", a.MasterIndex,
			"class", c,
		)
	}
	slog.Info("接口清点",
		"pod", counts[classPod],
		"node", counts[classNode],
		"skip", counts[classSkipSlave]+counts[classSkipLoop]+counts[classSkipOther],
	)
}

func classify(l netlink.Link, nodeIface string) linkClass {
	a := l.Attrs()
	switch {
	case l.Type() == "veth":
		return classPod
	case a.MasterIndex != 0:
		return classSkipSlave
	case a.Flags&net.FlagLoopback != 0:
		return classSkipLoop
	case a.Name == nodeIface:
		return classNode
	default:
		return classSkipOther
	}
}

// defaultOutgoingIface 让内核回答：去 probeIP 走哪块网卡。
// 这是路由查询，不会真的发包，也不依赖外网可达。
func defaultOutgoingIface() (string, error) {
	routes, err := netlink.RouteGet(net.ParseIP(probeIP))
	if err != nil {
		return "", fmt.Errorf("RouteGet %s: %w", probeIP, err)
	}
	if len(routes) == 0 {
		return "", fmt.Errorf("RouteGet %s: 无匹配路由", probeIP)
	}
	l, err := netlink.LinkByIndex(routes[0].LinkIndex)
	if err != nil {
		return "", fmt.Errorf("LinkByIndex %d: %w", routes[0].LinkIndex, err)
	}
	return l.Attrs().Name, nil
}
