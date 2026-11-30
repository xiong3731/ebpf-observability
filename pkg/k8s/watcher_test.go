package k8s

import (
	"net/netip"
	"testing"
	"time"

	identitycache "ebpf-observability/pkg/cache"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	toolscache "k8s.io/client-go/tools/cache"
)

// 只操作 informer 本地 store，不启动 informer、不访问真实 API。
func newTestWatcher(t *testing.T) (*Watcher, *identitycache.Index) {
	t.Helper()
	index := identitycache.New()
	w, err := NewWatcher(nil, "worker-a", "10.0.0.1", index)
	if err != nil {
		t.Fatal(err)
	}
	return w, index
}

func put(t *testing.T, store toolscache.Store, obj any) {
	t.Helper()
	if err := store.Add(obj); err != nil {
		t.Fatal(err)
	}
}

func owner(kind, name, uid string) []metav1.OwnerReference {
	controller := true
	return []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind,
		Name: name, UID: types.UID(uid), Controller: &controller}}
}

func pod(name, ip string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name, UID: types.UID(name)},
		Spec:       corev1.PodSpec{NodeName: "worker-a"},
		Status:     corev1.PodStatus{PodIP: ip, Phase: corev1.PodRunning},
	}
}

func TestWorkloadOwnerUIDAndDeletion(t *testing.T) {
	w, _ := newTestWatcher(t)
	p := pod("web-pod", "10.0.0.2")
	p.OwnerReferences = owner("ReplicaSet", "web-rs", "rs-uid")
	rs := &appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{
		Namespace: "default", Name: "web-rs", UID: "rs-uid",
		OwnerReferences: owner("Deployment", "web", "deploy-uid"),
	}}
	d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web", UID: "deploy-uid"}}
	rsStore := w.global.Apps().V1().ReplicaSets().Informer().GetStore()
	dStore := w.global.Apps().V1().Deployments().Informer().GetStore()
	put(t, rsStore, rs)
	put(t, dStore, d)
	assert := func(kind, name string) {
		t.Helper()
		gotKind, gotName := w.workload(p)
		if gotKind != kind || gotName != name {
			t.Fatalf("workload = %s/%s, want %s/%s", gotKind, gotName, kind, name)
		}
	}
	assert("Deployment", "web")
	// 同名 Deployment 重建，不能继承旧 UID 的 owner 链。
	replacement := d.DeepCopy()
	replacement.UID = "new-deploy-uid"
	put(t, dStore, replacement)
	assert("Pod", "web-pod")
	put(t, dStore, d)
	// 同名 ReplicaSet 重建也必须退化。
	newRS := rs.DeepCopy()
	newRS.UID = "new-rs-uid"
	put(t, rsStore, newRS)
	assert("Pod", "web-pod")
	if err := rsStore.Delete(newRS); err != nil {
		t.Fatal(err)
	}
	assert("Pod", "web-pod")
}

func TestReconcileIPReuseAndHostNetwork(t *testing.T) {
	w, index := newTestWatcher(t)
	store := w.local.Core().V1().Pods().Informer().GetStore()
	old := pod("old", "10.0.0.2")
	old.CreationTimestamp = metav1.NewTime(time.Unix(1, 0))
	newer := pod("new", "10.0.0.2")
	newer.CreationTimestamp = metav1.NewTime(time.Unix(2, 0))
	newer.Labels = map[string]string{"app": "web"}
	newer.Status.PodIPs = []corev1.PodIP{{IP: "10.0.0.2"}, {IP: "fd00::2"}}
	host := pod("host-network", "10.0.0.1")
	host.Spec.HostNetwork = true
	remote := pod("remote", "10.0.0.3")
	remote.Spec.NodeName = "worker-b"
	for _, p := range []*corev1.Pod{old, newer, host, remote} {
		put(t, store, p)
	}
	check := func(ip, identity string) {
		t.Helper()
		if got := index.Lookup(netip.MustParseAddr(ip)).String(); got != identity {
			t.Fatalf("%s = %s, want %s", ip, got, identity)
		}
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	check("10.0.0.2", "default/new")
	check("fd00::2", "default/new")
	check("10.0.0.1", "node/worker-a")
	check("10.0.0.3", "unknown")
	// 旧 Pod 的延迟删除不能抹掉新 Pod 身份。
	if err := store.Delete(old); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	check("10.0.0.2", "default/new")
	// informer 对象的 labels 被复制，不能把可变对象直接暴露给读者。
	newer.Labels["app"] = "changed"
	if got := index.Lookup(netip.MustParseAddr("10.0.0.2")).Labels["app"]; got != "web" {
		t.Fatalf("labels 未被复制: %q", got)
	}
	if err := store.Delete(newer); err != nil {
		t.Fatal(err)
	}
	if err := w.reconcile(); err != nil {
		t.Fatal(err)
	}
	check("10.0.0.2", "unknown")
}

func TestDirectWorkloadOwners(t *testing.T) {
	w, _ := newTestWatcher(t)
	put(t, w.global.Apps().V1().StatefulSets().Informer().GetStore(),
		&appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "db", UID: "sts-uid"}})
	put(t, w.global.Apps().V1().DaemonSets().Informer().GetStore(),
		&appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "agent", UID: "ds-uid"}})
	for _, tt := range []struct{ kind, name, uid string }{
		{"StatefulSet", "db", "sts-uid"}, {"DaemonSet", "agent", "ds-uid"},
	} {
		p := pod("test", "10.0.0.4")
		p.OwnerReferences = owner(tt.kind, tt.name, tt.uid)
		kind, name := w.workload(p)
		if kind != tt.kind || name != tt.name {
			t.Fatalf("got %s/%s, want %s/%s", kind, name, tt.kind, tt.name)
		}
	}
}
