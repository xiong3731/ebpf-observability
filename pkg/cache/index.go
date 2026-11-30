// Package cache 保存用户态身份索引，不依赖 BPF 或 Kubernetes client。
package cache

import (
	"net/netip"
	"sync"
)

// Identity 是复制出来的元数据，不持有 informer 对象的指针。
type Identity struct {
	UID             string
	Namespace       string
	Pod             string
	Node            string
	WorkloadKind    string
	WorkloadName    string
	Labels          map[string]string
	NamespaceLabels map[string]string
}

func (i Identity) String() string {
	if i.Pod != "" {
		return i.Namespace + "/" + i.Pod
	}
	if i.Node != "" {
		return "node/" + i.Node
	}
	return "unknown"
}

func (i Identity) Workload() string {
	if i.WorkloadKind == "" {
		return "unknown"
	}
	return i.WorkloadKind + "/" + i.WorkloadName
}

// Entry 支持一个 Pod 的多个 IP；同 IP 冲突时，后面的条目优先。
type Entry struct {
	IPs      []netip.Addr
	Identity Identity
}

type Index struct {
	mu    sync.RWMutex          // 刷新任务写、富化任务读，保护两个 map 的一致性。
	byIP  map[netip.Addr]string // IP → UID，同一个 Pod 的多个 IP 可以指向同一 UID。
	byUID map[string]Identity   // UID → 身份，UID 可区分同名重建的 Pod。
}

// map 在首次 Replace 时创建；未就绪的空索引也可以安全查询。
func New() *Index { return &Index{} }

// Replace 先在锁外构建完整快照，再一起替换两个索引。
// 删除事件不直接按 IP 删除；新快照来自 informer 当前状态，避免旧 Pod
// 的延迟删除误删复用该 IP 的新 Pod。调用方不得再修改 entries 中的 maps。
func (c *Index) Replace(entries []Entry) int {
	// 不持锁时先准备新表，避免构建期间一直阻塞事件查询。
	byIP := make(map[netip.Addr]string)
	byUID := make(map[string]Identity)
	for _, entry := range entries {
		byUID[entry.Identity.UID] = entry.Identity
		for _, ip := range entry.IPs {
			if ip.IsValid() {
				byIP[ip.Unmap()] = entry.Identity.UID
			}
		}
	}
	c.mu.Lock() // 写锁：两个 map 一起切换，读者看不到半更新状态。
	c.byIP = byIP
	c.byUID = byUID
	c.mu.Unlock()
	return len(byIP) // 有效 IP 数，不一定等于 Pod 数（一个 Pod 可有多个 IP）。
}

// Lookup 未命中返回零值，String() 会将其打印为 unknown；不做负缓存。
// 返回的 Labels / NamespaceLabels 只读，调用方不得修改。
func (c *Index) Lookup(ip netip.Addr) Identity {
	c.mu.RLock() // 多个读者可同时查询；更新时需要等读者释放锁。
	defer c.mu.RUnlock()
	// 先用 IP 找 UID，再用 UID 找身份；map 查询未命中会得到类型零值。
	uid, found := c.byIP[ip.Unmap()]
	if !found {
		return Identity{}
	}
	return c.byUID[uid]
}
