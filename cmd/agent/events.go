package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"

	identitycache "ebpf-observability/pkg/cache"
	"ebpf-observability/pkg/fallback"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

// readEvents 在独立 goroutine 中阻塞读取；reader.Close() 会唤醒 Read。
// queue chan<- 表示本函数只负责发送；dropped 是用户态入队失败计数。
func readEvents(reader *ringbuf.Reader, queue chan<- bpfPacketEvent, dropped *atomic.Uint64) error {
	var event bpfPacketEvent
	eventSize := binary.Size(event)
	for {
		record, err := reader.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("读取 ringbuf: %w", err)
		}
		if len(record.RawSample) != eventSize {
			return fmt.Errorf("事件长度不匹配: got=%d want=%d", len(record.RawSample), eventSize)
		}
		// -target bpfel 指定小端；IP 使用字节数组，不参与整数序转换。
		if _, err := binary.Decode(record.RawSample, binary.LittleEndian, &event); err != nil {
			return fmt.Errorf("解码事件: %w", err)
		}
		// channel 复制结构体值，不传反复复用的 &event 指针。
		// 富化或日志慢时丢弃并计数，避免阻塞 ringbuf 读取。
		select {
		case queue <- event:
		default: // 队列满时立刻进入此分支，不等待日志线程消费。
			dropped.Add(1)
		}
	}
}

// logEvents 用本地索引和规则为事件补充身份。
// queue <-chan 表示只接收；它是 Go channel，与内核 BPF ringbuf 是两个队列。
func logEvents(ctx context.Context, queue <-chan bpfPacketEvent, index *identitycache.Index, fallbackFile *fallback.File) {
	for {
		select {
		case <-ctx.Done():
			return // 退出时不保证处理完队列中剩余的事件。
		case event := <-queue:
			// IP + 端口构成两端地址；查询身份时只用 IP，不使用端口。
			srcIP := netip.AddrFrom4(event.SrcIp)
			dstIP := netip.AddrFrom4(event.DstIp)
			src := netip.AddrPortFrom(srcIP, event.SrcPort)
			dst := netip.AddrPortFrom(dstIP, event.DstPort)
			rules := fallbackFile.Snapshot()
			sourceIdentity, sourceWorkload, sourceRule := describeEndpoint(src, index, rules)
			destinationIdentity, destinationWorkload, destinationRule := describeEndpoint(dst, index, rules)
			slog.Info("packet",
				"point", observationPointName(event.Point), "ifindex", event.Ifindex,
				"src", src.String(), "dst", dst.String(),
				"src_identity", sourceIdentity, "src_workload", sourceWorkload, "src_fallback_rule", sourceRule,
				"dst_identity", destinationIdentity, "dst_workload", destinationWorkload, "dst_fallback_rule", destinationRule,
				"proto", event.Protocol, "len", event.Length,
				"tcp_flags", fmt.Sprintf("0x%02x", event.TcpFlags), "ktime_ns", event.TimestampNs,
			)
		}
	}
}

// 优先使用 Kubernetes 身份。规则匹配只补充端点名称。
func describeEndpoint(endpoint netip.AddrPort, index *identitycache.Index, rules fallback.Rules) (identity, workload, ruleName string) {
	found := index.Lookup(endpoint.Addr())
	if found.Pod != "" || found.Node != "" {
		return found.String(), found.Workload(), ""
	}
	match, matched := rules.Lookup(endpoint)
	if matched {
		return match.Label, "unknown", match.Name
	}
	return "unknown", "unknown", ""
}

func observationPointName(point uint8) string {
	switch bpfObservationPoint(point) {
	case bpfObservationPointFROM_ENDPOINT:
		return "FROM_ENDPOINT"
	case bpfObservationPointTO_ENDPOINT:
		return "TO_ENDPOINT"
	case bpfObservationPointFROM_NETWORK:
		return "FROM_NETWORK"
	case bpfObservationPointTO_NETWORK:
		return "TO_NETWORK"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", point)
	}
}

// PERCPU_ARRAY 的每个 CPU 都有一个值，用户态需要求和。
func logEventDrops(drops *ebpf.Map) {
	var perCPU []uint64
	if err := drops.Lookup(uint32(0), &perCPU); err != nil {
		slog.Error("读取事件丢失计数失败", "err", err)
		return
	}
	var total uint64
	for _, count := range perCPU {
		total += count
	}
	if total > 0 {
		slog.Warn("ringbuf 事件写入失败", "dropped_total", total)
	} else {
		slog.Info("ringbuf 状态", "dropped_total", total)
	}
}
