# ebpf-observability

面向 Kubernetes 的 eBPF 网络观测工具。它在节点上观测 IPv4 TCP 报文，把源和目的 IP 关联到 Pod、Deployment、StatefulSet 或 DaemonSet，并将结果写入 agent 日志。

项目使用 Go 和 C，受 [Microsoft Retina](https://github.com/microsoft/retina) 启发，目前处于实验阶段。适合在测试集群里学习 eBPF、排查 Pod 间通信，以及观察各网卡上的收发方向。

## 功能

- **自动发现采集接口**。通过 netlink 发现宿主机侧 veth 和默认出口网卡，定期同步 TCX ingress/egress 挂载。
- **实时上报报文事件**。eBPF 解析 IPv4 TCP 头，通过 ringbuf 上报五元组、接口编号、观测点、报文长度和 TCP 标志位。
- **关联 Kubernetes 身份**。agent 使用 client-go informer 同步本节点 Pod 和相关资源，按源、目的 IP 查询本地身份索引。匹配到 Pod 后，沿 owner 引用解析 workload。
- **记录观测事件丢失**。分别统计内核 ringbuf 写入失败和 Go 富化队列满导致的丢弃。

以下是同节点 Pod 通信时的一条示例日志，省略了时间戳等字段：

```text
msg=packet point=FROM_ENDPOINT ifindex=12 src=10.0.1.7:48122 dst=10.0.1.8:8080 src_identity=demo/client-abc src_workload=Deployment/client dst_identity=demo/api-xyz dst_workload=Deployment/api proto=6
```

## 快速开始

### 环境要求

| 环境 | 要求 |
| --- | --- |
| 集群节点 | Linux 6.6+，支持 TCX 和 BTF，Pod 网络使用 veth。部署清单使用 `hostNetwork`、特权容器和宿主机挂载。 |
| 构建环境 | Go 1.25+、支持 BPF target 的 clang/LLVM、`bpftool` 和 libbpf 开发头文件（Ubuntu/Debian 上为 `libbpf-dev`）。 |
| 部署权限 | 可通过 SSH 在目标节点安装二进制，并能通过 `kubectl` 创建 DaemonSet 和集群级 RBAC。 |

### 1. 从源码构建

在仓库根目录执行：

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h
go generate ./...
CGO_ENABLED=0 go build -trimpath -o agent ./cmd/agent
```

如果构建机没有内核 BTF，可以从目标 Linux 节点复制 `/sys/kernel/btf/vmlinux`，再用复制后的文件生成头文件。`go generate` 会为 agent 和根目录的单机实验程序生成 BPF 对象与 Go 绑定。生成文件由 `.gitignore` 排除。

### 2. 部署到 Kubernetes

在每个准备运行 agent 的节点上安装二进制。以下用 `worker-01` 作为 SSH 主机名示例，按你的环境替换。构建产物的架构需要与节点匹配。

```bash
ssh root@worker-01 'install -d /opt/ebpf-obs'
scp agent root@worker-01:/opt/ebpf-obs/agent.new
ssh root@worker-01 'chmod 0755 /opt/ebpf-obs/agent.new && mv -f /opt/ebpf-obs/agent.new /opt/ebpf-obs/agent'
```

编辑 [`deploy/daemonset-hostpath.yaml`](deploy/daemonset-hostpath.yaml)，把 `image` 改成节点可拉取的 Linux 镜像，例如 `ubuntu:24.04`。如果只在部分节点安装了二进制，在清单中配置 `nodeSelector` 或 `nodeAffinity`，将 DaemonSet 限定到这些节点。

```bash
kubectl apply -f deploy/namespace.yaml
kubectl apply -f deploy/rbac.yaml
kubectl apply -f deploy/configmap.yaml
kubectl apply -f deploy/daemonset-hostpath.yaml
kubectl -n ebpf-obs rollout status daemonset/ebpf-obs-agent --timeout=120s
```

DaemonSet 会注入 `NODE_NAME` 和 `NODE_IP`。agent 会先等待 informer 初始缓存同步，再构建身份索引和启动采集。已经部署过时，替换节点上的二进制后执行 `kubectl -n ebpf-obs rollout restart daemonset/ebpf-obs-agent`。

### 3. 查看观测结果

```bash
kubectl -n ebpf-obs logs -f daemonset/ebpf-obs-agent --tail=50
```

先确认日志出现 `Kubernetes 元数据已就绪` 和 `ringbuf 已就绪`。让两个测试 Pod 产生 IPv4 TCP 流量，再在这两个 Pod 所在节点的 agent 日志里查看 `src_identity`、`dst_identity` 和对应的 workload 字段。节点与 agent Pod 的对应关系可用 `kubectl -n ebpf-obs get pods -o wide` 查询。

| 日志字段 | 含义 |
| --- | --- |
| `point` | 观测点。`FROM_ENDPOINT` / `TO_ENDPOINT` 表示从 Pod 发出 / 发往 Pod，`FROM_NETWORK` / `TO_NETWORK` 表示从节点出口网卡进入 / 发出。 |
| `src_identity` / `dst_identity` | Pod 显示为 `namespace/name`，本节点 IP 显示为 `node/name`，查不到时显示 `unknown`。 |
| `src_workload` / `dst_workload` | 关联到的控制器，例如 `Deployment/api`。owner 解析失败时保留 Pod 身份。 |
| `dropped_total` / `enrich_dropped_total` | 分别统计内核上报失败和用户态队列满导致的观测事件丢失。这两个值用于判断观测链路是否积压。 |

### 为未知地址配置兜底规则

编辑 [deploy/configmap.yaml](deploy/configmap.yaml) 中的 `data.config.yaml`，加入实际需要的规则。例如：

```yaml
fallback:
  - name: external-api
    cidr: 203.0.113.0/24
    label: external/api
  - name: mysql
    port: 3306
    label: service/mysql
```

每条规则填写唯一的 `name`、`label`，以及 `cidr` 或 `port` 其中一项。源和目的端点各自匹配，顺序是 Kubernetes 身份 → 最长 CIDR 前缀 → 精确端口 → `unknown`。同等优先级按规则名排序。命中时，标签写入对应的 `identity` 字段，规则名写入 `src_fallback_rule` 或 `dst_fallback_rule`。

用 `kubectl apply -f deploy/configmap.yaml` 更新规则。Kubernetes 将修改同步到挂载目录后，agent 会在下一轮 5 秒检查中加载它，无需重启。无效配置会记录错误，并保留上一份有效规则。初始规则为空，也可以用 `fallback: []` 清空配置。

## 工作原理

```mermaid
flowchart LR
    Netlink[netlink 接口发现] --> TCX[TCX 采集]
    TCX --> Ring[内核 ringbuf]
    Ring --> Queue[Go 读取并入队]
    Queue --> Enrich[查询身份并输出日志]
    API[Kubernetes API] --> Informer[Informer 本地缓存]
    Informer --> Index[IP → UID → 身份索引]
    Index --> Enrich
```

采集点由网卡和方向决定。身份关联在用户态完成，事件处理只查本地索引。每个 agent 只同步本节点 Pod，因此跨节点流量的远端身份可能显示为 `unknown`。`hostNetwork` Pod 共用节点 IP，当前按节点身份归类。

## 当前限制与路线图

- 当前只解析 IPv4 TCP，并按观测点逐包上报。同一报文可能出现在多个网卡上，高流量也可能造成事件积压。
- 目前通过 agent 日志消费事件。按流聚合上报和基于 LPM trie 的可选内核过滤仍在规划中。
- Kubernetes 身份关联已有本地测试。不同内核和 CNI 的兼容性需要在目标集群验证。

## 开发与贡献

完成 BPF 文件生成后，在仓库根目录运行 `go test ./...`。修改 `bpf/flow.bpf.c` 后先重新执行 `go generate ./...`。

| 路径 | 职责 |
| --- | --- |
| [`bpf/`](bpf/) | TCX 程序、报文解析与内核事件上报 |
| [`cmd/agent/`](cmd/agent/) | 接口发现、BPF 生命周期、事件读取与日志输出 |
| [`pkg/k8s/`](pkg/k8s/) | Informer、元数据同步与 owner 解析 |
| [`pkg/cache/`](pkg/cache/) | IP 身份索引 |
| [`deploy/`](deploy/) | DaemonSet 与 RBAC 清单 |

欢迎提交 Issue 或 PR。报告兼容性问题时，请附上内核版本、Kubernetes 版本、CNI、复现步骤和相关 agent 日志。接口发现和 TCX 挂载的练习见 [Phase 1 开发笔记](docs/phase1.md)。

## 许可证

仓库目前尚未声明许可证。
