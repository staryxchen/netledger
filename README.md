# netledger

面向低配个人 Linux VPS 的轻量网络流量统计工具，使用 Rust 构建并交付单一 `musl` 静态二进制。

`netledger` 不做 `vnstat` 的 1:1 复刻，而是分阶段聚焦两项核心能力：

1. **轻量主机流量统计（Phase 1）**：基于内核计数器按自然日/自然月统计主网卡及多网卡 RX/TX 流量、日均速率与当月预估，提供简洁纯文本与 `--json` 巡检输出。
2. **基于 cgroup v2 按 systemd 服务分流统计（Phase 2）**：用 eBPF 统计指定 `*.service` 与 `*.socket` 的主网卡流量，并与主网卡总量交叉核对，显式标出未归属差额。

## 设计原则

- **轻量低耗**：禁止用户态逐包抓包。周期采样由单一 `netledger.service` 执行，限额 `MemoryMax=64M`、`CPUQuota=10%`。`services.enabled = false` 时启动即放弃全部 capabilities，只读 `/proc/net/dev`。
- **最小权限**：默认不开放任何监听端口。查询命令零特权。`CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN` 只放在 `netledger.service` 上，且该单元只放行 `AF_NETLINK`。
- **零外部依赖**：纯 Rust 两层 JSON 统计数据与 POSIX 原子落盘，无外部数据库，单一静态二进制分发。
- **口径清晰**：流量展示统一对齐 `vnstat` 默认 IEC 单位（`B` / `KiB` / `MiB` / `GiB` / `TiB`）。

## 路线图

- **Phase 0**：仓库规范、ADR 文档、PR 模板、静态构建脚本与 CI/CD（已完成）。
- **Phase 1（MVP）**：主网卡自然日/自然月流量统计（`check-config`、`sample`、`status`、`history`，已完成）。
- **Phase 2**：基于 cgroup v2 按 systemd 服务分流统计，并与主网卡交叉核对（`collect`、单一 `netledger.service`，已完成）。
- **Phase 3（可选）**：外部计数器接入的按用户代理流量统计（#11），以及自定义结算日/配额告警、终端实时速率视图与回环专用 Prometheus `/metrics`（#8）。

## 文档

- [使用指南](docs/usage.md)
- [部署与运维指南](docs/deploy.md)
- [架构设计与核心取舍（ADR）](docs/design.md)
- [开发与 AI 协作指南](AGENTS.md)
