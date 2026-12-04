# netledger

面向低配个人 Linux VPS 的轻量网络流量账本工具，使用 Rust 构建并交付单一 `musl` 静态二进制。

`netledger` 不做 `vnstat` 的 1:1 复刻，而是聚焦两项核心能力：

1. **账单周期与配额核算**：支持自定义结算日（1–28 日或月末）、多计费口径（双向合计 / 仅出站 / 出入取大值）、配额占比、线性超额预测与告警状态，输出简洁纯文本与 `--json`。
2. **按服务维度分流（Phase 2）**：基于 cgroup v2 与 eBPF 统计指定 systemd unit 流量，并与主网卡总量交叉核对，显式标出未归属差额。

## 设计原则

- **轻量低耗**：禁止用户态逐包抓包；Phase 1 采用 `systemd timer`（60s）单次采样，常驻内存为 0 MiB。
- **最小权限**：Phase 1 非 root 运行，默认不开放任何监听端口；Phase 2 权限收口至最小 Linux capabilities。
- **零外部依赖**：纯 Rust 两层 JSON 账本与 POSIX 原子落盘，无外部数据库，单一静态二进制分发。
- **口径清晰**：流量展示统一对齐 `vnstat` 默认 IEC 单位（`B` / `KiB` / `MiB` / `GiB` / `TiB`）。

## 路线图

- **Phase 0**：仓库规范、ADR 文档、PR 模板、静态构建脚本与 CI/CD（当前阶段）。
- **Phase 1（MVP）**：网卡级账单周期与配额账本（`sample`、`status`、`history`、`check-config`、`systemd` 模板）。
- **Phase 2**：基于 cgroup v2 / eBPF 的 systemd 服务分流与主网卡交叉核对。
- **Phase 3（可选）**：终端实时速率视图与回环专用 Prometheus `/metrics`。

## 文档

- [架构设计与核心取舍（ADR）](docs/design.md)
- [开发与 AI 协作指南](AGENTS.md)
