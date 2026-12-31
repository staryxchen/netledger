<div align="center">

# netledger

面向低配 Linux VPS 的轻量网络流量统计工具 —— 零用户态抓包、单静态二进制、按 systemd 服务拆分主网卡流量

[![CI](https://img.shields.io/github/actions/workflow/status/staryxchen/netledger/ci.yml?branch=main&style=flat&label=CI)](https://github.com/staryxchen/netledger/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/staryxchen/netledger?style=flat&label=release)](https://github.com/staryxchen/netledger/releases)
[![Linux](https://img.shields.io/badge/linux-amd64%20%7C%20arm64-2563eb?style=flat&logo=linux&logoColor=white)](https://github.com/staryxchen/netledger/releases)
[![MSRV](https://img.shields.io/badge/rustc-1.85+-dea584?style=flat&logo=rust&logoColor=white)](Cargo.toml)
[![License](https://img.shields.io/github/license/staryxchen/netledger?style=flat)](LICENSE)

[部署与运维](docs/deploy.md) · [使用指南](docs/usage.md) · [架构决策](docs/design.md) · [Releases](https://github.com/staryxchen/netledger/releases)

</div>

## 实现原理

![netledger 工作原理](docs/architecture.svg)

- `unattributed` 按接收和发送分别计算，结果可以是负数；`status` 与 `history` 只读已落盘的数据文件，不会读取 `/proc/net/dev`，采集停止后查询结果不会随网卡计数变化。
- `services.enabled = false` 时，[`netledger.service`](deploy/netledger.service) 启动后即丢弃全部 capabilities，只读 `/proc/net/dev`。
- 数据文件损坏或 `schema_version` 无法识别时命令直接失败，不跳过、不自动重建；完整设计边界见 [架构决策](docs/design.md)。

## 输出示例

服务统计打开，并且查看的是主网卡时，`netledger status` 存在对应历史统计数据时，先按顺序打印起始日期（`since:`）、昨日（`yesterday:`）、今日（`today:`）、上一周期、当前周期和累计总量（`all-time:`），无历史数据时自动省略相应行，再打印每个 unit 和 `unattributed`。下面这组数字的观测时刻是 `Asia/Shanghai` 的 2026-12-04 15:45:00。屏幕上的时间只写到分钟。`estimated` 按当天或当前周期已经过的秒数，把当前累计流量线性推算到期末，`yesterday:`、上一周期和 `all-time:` 行的 `estimated` 列固定显示 `--`。

```text
eth0 (Asia/Shanghai, updated 2026-12-04 15:45)
  since: 2026-11-01
                      rx /          tx /       total /   estimated
  yesterday:    5.20 GiB /   10.40 GiB /   15.60 GiB /          --
  today:        6.10 GiB /   12.32 GiB /   18.42 GiB /   28.07 GiB
  2026-11:    180.00 GiB /  320.00 GiB /  500.00 GiB /          --
  2026-12:     24.50 GiB /   49.65 GiB /   74.15 GiB /  628.69 GiB
  all-time:   204.50 GiB /  369.65 GiB /  574.15 GiB /          --

services (primary eth0):
                                 rx /          tx /       total
  today:
    edge-proxy.service     4.00 GiB /    8.00 GiB /   12.00 GiB
    ssh.socket             2.00 MiB /  512.00 KiB /    2.50 MiB
    unattributed           2.10 GiB /    4.32 GiB /    6.42 GiB
  2026-12:
    edge-proxy.service    16.00 GiB /   32.00 GiB /   48.00 GiB
    ssh.socket            40.00 MiB /    8.00 MiB /   48.00 MiB
    unattributed           8.46 GiB /   17.64 GiB /   26.10 GiB
```

同一组数字用 `netledger status --compact` 打成一行。

```text
eth0 today=18.42 GiB (rx=6.10 GiB tx=12.32 GiB) month=74.15 GiB avg=20.28 GiB/d est=628.69 GiB svc=2 unattributed=6.42 GiB
```

## 文档

- [部署与运维](docs/deploy.md)：静态二进制安装、systemd 加固单元与升级步骤
- [使用指南](docs/usage.md)：配置文件、常用命令、输出口径与退出码
- [架构决策](docs/design.md)：核心取舍、安全边界与持久性保证（ADR）
- [开发约束](AGENTS.md)：仓库结构、硬性边界与 PR 规范
