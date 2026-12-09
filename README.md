# netledger

`netledger` 跑在低配 Linux VPS 上，统计网卡流量，也可以按 systemd 服务拆分主网卡流量。它是一个 Rust `musl` 静态二进制，拷到机器上就能运行。不需要另装数据库。用户态不抓包，也不使用 `libpcap`。

程序按配置里的 IANA 时区，把每块网卡的接收字节和发送字节记入自然日和自然月。服务统计打开以后，内核里的 cgroup v2 eBPF 程序按 unit 累加经过主网卡的字节。`unattributed` 等于已经写入数据文件的主网卡总量减去各服务，接收和发送分开算，结果可以是负数。`status` 和 `history` 只读这些数据文件。查询时不会去读 `/proc/net/dev`。采集停了以后，查询结果也不会跟着网卡计数变化。文本一律用 IEC 1024 单位，也就是 `B`、`KiB`、`MiB`、`GiB`、`TiB`。

## 输出示例

服务统计打开，并且查看的是主网卡时，`netledger status` 先打印今日和本月，再打印每个 unit 和 `unattributed`。下面这组数字的观测时刻是 `Asia/Shanghai` 的 2026-12-04 15:45:00。屏幕上的时间只写到分钟。`estimated` 按当天或当月已经过的秒数，把当前累计流量线性推算到期末。

```text
eth0 (Asia/Shanghai, updated 2026-12-04 15:45)
                    rx /          tx /       total /   estimated
  today:      6.10 GiB /   12.32 GiB /   18.42 GiB /   28.07 GiB
  2026-12:   24.50 GiB /   49.65 GiB /   74.15 GiB /  628.69 GiB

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

## 实现原理

![netledger 工作原理](docs/architecture.svg)

## 计数和落盘

计数器按 64 位处理。回绕、主机重启后归零、网卡被重建或暂时消失，以及 NTP 校时导致墙上时钟跳变，这些情况都能正确处理。采样间隔看 `CLOCK_BOOTTIME`。自然日按配置时区的墙上时钟划分。

跨过自然日时，程序先把要归档的日桶和下一份状态写进 `pending.json`，再写 `ledger-YYYY.json` 和 `current.json`，最后删除 `pending.json`。如果这次跨日写入中断，下次按 `pending.json` 重做。每个文件都先写入临时文件并 fsync，再 rename 成正式文件，然后 fsync 所在目录。写入时用 `flock` 加锁。查询不加锁。数据文件损坏，或者 `schema_version` 无法识别时，命令失败。程序不会跳过这个文件，也不会自动重建。

服务字节在内核里累加，用户态不逐包读取。`services.enabled = false` 时，进程启动后丢掉全部 capabilities，之后只读 `/proc/net/dev`。

`status`、`history`、`check-config` 和 `sample` 不持有采集权限，也不调用 `bpf(2)`。`CAP_BPF`、`CAP_PERFMON` 和 `CAP_NET_ADMIN` 只放在 [`netledger.service`](deploy/netledger.service) 上。这个单元不监听端口。

## 从哪里开始

安装和 systemd 见 [部署指南](docs/deploy.md)。配置、命令和退出码见 [使用指南](docs/usage.md)。

## 文档

- [使用指南](docs/usage.md)
- [部署与运维](docs/deploy.md)
- [架构决策](docs/design.md)
- [开发约束](AGENTS.md)

## 路线图

Phase 1 已经完成，统计主网卡的自然日和自然月。Phase 2 也已经完成，用 cgroup v2 按 systemd 服务拆分主网卡流量，并和主网卡核对。Phase 3 还在计划中。#11 是接入外部计数器、按用户统计。#8 是自定义账单日、配额告警、终端里的实时速率，以及只绑定回环地址的 `/metrics`。
