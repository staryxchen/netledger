# 使用指南

`netledger` 默认读取 `/etc/netledger/config.toml`，可通过 `-c` / `--config` 覆盖。展示单位固定对齐 `vnstat` 默认 IEC 1024 进制（`B`、`KiB`、`MiB`、`GiB`、`TiB`）。

## 1. 配置文件

参考模板见 [deploy/config.toml.example](../deploy/config.toml.example)：

```toml
[general]
data_dir = "/var/lib/netledger"
timezone = "Asia/Shanghai"

[[interfaces]]
name = "eth0"
primary = true

# 可选：额外跟踪的网卡（需明确指定唯一 primary = true）
# [[interfaces]]
# name = "wg0"
# primary = false

# 服务归属默认关闭。改成 true 后执行 systemctl restart netledger.service。
# units 接受 *.service 与 *.socket，与 cgroup 目录一一对应，各占一行。
# Ubuntu 24.04 上 sshd 由 ssh.socket 激活，流量在 ssh.socket，不在 ssh.service。
# [services]
# enabled = false
# units = ["edge-proxy.service", "ssh.socket"]
```

- `general.timezone`：必须为合法 IANA 时区名称（如 `UTC`、`Asia/Shanghai`），决定自然日与自然月切分边界。
- `[[interfaces]]`：单网卡时可省略 `primary`；多网卡时必须有且仅有一张 `primary = true`。禁用未知键名（`deny_unknown_fields`），拼写错误会在配置校验时直接报错。
- `services.units` 只接受 `*.service` 与 `*.socket`。名称须有非空词干，且不能含 `/` 或 `..`；其他后缀会被拒绝。`ssh.socket` 与 `ssh.service` 是两行。只写后者不会计入前者的流量。Ubuntu 24.04 的 ssh 应写 `ssh.socket`。

## 2. 常用命令

### 2.1 `check-config`：校验配置与运行环境

```sh
netledger check-config
netledger -c /path/to/config.toml check-config --json
```

检查配置文件语法、时区、`/proc/net/dev` 可读性、`data_dir` 有效写权限（含相对路径与悬空符号链接检测）以及 `/sys/class/net/<iface>` 是否存在。

`services.enabled = true` 时追加只读检查，不加载 BPF：

- cgroup v2 是否为统一挂载
- 内核是否不低于 5.10
- 主网卡 ifindex 是否可读
- 当前进程的能力位。这条命令不需要 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`，结果只作提示
- 当前二进制是否带 `ebpf` feature。未带时 `collect` 会进入 `degraded`，并继续只统计已配置网卡

`unprivileged_bpf_disabled`、`bpf_jit_enable` 和 BTF 记在 notes 里。上述检查失败记为 warning，不阻止继续统计网卡流量。

### 2.2 `sample`：执行单次采样

```sh
netledger sample
netledger sample --quiet
```

- 首次采样仅建立基线（记录当前游标与 `boot_id` / `ifindex`，增量计为 `0`），不把系统此前存量计数算入安装当天。
- `sample` 是手动单次采样。周期采样用 `collect`。

### 2.3 `collect`：常驻采样

```sh
netledger collect
netledger collect --quiet
```

- 每 60 秒把已配置的全部 `[[interfaces]]` 计数写入数据文件。`services.enabled = true` 且 BPF 已挂上时，同一次写入主网卡上的服务计数。
- `services.enabled = false` 时，进程先放弃全部 capabilities，只统计已配置网卡，不加载 eBPF。主进程的 `CapEff`、`CapPrm`、`CapAmb`、`CapInh` 为空。
- 修改 `enabled` 或 `units` 后执行 `systemctl restart netledger.service`。没有 reload。
- 收到 `SIGTERM` 时先写完当前增量，再退出。`netledger.service` 用这个信号代替关机补采。
- 打开归属后，`collect-health.json` 的 `bpf` 应为 `ok`。部署、能力字段和真机冒烟见 [部署指南](deploy.md)。

### 2.4 `status`：查看今日与本月汇总

```sh
netledger status
netledger status -i wg0
netledger status --compact
netledger status --json
```

默认输出对齐 `vnstat` 风格的列对齐表（预估列基于目标网卡最后观测时间按时间线性外推）：

```text
eth0 (Asia/Shanghai, updated 2026-12-04 15:45)
                   rx /          tx /       total /   estimated
  today:     6.10 GiB /   12.32 GiB /   18.42 GiB /   28.10 GiB
  2026-12:  24.50 GiB /   49.65 GiB /   74.15 GiB /  574.66 GiB
```

`--compact` 单行输出适合嵌入巡检快照脚本：

```text
eth0 today=18.42 GiB (rx=6.10 GiB tx=12.32 GiB) month=74.15 GiB avg=18.54 GiB/d est=574.66 GiB
```

服务归属打开，并且查看的是主网卡时，表后面多一段核对。配置中的每个 unit 占一行。统计数据里还有、但当前配置没写的 unit 也会列出来。最后一行是 `unattributed`。它等于主网卡字节减去各服务字节，接收和发送分开算，今天和本月也分开。负数保留负号。单位仍是 `B`、`KiB`、`MiB`、`GiB`、`TiB`。

```text
services (primary eth0):
                                 rx /          tx /       total
  today:
    edge-proxy.service     1.00 MiB /    2.00 MiB /    3.00 MiB
    app.service               400 B /       100 B /       500 B
    unattributed          -1.00 MiB /       512 B /   -1.00 MiB
  2026-12:
    edge-proxy.service     4.00 MiB /    8.00 MiB /   12.00 MiB
    app.service            1.50 KiB /       400 B /    1.89 KiB
    unattributed          -2.00 MiB /    1.00 KiB /   -2.00 MiB
```

今天和本月共用同一套列宽。`--compact` 在行尾追加 `svc=<服务数> unattributed=<流量>`。这里的 `unattributed=` 只表示今天的差额。今天还没有服务数据时，不追加 `svc=` 和 `unattributed=`。

`--json` 增加可省略的 `services` 和 `unattributed`。`schema_version` 仍是 1。关闭归属、查看非主网卡，或这一期没有服务数据时，这两个字段不出现。

`collect-health.json` 里 `bpf` 为 `degraded` 或 `off` 时，服务段会先打印该状态和原因；没有真实服务字节时，不打印全 0 的服务表。`--compact` 把同一条原因放在行尾，例如 `bpf=degraded (attach failed: clsact)`。原因为空时只写 `bpf=degraded` 或 `bpf=off`。原因里的换行和多余空白会收成一个空格，整行仍然只有一行。

### 2.5 `history`：查看日/月历史

```sh
netledger history                  # 默认最近 7 个自然日
netledger history --days 30
netledger history --months 6
netledger history --months 6 --json
netledger history --by-service
netledger history --days 30 --by-service --json
```

默认只显示网卡。`--by-service` 可以和 `--days`、`--months` 一起用。每个周期先给出主网卡，再给出各服务和 `unattributed`。某一期没有服务数据时，这一期只保留网卡行。`--by-service` 时，若 `bpf` 为 `degraded` 或 `off`，表头下方打印与 `status` 相同的状态行。

服务归属关闭时，`--by-service` 退出码为 1，并说明归属未启用。`-i` 指向非主网卡时，这个选项也会失败。服务字节只和主网卡核对。

## 3. 退出码约定

- `0`：执行成功。
- `1`：配置错误、IO/权限失败、环境异常、指定了未配置的网卡，或在归属关闭 / 非主网卡上使用 `--by-service`。
- `2`：CLI 参数语法或选项组合错误。
