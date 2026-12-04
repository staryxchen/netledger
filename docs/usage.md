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

# 服务归属默认关闭。改成 true 后要重启 netledger collect。
# [services]
# enabled = false
# units = ["edge-proxy.service", "app.service"]
```

- `general.timezone`：必须为合法 IANA 时区名称（如 `UTC`、`Asia/Shanghai`），决定自然日与自然月切分边界。
- `[[interfaces]]`：单网卡时可省略 `primary`；多网卡时必须有且仅有一张 `primary = true`。禁用未知键名（`deny_unknown_fields`），拼写错误会在配置校验时直接报错。

## 2. 常用命令

### 2.1 `check-config`：校验配置与运行环境

```sh
netledger check-config
netledger -c /path/to/config.toml check-config --json
```

检查配置文件语法、时区、`/proc/net/dev` 可读性、`data_dir` 有效写权限（含相对路径与悬空符号链接检测）以及 `/sys/class/net/<iface>` 是否存在。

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

- 每 60 秒把主网卡计数写入账本。`services.enabled = true` 且 BPF 已挂上时，同一次写入服务计数。
- `services.enabled = false` 时，进程先放弃全部 capabilities，只采主网卡。
- 修改 `enabled` 或 `units` 后需要重启进程。没有 reload。
- 收到 `SIGTERM` 时先写完当前增量，再退出。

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

### 2.5 `history`：查看日/月历史

```sh
netledger history                  # 默认最近 7 个自然日
netledger history --days 30
netledger history --months 6
netledger history --months 6 --json
```

## 3. 退出码约定

- `0`：执行成功。
- `1`：配置错误、IO/权限失败、环境异常或指定了未配置的网卡。
- `2`：CLI 参数语法或选项组合错误。
