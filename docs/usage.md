# 使用指南

`netledger` 默认读取 `/etc/netledger/config.toml`。换文件时用 `-c` 或 `--config`。文本单位固定为 IEC 1024，也就是 `B`、`KiB`、`MiB`、`GiB`、`TiB`。

## 1. 配置文件

模板在 [deploy/config.toml.example](../deploy/config.toml.example)。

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

# 可选：自定义账单重置日与月度配额（IEC GiB，1024^3 字节）。
# [billing]
# reset_day = 14
# monthly_quota_gib = 1000
# warn_percent = 80
```

`general.timezone` 必须是合法的 IANA 时区名，例如 `UTC` 或 `Asia/Shanghai`。自然日、自然月和自定义账单周期按这个时区切分。

`[billing]` 段可选：省略时默认 `reset_day = 1` 且不启用配额检查。`reset_day` 接受 `1..=28`；`monthly_quota_gib` 为正整数（按 `1024^3` 字节换算）；`warn_percent` 接受 `1..=100`，配置了 `monthly_quota_gib` 时默认为 `80`，未配置 `monthly_quota_gib` 时单独设置 `warn_percent` 会被拒绝。

只配置一块网卡时可以不写 `primary`。配置多块网卡时，必须有且只有一块 `primary = true`。未知字段会被拒绝，键名写错会在检查配置时失败。

`services.units` 只接受 `*.service` 和 `*.socket`。后缀前面的名称不能为空，不能把 `.service` 这种空前缀写进来。名字里也不能有 `/` 或 `..`。别的后缀会被拒绝。`ssh.socket` 和 `ssh.service` 是两项。只写 `ssh.service` 时，不会把 `ssh.socket` 的流量算进去。Ubuntu 24.04 上的 ssh 应写 `ssh.socket`。出于多用户安全考虑，目录解析和监听都会跳过 `user.slice/`，因此不支持统计 `user.slice/` 下的 systemd `--user` unit（自定义系统 slice 仍可正常解析）。

## 2. 常用命令

### 2.0 `init`

探测当前主机的默认路由网卡与 IANA 时区，并生成校验通过的 `config.toml`（默认将 `services.enabled = false` 以及与 `deploy/config.toml.example` 一致的 `[billing]` 模板保持注释状态）。

```sh
netledger init
netledger init --write
netledger init --write -c /etc/netledger/config.toml -i ens3 --timezone Asia/Shanghai --data-dir /var/lib/netledger
```

不传 `--write` 时为预览模式，`stdout` 只输出纯 TOML（便于直接重定向），不修改任何文件或目录。传入 `--write` 时会按需创建缺失的父目录，并以 `0644` 权限原子写入目标路径；若目标文件已存在且未传 `--force`，则以退出码 1 拒绝覆盖；未传 `--write` 时传入 `--force` 会以退出码 2 报错。`--write` 写盘成功后，会在 `stdout` 输出写入摘要，同时检测 `data_dir` 状态并打印 `next:` 后续步骤（例如按需创建目录以及执行 `netledger check-config`，非默认配置路径时带 `-c <PATH>`）。

若出现三类非阻塞预检情况——显式指定的 `-i` 网卡未出现在 `/sys/class/net` 中、`--data-dir` 为相对路径，或宿主机时区探测失败而回退为 `UTC`——无论预览模式还是 `--write` 模式，告警都会输出到 `stderr` 且退出码保持为 0，从而保证预览模式的 `stdout` 始终为纯 TOML。

主网卡按以下顺序只读探测：`/proc/net/route` 中 metric 最小的活跃 IPv4 默认路由、`/proc/net/ipv6_route` 中的 IPv6 默认路由，以及 `/sys/class/net` 下第一个带 `device` 符号链接的非回环网卡（排除 `lo` 和 `sit0`）。均未找到时以退出码 1 提示使用 `-i <NAME>` 指定。时区依次从 `/etc/localtime` 符号链接目标和 `/etc/timezone` 探测，均不可用时回退为 `UTC`。

### 2.1 `check-config`

检查配置和当前环境。

```sh
netledger check-config
netledger -c /path/to/config.toml check-config --json
```

配置解析失败、时区不合法或 unit 名不合法时，退出码是 1。`/proc/net/dev` 读不到也是 1。`data_dir` 已经存在，但不是目录、不能写，或者是悬空符号链接，同样是 1。配置文件缺失时退出码仍为 1（不会降级为警告），但会在文本输出与 `--json` 输出的 `notes` 字段中附带 `netledger init --write`（非默认路径时带 `-c <PATH>`）初始化提示；其他读取配置的子命令在配置文件缺失报错时也会附带同一提示。配置文件因权限拒绝无法读取时退出码同样为 1，并会在文本输出与 `--json` 输出的 `notes` 字段中提示确认配置文件对当前用户及 `netledger` 可读（例如 `0644`）；其他读取配置的子命令遇到配置文件权限拒绝时也会附带同一提示。以非 `root` 身份运行 `check-config` 且 `data_dir` 因权限拒绝不可写时，退出码仍为 1，并会在文本输出与 `--json` 输出的 `notes` 字段中说明生产数据目录默认归属 `netledger:netledger`（`0755`），建议不要盲目放宽目录权限，改用 `su -s /bin/sh netledger -c '<netledger> check-config [-c <PATH>]'` 以 `User=netledger` 身份复验。

摘要部分会同时展示 `data_dir`、`timezone`、`interfaces` 和 `services`（开关状态与已配置 unit 列表）；配置了非默认 `[billing]` 时也会展示 `billing` 摘要。`--json` 输出中的 `summary.services` 包含 `enabled` 和 `units` 字段，非默认账单配置时附带 `summary.billing`，`schema_version` 保持为 1。

网卡还没出现在 `/sys/class/net` 下，只记警告；如果 `/sys/class/net` 下探测到可用网卡，警告中会附带排序后的可用网卡列表。`general.data_dir` 写成相对路径时，会先按当前工作目录解析再检查可写性，同时发出警告，标出解析后的绝对路径并提醒 `netledger.service` 不会继承交互式 shell 的工作目录。`general.data_dir` 为 `/var/lib/netledger`（及其子目录）之外的绝对路径时，也会发出静态沙箱提醒：指出 `netledger.service` 默认启用 `ProtectSystem=strict`，需通过 `systemctl edit netledger.service` 配置 `ReadWritePaths=<data_dir>` drop-in；若路径位于 `/home`、`/root` 下，会额外提示 `ProtectHome=yes` 会屏蔽宿主机家目录；若路径位于 `/tmp`、`/var/tmp` 下，会额外提示 `PrivateTmp=yes` 会提供隔离临时目录，导致统计数据无法与宿主机共享或持久化（该检查不解析宿主机 systemd 单元或 drop-in，也不调用 `systemctl`）。`data_dir` 尚不存在，但最近的已存在上级目录可写、能够创建该目录，也只记警告，并附带与 `init --write` 一致的 `install -d -o netledger -g netledger -m 0755 <data_dir>` 建目录建议。以 `root`（`euid=0`）运行 `check-config` 时，同样会发出警告，说明 `data_dir` 写权限仅按 `root` 身份检查而未验证 `User=netledger`，并按当前二进制路径与实际配置路径提示使用 `su -s /bin/sh netledger -c '<netledger> check-config [-c <PATH>]'` 复验（默认配置路径省略 `-c`，含空格等特殊字符的路径会自动安全引用）。上述情况退出码仍是 0，状态行是 `status: OK (with warnings)`。

`services.enabled = true` 时再做几项只读检查，不会加载 BPF，也不调用 `open_by_handle_at` 或 `systemctl`。检查内容包括：
- `services.units` 是否为空（为空时发出警告）；
- cgroup v2 是不是统一挂载，内核是不是不低于 5.10，主网卡的 ifindex 能不能读到，以及当前进程的 capability；
- 已挂载 unified cgroup v2 且配置了 `services.units` 时，以只读、有界方式在 `/sys/fs/cgroup` 下探测每个 unit（跳过 `user.slice`），未找到或触发搜索上限的 unit 会发出警告，提示该 unit 可能已停止、尚未启动或以其他 unit 名通过 socket 激活（例如 `ssh.socket`）。

这条命令不需要 `CAP_BPF`、`CAP_PERFMON` 或 `CAP_NET_ADMIN`，打出来的能力位只供查看。它还会看当前二进制有没有带 `ebpf` feature。没带的话，`collect` 会记成 `degraded`，已经配置的网卡仍会继续统计。

内核过旧、cgroup v2 不是统一挂载、ifindex 读不到、`services.units` 为空、unit 未在 `/sys/fs/cgroup` 中找到，或者二进制没带 `ebpf`，都只是警告，退出码仍是 0。`unprivileged_bpf_disabled`、`bpf_jit_enable` 和 BTF 记在 notes 里。它们单独出现不会让命令失败。

### 2.2 `sample`

手动采一次。

```sh
netledger sample
netledger sample --quiet
```

第一次采样只记下当前游标、`boot_id` 和 `ifindex`，增量记为 0。安装之前已经存在的计数不会算进当天。

周期采样用 `collect`。`sample` 不会进入常驻循环。

### 2.3 `collect`

常驻采集。

```sh
netledger collect
netledger collect --quiet
```

无论 `services.enabled` 是关闭、eBPF 正常挂载还是降级，`collect` 都会在启动时先写入一次初始基线到 `current.json`（只记录当前游标、增量为 0），随后再进入每 60 秒写入一次的常驻循环。这样启动后立即执行 `netledger status` 就能看到基线时间，且首分钟的网卡流量会在第 60 秒准确计入当日统计。启动首采遇到 `current.json` 损坏、`schema_version` 不受支持、`data_dir` 不可写或持久化状态异常时，进程会立即向 stderr 报错并以退出码 1 退出；若启动瞬间计数器源读取失败或已配置网卡暂未就绪，则记录日志并继续常驻重试。

平时每 60 秒把已配置网卡的计数写入数据文件。`services.enabled = true` 并且 eBPF 程序已经加载时，同一次写入也包含主网卡上的服务计数。在这种情况下，如果某个 unit 的 cgroup id 变了（例如目录被重建），会马上再写一次，不用等到下一个 60 秒。

`services.enabled = false` 时，进程先丢掉全部 capabilities，只统计已配置网卡，不加载 eBPF。主进程的 `CapEff`、`CapPrm`、`CapAmb`、`CapInh` 都是空的。

改了 `interfaces`、`general.timezone` 或 `services.units` 之后，可以执行 `systemctl reload netledger.service`（或直接向进程发送 `SIGHUP`）原地重载，无需重启采集进程。`netledger.service` 会在发送 `SIGHUP` 前先运行 `netledger -c /etc/netledger/config.toml check-config` 同步校验配置；配置存在语法或参数错误或 `data_dir` 不可写时，`systemctl reload netledger.service` 会直接以非 0 退出码返回，不会向采集进程发送 `SIGHUP`。收到 `SIGHUP` 时，`collect` 仍会再次解析并校验配置文件；若配置无效则向 stderr 输出错误并保持当前生效配置不变。校验通过且存在可热重载变更时，先按旧配置将待落盘的网卡和服务增量写盘，再原地应用新配置、同步 cgroup 监听并对账 eBPF 槽位；如果 eBPF 正在运行且主网卡名称变化，会卸载旧挂载并重新挂到新主网卡（挂载失败时将 `collect-health.json` 记为 `degraded`）。

`services.enabled` 和 `general.data_dir` 不支持热重载。修改这两项后触发重载时，`collect` 会输出告警提示执行 `systemctl restart netledger.service`，保留这两项的当前生效值（权限已丢弃时绝不尝试重新获取权限或挂载 eBPF）；如果同一文件中没有其他可热重载变更，`collect` 会直接跳过写盘与 cgroup 扫描并记录未应用热变更日志（不会误报已重载），而若同时包含可热重载变更则会正常应用其余变更。此外，当配置中已将 `services.enabled` 由 `false` 改为 `true`（`collect-health.json` 仍为 `off`）或由 `true` 改为 `false`（`collect-health.json` 仍为 `ok` 或 `degraded`）但采集进程尚未重启时，`netledger status`（含默认表格、`--compact`、`--json` 与 `--all` 的主网卡条目）也会在健康状态中明确提示执行 `systemctl restart netledger.service`。

收到 `SIGTERM` 或 `SIGINT` 时，先把当前增量写完再退出（与 `SIGHUP` 同时到达时退出信号优先）。`netledger.service` 用 `SIGTERM` 代替关机前再采一次。

服务统计打开后，`collect-health.json` 里的 `bpf` 应为 `ok`。部署、权限和真机检查见 [部署指南](deploy.md)。

### 2.4 `status`

查看今日、昨日、当前/上一周期及自建账以来的累计总流量。

```sh
netledger status
netledger status -i wg0
netledger status -i eth0+wg0
netledger status --all
netledger status --all --compact
netledger status --all --oneline
netledger status --all --csv
netledger status --all --json
netledger status --compact
netledger status --oneline
netledger status --csv
netledger status --json
netledger status --check-quota
```

默认是按列对齐的文本，风格接近 `vnstat`。默认表格在存在对应历史数据时，按日对比、周期对比与累计总量的顺序输出 `yesterday:`、`today:`、上一周期（自然月为 `YYYY-MM:`，自定义账单周期为 `prev cycle:`）、当前周期（自然月为 `YYYY-MM:`，自定义账单周期为 `cycle:`）和 `all-time:`，并在存在累计数据时于表头上方以 `since: YYYY-MM-DD` 标明该目标最早出现数据的日期；无对应历史数据时自动省略相应行，避免输出无意义的零值行。`avg rate` 按固定 IEC 1024 速率单位（`B/s`、`KiB/s`、`MiB/s`、`GiB/s`）计算平均吞吐：当天与当前周期取这块网卡最后一次观测时刻的已过秒数（尚无观测或已过秒数为 `0` 时显示 `--`），`yesterday:` 与上一周期按配置时区的完整周期秒数计算，`all-time:` 固定显示 `--`；`estimated` 按当天或当前周期的已过秒数把当前累计流量线性推算到期末（`yesterday:`、上一周期与 `all-time:` 行的 `estimated` 列固定显示 `--`）。配置了 `[billing]` 且 `reset_day > 1` 时，默认表格会在网卡标题下方独立输出 `period: YYYY-MM-DD..YYYY-MM-DD` 行，并在主表中使用紧凑的 `prev cycle:` / `cycle:` 行标签，确保 80 列终端内对齐且不折行（`--compact` 与 `--json` 仍保留完整 `YYYY-MM-DD..YYYY-MM-DD` 周期标签）；配置了 `monthly_quota_gib` 时，表格以两行结构化摘要（`quota:` 与缩进对齐的 `status:`）展示配额使用情况、剩余或超出字节及预估状态，紧凑和 JSON 输出也会同步附带配额信息（JSON 中的可选字段 `quota`）。加上 `--check-quota` 时，在正常输出状态的同时返回与 `alert` 一致的配额退出码（`0`、`3` 或 `4`；未配置 `monthly_quota_gib` 时退出码为 `1`，与 `--all` 互斥并返回退出码 `2`）。下面例子的观测时刻是 2026-12-04 15:45:00（`Asia/Shanghai`）。屏幕上的时间只写到分钟。`--compact` 保持单行格式不变，里面的 `avg` 是把本月到目前为止的字节摊到一天。

`-i`/`--interface` 支持用 `+` 合并查询多块已配置网卡（例如 `-i eth0+wg0`），会将所选网卡的今日、昨日、当前/上一周期及累计总流量累加输出（`all_time.since` 取所选网卡中最早出现数据的日期）。解析时会先按精确名称匹配已配置网卡（以兼容名称本身包含 `+` 的网卡），再按 `+` 拆分并拒绝空分段、重复网卡或未配置网卡（退出码 1）。合并查询中，只要任一所选网卡当前缺失就会标记 `missing = true`，线性估算以所选网卡中最新的游标时刻为锚点，且不展示服务核对段（服务归属仍仅限单个主网卡）。

加上 `--all` 时，按配置文件里的顺序一次列出所有已配置网卡，并在主网卡标题后标出 `[primary]`，各网卡共用列宽且保留缺失网卡提示。`--all --compact` 为每块网卡输出一行紧凑摘要；`--all --json` 输出带 `schema_version`（1）、`timezone`、`updated_at`、`anomalies`、`stale`（以及过期时的 `stale_age_seconds`）和 `interfaces` 数组的 JSON 对象，全局 `anomalies` 只出现在顶层而不在各网卡条目里重复。配置了 `[billing] monthly_quota_gib` 时，`--all` 仅在主网卡条目里展示全局配额（含表格 `quota:` 行、`--compact` 的配额字段与 `--json` 的 `quota` 字段），次要网卡省略配额段（`reset_day > 1` 时在 `--compact` 中仍保留 `period=...`）。开启服务统计时，`--all` 只在主网卡条目里展示服务核对和 `collect_health`，次要网卡省略服务段；当配置已关闭服务统计但采集进程尚未重启（`collect-health.json` 仍为 `ok` 或 `degraded`）或健康文件不可读时，`--all` 同样仅在主网卡条目里展示 `collect_health` 提示。`--all` 不能和 `-i`/`--interface` 同时使用（退出码 2）。

```text
eth0 (Asia/Shanghai, updated 2026-12-04 15:45)
  since: 2026-11-01
                    rx /         tx /      total /     avg rate /  estimated
  yesterday:  5.20 GiB /  10.40 GiB /  15.60 GiB / 189.33 KiB/s /         --
  today:      6.10 GiB /  12.32 GiB /  18.42 GiB / 340.66 KiB/s /  28.07 GiB
  2026-11:  180.00 GiB / 320.00 GiB / 500.00 GiB / 202.27 KiB/s /         --
  2026-12:   24.50 GiB /  49.65 GiB /  74.15 GiB / 246.08 KiB/s / 628.69 GiB
  all-time: 204.50 GiB / 369.65 GiB / 574.15 GiB /           -- /         --
```

`--compact` 适合放进巡检脚本。

```text
eth0 today=18.42 GiB (rx=6.10 GiB tx=12.32 GiB) month=74.15 GiB avg=20.28 GiB/d est=628.69 GiB
```

`--oneline` 输出无表头、分号分隔的固定 15 列原始字节单行（每块网卡一行），便于在无 `jq` 环境下用 `cut` 或 `awk` 直接提取字段；版本号固定为 `1`，无估算值时输出空字段，`missing` 和 `stale` 输出 `0` 或 `1`，`month_daily_avg_bytes` 取整为非负整数：

```text
1;interface;today_date;today_rx_bytes;today_tx_bytes;today_total_bytes;today_estimated_bytes;month_period;month_rx_bytes;month_tx_bytes;month_total_bytes;month_daily_avg_bytes;month_estimated_bytes;missing;stale
```

`--csv` 输出带固定 16 列表头的 RFC-4180 CSV（每块网卡一行，`--all --csv` 仅输出一次表头），字段均为原始字节，缺失的 `updated_at` 或估算值输出空单元格，`missing` 和 `stale` 输出 `0` 或 `1`：

```text
interface,timezone,updated_at,missing,stale,today_date,today_rx_bytes,today_tx_bytes,today_total_bytes,today_estimated_bytes,month_period,month_rx_bytes,month_tx_bytes,month_total_bytes,month_daily_avg_bytes,month_estimated_bytes
```

`--compact`、`--oneline`、`--csv` 和 `--json` 四者两两互斥（混用返回退出码 `2`），均可搭配 `--check-quota` 保持原有配额退出码（`0`/`3`/`4`）。

服务统计打开，并且查看的是主网卡时，表后面还有一段核对。配置里的每个 unit 占一行。数据文件里有、但当前配置没写的 unit 也会列出来。最后一行是 `unattributed`。它等于主网卡字节减去各服务字节，接收和发送分开算，今天和本月也分开。负数保留负号。单位仍是 `B`、`KiB`、`MiB`、`GiB`、`TiB`。下面这段只用来看排版和负的差额，和上面的网卡数字不是同一次采样。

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

`--json` 中 `today` 与 `month` 包含 `avg_rate_bps`（字节/秒，无有效观测时为 `null`），并可以多出 `yesterday`、`previous_month`、`all_time`、`quota`、`services`、`unattributed`、`stale_age_seconds` 和 `collect_health`。这些可选字段在不需要或无对应记录时不出现，`stale` 始终输出布尔值，`schema_version` 仍是 1。其中 `yesterday` 包含 `date`、收发/总字节与 `avg_rate_bps`，`previous_month` 包含 `month`（自然月为 `YYYY-MM`，自定义账单周期为 `YYYY-MM-DD..YYYY-MM-DD`）、收发/总字节与 `avg_rate_bps`，`all_time` 包含 `since`（该目标在 `<= today` 范围内最早出现数据的 `YYYY-MM-DD` 日期）与累计收发/总字节。在 `--all --json` 中，各网卡条目同样按各自数据包含 `yesterday`、`previous_month`、`all_time`，全局 `quota` 仅出现在主网卡条目里，次要网卡条目省略 `quota`（显式 `-i` 单目标或合并查询仍照常输出 `quota`）。服务统计关闭、查看的不是主网卡，或者这一期没有服务数据时，`services` 和 `unattributed` 不会出现；其中关闭服务统计时，若 `collect-health.json` 仍为 `ok` 或 `degraded`（尚未重启）或文件不可读，主网卡视图仍会输出 `collect_health`，而正常关闭态（`off` 或无健康文件）不输出。

如果 `current.json` 的最后更新时间距今超过 3 个采集周期（180 秒），`status` 标题会在更新时间后标出 `stale <时长>`，`--json` 会将 `stale` 设为 `true` 并附带 `stale_age_seconds`；还没有任何样本，或时间戳超前于当前系统时间时，不会误报过期。`--compact`（含 `--all --compact`）会在行尾按固定顺序追加健康度标记：目标网卡缺失时追加 `[missing]`，尚无任何采样时追加 `[no samples]`，数据过期时追加 `[stale <时长>]`（或 `[stale]`），与 `alert` 文本模式保持一致。

`collect-health.json` 里 `bpf` 为 `degraded` 或 `off`，或者 `bpf` 为 `ok` 但 `reason` 非空（例如 cgroup 扫描触及节点上限）时，服务段会先打印这个状态和原因；当配置已关闭 `services.enabled` 但 `collect-health.json` 仍为 `ok` 或 `degraded` 时，主网卡视图也会打印该状态并附带需执行 `systemctl restart netledger.service` 的提示（原原因非空时以 `"; "` 拼接保留），而正常 `off` 或无健康文件时保持静默。没有真实的服务字节时，不打印全是 0 的服务表。`--compact` 把同一条原因放在行尾，例如 `bpf=degraded (attach failed: clsact)` 或 `bpf=ok (...)`。原因是空的时候只写 `bpf=degraded` 或 `bpf=off`（开启服务统计且 `bpf=ok` 且原因为空时不输出）。原因里的换行和多余空白会并成一个空格，整行仍然只有一行。

### 2.5 `history`

查看按日、按周（ISO 8601）、按月或按年的历史。

```sh
netledger history                  # 默认最近 7 个自然日
netledger history -i eth0+wg0
netledger history --all
netledger history --all --months 6 --json
netledger history --days 30
netledger history --weeks 8
netledger history --months 6
netledger history --months 6 --csv
netledger history --months 6 --json
netledger history --years 3
netledger history --begin 2026-01-01 --end 2026-01-31
netledger history --begin 2026-01-01 --top 5
netledger history --top 10 --by-service --json
netledger history --by-service
netledger history --days 30 --by-service --csv
netledger history --days 30 --by-service --json
```

`-i`/`--interface` 同样支持用 `+` 合并查询多块已配置网卡（例如 `-i eth0+wg0`），按日、按周、按月或按年累加所选网卡流量，可与 `--days`、`--weeks`、`--months`、`--years`、`--begin`、`--end`、`--top`、`--json` 组合，但不能搭配 `--by-service`（退出码 1）。

加上 `--all` 时，按配置文件里的顺序一次读取数据文件并输出所有已配置网卡的历史表格（主网卡标题标出 `[primary]`，各网卡区块之间以空行分隔）；`--all --json` 输出包含 `schema_version`（1）、`timezone`、`updated_at`（尚无任何采样样本时为 `null`）、`granularity`、窗口字段、`stale`（以及过期时的 `stale_age_seconds`）和 `interfaces` 数组的 JSON 对象，数组内每条网卡记录均包含 `missing` 布尔值。`--all` 可与 `--days`、`--weeks`、`--months`、`--years`、`--begin`、`--end`、`--top`、`--json` 组合，但不能与 `-i`/`--interface` 或 `--by-service` 同时使用（退出码 2）。

`--days <N>`（`1..=3650`，默认 `7`）、`--weeks <N>`（ISO 8601 周，`1..=520`，周期标签为 `YYYY-Www`、表格首列表头为 `week`）、`--months <N>`（`1..=120`）和 `--years <N>`（自然年，`1..=10`，周期标签为 `YYYY`、表格首列表头为 `year`）四者两两互斥（混用时退出码为 2）。`--begin <YYYY-MM-DD>`、`--end <YYYY-MM-DD>` 和 `--top <N>` 用于按日历史的时间区间筛选和峰值排行，仅适用于按日统计，不能与 `--days`、`--weeks`、`--months` 或 `--years` 组合使用（混用时退出码为 2）：

- `--begin` 和 `--end` 接受严格的 `YYYY-MM-DD` 日期，按闭区间筛选数据。省略 `--end` 时默认截止到配置时区的当天；如果此时 `--begin` 晚于当天，命令会以退出码 1 失败。省略 `--begin` 时，从最早已有统计数据的年份开始查询。日期格式不合法或 `--begin` 晚于 `--end` 时，退出码为 2。
- `--top <N>`（`1..=3650`）按 `total_bytes` 降序返回流量最高的前 `N` 天（总字节相同时按日期降序排列），可单独使用，也可与 `--begin`、`--end`、`--by-service`、`--json` 组合。使用 `--top <N>` 时，表格末尾的 `total` 行与 JSON 的 `total` 字段只汇总实际返回的前 `N` 天（而非整个扫描区间）。
- `--csv` 输出带固定表头的 RFC-4180 CSV（原始字节，不输出 `total` 汇总行，便于电子表格直接求和；不能与 `--json` 混用，混用返回退出码 `2`）。默认表头为 `interface,granularity,period,rx_bytes,tx_bytes,total_bytes`；启用 `--by-service` 时表头为 `interface,granularity,period,unit,rx_bytes,tx_bytes,total_bytes`（网卡汇总行 `unit` 为空，服务行填 unit 名，未归因行填 `unattributed` 并保留有符号字节值）。查询窗口无数据时仍输出单行表头，`--all --csv` 按配置顺序输出各网卡记录且仅输出一次表头。
- `--json` 输出的 `schema_version` 仍为 1，包含 `updated_at`（尚无任何采样样本时为 `null`）、`missing`（目标网卡当前缺失时为 `true`；使用 `+` 合并查询时，任一所选网卡缺失即为 `true`）、`total`、`avg_rate_bps`（汇总有效周期秒数得到的平均字节/秒，无有效周期时为 `null`；每条 `rows[]` 与 `--by-service` 下的服务子行同样包含 `avg_rate_bps`）字段；当未指定 `--end` 和 `--top`、返回行包含当前未完结周期且 `current.json` 中所选网卡的最新游标时间落在当前周期内（已经过秒数大于 0）时，额外附带可选的 `estimated` 对象（`period`、`rx_bytes`、`tx_bytes`、`total_bytes`，其中 `period` 为当前未完结周期标签，`--all --json` 中按各网卡条目分别输出），否则省略该键。查询存在明确起止边界时附带 `window_start`、`window_end`（例如 `--days`、`--weeks`、`--months`、`--years`、`--begin`/`--end`，以及省略 `--end` 时默认截止到当天的 `--begin`）；对于未指定起始或结束边界的开放式查询（如单独使用 `--top <N>`，或只指定 `--end` 而不指定 `--begin`），未界定的一侧省略对应的 `window_start`/`window_end`。仅在指定对应选项时附带可选字段 `begin`、`end`、`top`。使用 `--begin` 或 `--end` 且未指定 `--top` 时，`limit` 反映实际返回的行数（范围内无数据时为 `0`），以保持 `schema_version` 1 的字段结构兼容。

默认只显示网卡，表格包含 `rx`、`tx`、`total` 和固定 IEC 1024 单位的 `avg rate` 四列（已结束周期按配置时区的完整周期秒数计算，当前进行中周期按最新游标观测时刻的已过秒数计算，无观测或 `unattributed` 子行显示 `--`）。配置了 `[billing]` 且 `reset_day > 1` 时，`--months` 会按 `reset_day` 对应的账单周期窗口分组并输出 `YYYY-MM-DD..YYYY-MM-DD` 标签，表格首列表头显示为 `cycle`；`reset_day = 1` 时保持 `YYYY-MM` 标签与 `month` 表头。标题行会标出查询窗口范围（例如 `eth0 daily 2026-12-16..2026-12-22 (UTC)`、`eth0 weekly 2026-W49..2026-W52 (UTC)`、`eth0 monthly 2026-07..2026-12 (UTC)`、`eth0 yearly 2024..2026 (UTC)`、`eth0 daily 2026-01-01..2026-01-31 (UTC, top 5)` 或仅指定 `--end` 时的 `eth0 daily through 2026-01-31 (UTC)`；未指定日期范围的 `--top <N>` 则显示为 `eth0 daily (UTC, top 5)`）。当数据文件尚无任何采样样本时，表格正文输出 `(no samples yet)`；已有样本但所查窗口内没有记录时，输出 `(no data)`，两者都会保留标题。当目标网卡（或 `+` 合并查询中的任一网卡）当前处于缺失状态时，无论查询窗口内是否有历史行，都会在该网卡区块末尾输出 `note: interface '<label>' is currently missing`（与 `status` 保持一致）。至少有一行数据时，表格末尾会输出分隔线和 `total` 汇总行，汇总实际返回行中网卡级别的 `rx`、`tx` 和 `total`（搭配 `--begin`/`--end` 时汇总区间内返回的所有天，搭配 `--top <N>` 时汇总返回的前 `N` 天）。在未指定 `--end` 和 `--top`、返回行包含当前未完结周期（按日、按周、按月含自定义 `reset_day` 账单周期、或按年）且 `current.json` 中所选网卡的最新游标时间落在当前周期内（已经过秒数大于 0）时，`total` 行下方会再输出一条分隔线和带周期限定的 `estimated (<period>)` 预测行（自定义 `reset_day > 1` 账单周期渲染为 `estimated (cycle)`），按当期已累计流量线性推算收发与总量（`avg rate` 列显示 `--`，`--by-service` 下仅基于主网卡当期流量推算，不重复计入服务行）；不满足条件（如指定了 `--end`/`--top`、当期无数据、游标缺失或停留在上一周期、或恰处于周期起始秒 `00:00:00`）时省略该分隔线与预测行。`--by-service` 可以和 `--days`、`--weeks`、`--months`、`--years`、`--begin`、`--end`、`--top` 一起用。每个周期先给主网卡，再给各服务和 `unattributed`，末尾的 `total` 仍只累加各周期的主网卡流量，不重复计算服务行。某一期没有服务数据时，这一期只保留网卡行。数据文件过期时，标题下面会输出过期警告行，`--json` 也会带出 `stale` 和 `stale_age_seconds`。加上 `--by-service` 时，如果 `collect-health.json` 存在非空的 `ok` 警告，或者 `bpf` 是 `degraded`、`off`，状态行也会打在标题下面、列名上面，内容和 `status` 相同。

服务统计关闭时，`--by-service` 的退出码是 1，并说明服务统计没打开。`-i` 指向非主网卡时，这个选项也会失败。服务字节只和主网卡核对。

### 2.6 `live`

实时查看网卡吞吐速率、包速率（`p/s`）与会话累计传输量，风格接近 `vnstat -l` / `vnstat -tr`。

```sh
netledger live
netledger live -i eth0
netledger live -i eth0 --mode transfer
netledger live -i eth0+wg0 --interval 2 --duration 6
netledger live --duration 300 --stream > live.log
netledger live --duration 3 --json
```

`live` 直接读取 `/proc/net/dev`、`/sys/class/net/<iface>/ifindex` 和 `CLOCK_BOOTTIME`，无需提权，不获取 `netledger.lock`，也不读写任何统计数据文件（即使 `data_dir` 尚无历史采样也能运行）。

- `-i, --interface <NAME>` 指定监控网卡，支持用 `+` 合并多块网卡（例如 `-i eth0+wg0`）。未指定时加载 `config.toml` 并使用主网卡；显式指定 `-i` 时允许脱离 `config.toml` 即席运行，也不要求网卡预先写入配置（未显式传入 `-c` 且默认配置存在时可选读取其时区，否则回退到系统时区或 UTC）。
- `--interval <SECS>` 采样间隔秒数，默认 `1`，范围 `1..=60`。
- `--duration <SECS>` 可选固定测量窗口秒数；到达后自动打印会话汇总并退出。
- `--mode <MODE>` 文本输出显示模式：`rate`（默认）在每行同时展示字节速率与包速率（`p/s`）；`transfer` 在每行同时展示字节速率与本次会话累计传输量（IEC 1024 单位）。非法值返回退出码 `2`。
- `--stream` 强制按行输出带本地时间戳的纯文本，关闭交互式 TTY 的单行原地刷新（不能与 `--json` 同时使用，退出码 `2`）。
- `--json` 输出换行分隔 JSON（NDJSON），每个采样周期输出一条 `type = "sample"` 记录（包含字节与包增量/速率及本次会话累计字节/包数），退出时输出一条 `type = "summary"` 汇总记录（包含字节与包速率极值/均值及总计），`schema_version` 为 `1`（若合并监控期间出现过局部采样，汇总记录会附带可选字段 `partial_samples`）。

在交互式终端（TTY 且 `TERM` 已设置、非空且不为 `dumb`）下，文本模式先打印标题行，随后在单行内原地刷新最新速率或状态，退出时换行并保留会话汇总；每个采样周期都会按最新终端列宽动态裁剪过长的局部告警或多网卡状态提示，在终端缩放后继续避免折行残影，如需查看完整状态说明可使用 `--stream` 或 `--json`。重定向到管道/文件、指定 `--stream`，或在 `TERM=dumb`、空 `TERM` / 未设置 `TERM` 的终端中运行时，自动回退为不输出 ANSI 控制符的流式文本，每条样本与状态行首均附带时间戳（`YYYY-MM-DD HH:MM:SS`）。

交互模式下收到 `SIGINT`（Ctrl+C）或 `SIGTERM` 会平稳退出，并输出本次会话 RX、TX 与总流量的字节速率（最小值、平均值、最大值）、累计字节以及包速率（`min`/`avg`/`max` `p/s`）与累计包数；若在采集到首个有效样本前退出，文本汇总会明确提示未采集到有效样本，而不输出全 `0 B/s` 表格。字节单位固定为 IEC 1024（`B`、`KiB`、`MiB`、`GiB`、`TiB` 及对应的 `/s`）。启动时若目标网卡未出现在 `/sys/class/net` 中，`live` 会先向 `stderr` 输出一条 `warning:` 提示并附带排序后的可用网卡列表（若能探测到），同时保持 `stdout` 的文本/交互式 TTY 单行刷新输出与 `--json` 的 NDJSON 流不受干扰。如果启动时或监控期间目标网卡缺失、`ifindex` 变化或字节/包任一计数器重置，`live` 会立即显示等待或重置状态并重建基线，避免静默等待或报告虚假尖峰；使用 `+` 合并多块网卡时，若启动阶段或采样期间有部分成员缺失或重置，文本模式同样会在启动等待提示、对应样本行尾部（`[partial: ...]`）以及会话汇总中明确标出局部状态。

### 2.7 `alert`

根据 `[billing]` 中配置的月度配额和预警阈值，评估主网卡或 `-i` 指定网卡在当前账单周期内的实际流量或线性预估流量，供 cron 或 systemd timer 巡检脚本使用。`alert` 只读数据文件，无需提权，也不调用 `bpf(2)`。

```sh
netledger alert
netledger alert --quiet
netledger alert --quiet --fail-on-unhealthy
netledger alert --estimate --json
netledger alert -i wg0
```

- `-i, --interface <NAME>` 指定已配置网卡（支持 `iface1+iface2` 合并），默认主网卡。
- `--estimate` 评估当前周期的线性预估期末流量（周期内尚无样本无法预估时回退到当前实际流量）。
- `--fail-on-unhealthy` 启用严格健康检查：当配额状态为 `ok` 且存在网卡缺失（`missing = true`）、尚无采样（`updated_at = null`）或数据过期（`stale = true`）时，以退出码 `1` 退出（`--json` 输出中的 `exit_code` 同步为 `1`）；若配额已达 `warning`（`3`）或 `exceeded`（`4`），仍优先返回配额退出码。
- `--quiet` 静默输出，仅通过退出码返回结果（不能与 `--json` 同时使用，退出码 `2`）。
- `--json` 输出结构化 JSON 报告（`schema_version` 为 `1`），包含与 `status` 对齐的健康度字段 `updated_at`（无样本时为 `null`）、`missing`、`stale` 及可选的 `stale_age_seconds`。

文本模式在配额状态之后按固定顺序追加健康度标记：目标网卡（或合并网卡中任一网卡）缺失时追加 `[missing]`，尚无任何采样时追加 `[no samples]`，数据过期时追加 `[stale <age>]`（或 `[stale]`）。默认不改变既有 `0/3/4` 配额退出码语义；需要无人值守严格巡检时显式加上 `--fail-on-unhealthy`。

未配置 `[billing] monthly_quota_gib` 时，`alert` 以退出码 `1` 报错退出。

### 2.8 `metrics`

以只读、无锁方式读取统计数据，并输出 Prometheus 0.0.4 文本格式指标，供标准输出管道或 `node_exporter` textfile collector 使用。`metrics` 无需提权，不监听任何端口，不调用 `bpf(2)`，也不获取 `netledger.lock`。

```sh
netledger metrics
netledger metrics -i eth0
netledger metrics -i eth0+wg0
netledger metrics --output /var/lib/node_exporter/textfile_collector/netledger.prom
```

- `-c, --config <PATH>` 指定配置文件路径（默认 `/etc/netledger/config.toml`）。
- `-i, --interface <NAME>` 仅导出指定已配置网卡（支持 `iface1+iface2` 合并）；未指定时导出配置中的全部网卡。传入未配置网卡时以退出码 `1` 报错并列出已配置网卡。
- `--output <PATH>` 通过同目录临时文件、`fsync`、显式 `0644` 权限、原子 `rename` 和目录 `fsync` 写入目标 `.prom` 文件，既避免 `node_exporter` 读到半写内容，也在严格 `umask`（如 `0027`、`0077`）下保持跨用户可读。`<PATH>` 必须是文件路径（例如 `<textfile_dir>/netledger.prom`），不能是目录路径；写盘成功时标准输出为空，传入目录、父目录不存在或目标不可写时以退出码 `1` 报错并给出恢复提示。

所有指标族均带 `# HELP` 与 `# TYPE` 声明，样本行不附带时间戳以兼容 `node_exporter` textfile collector，且仅使用低基数标签（已配置网卡名、已配置 `services.units` 与固定枚举状态）：

- 账本新鲜度：`netledger_ledger_updated_timestamp_seconds`、`netledger_ledger_stale`、`netledger_ledger_stale_age_seconds`。
- 网卡状态与流量（原始字节）：`netledger_interface_missing`（`gauge`）；按自然日或账单周期重置的 `netledger_interface_today_{rx,tx,total}_bytes`、`netledger_interface_cycle_{rx,tx,total}_bytes`（`gauge`）；以及建账以来的单调累计计数器 `netledger_interface_rx_bytes_total`、`netledger_interface_tx_bytes_total`、`netledger_interface_bytes_total`（`counter`，可直接用于 PromQL `rate()` 与 `increase()`，尚无历史样本时输出 `0`）。
- 可选配额（配置 `[billing] monthly_quota_gib` 时输出）：`netledger_quota_limit_bytes`、`netledger_quota_used_bytes`、`netledger_quota_used_ratio`、`netledger_quota_status{interface="...",status="ok|warning|exceeded"}`。
- 可选服务归属（启用 `[services] enabled = true` 且包含主网卡时输出）：`netledger_collect_bpf_status{status="ok|degraded|off|unreadable|unknown"}`，仅针对已配置 `services.units` 的 `netledger_service_{today,cycle}_{rx,tx}_bytes`，以及按方向保留负值的 `netledger_service_unattributed_{today,cycle}_{rx,tx}_bytes`。当存在有效采样且 eBPF 健康状态为 `ok` 时，即使当日或当期服务流量为 0（例如日切或周期重置后），仍为已配置 `services.units` 导出 `0` 并按主网卡流量补齐对应 `netledger_service_unattributed_*`；尚无采样或 eBPF 状态非 `ok` 时不伪造零值服务序列（已有历史服务字节仍照常导出），`services.units` 为空时不输出无样本的服务指标族。

配合 `node_exporter` textfile collector（`--collector.textfile.directory=/var/lib/node_exporter/textfile_collector`）使用时，可通过非特权 cron 或独立 systemd timer 每分钟原子刷新：

```cron
* * * * * netledger /usr/local/bin/netledger metrics --output /var/lib/node_exporter/textfile_collector/netledger.prom
```

### 2.9 `version` 与 `help`

查看版本信息和命令行帮助。

```sh
netledger version
netledger -V
netledger --version
netledger help
netledger help status
netledger -h
netledger --help
```

- `version`（全局选项 `-V` / `--version`）：输出版本号、commit 与构建时间并退出；`-V`/`--version` 不能与子命令或其他选项混用。
- `help [COMMAND]`（选项 `-h` / `--help`）：输出全局帮助或指定子命令的详细用法并退出。

## 3. 退出码

退出码 0 表示成功，或在 `alert` / `status --check-quota` 中表示流量低于预警阈值。`check-config` 只有警告时也是 0。网卡还没出现在 `/sys/class/net`、相对路径 `data_dir`、`data_dir` 尚不存在但最近的已存在上级目录可写、`services.units` 为空，以及 unit 暂未出现在 `/sys/fs/cgroup` 中，都属于这种情况。

退出码 1 表示失败。常见原因是配置错误、读写或权限失败、`/proc/net/dev` 不可读、`data_dir` 已存在但不能写、指定了未配置的网卡、未配置 `monthly_quota_gib` 时调用 `alert` 或 `status --check-quota`、`alert --fail-on-unhealthy` 在配额为 `ok` 时检测到网卡缺失/无样本/数据过期，或者在服务统计关闭、非主网卡上使用 `--by-service`。数据文件损坏、无法解析，或者 `schema_version` 不受支持时，`status`、`history`、`alert`、`metrics`、`sample` 和 `collect` 也会以 1 退出。程序不会跳过这个文件，也不会自动重建。

退出码 2 表示命令行参数或选项组合不合法。

退出码 3 表示在 `alert` 或 `status --check-quota` 中流量达到或超过配置的预警阈值（`warn_percent`），但尚未达到配额上限。

退出码 4 表示在 `alert` 或 `status --check-quota` 中流量达到或超过配置的月度配额上限（`monthly_quota_gib`）。
