# 架构设计与核心取舍

这里记录 `netledger` 选定的做法、放弃的做法、安全和数据边界、接受的代价，以及什么情况下再改。命令、字段和实现步骤见代码与 [使用指南](usage.md)。

## ADR-1 统计自然日、自然月，并按服务拆开

### 做法

Phase 1 统计主网卡的自然日和自然月流量。Phase 2 用 cgroup v2 按 systemd 服务统计。这是 `vnstat` 本身没有的能力。用户态禁止用 `libpcap` 逐包抓包。Phase 3 通过可选的 `[billing]` 配置段补上自定义账单重置日（`1..=28`）、月度配额（IEC GiB）和只读告警检查，默认仍保持自然月且直接复用既有按日数据文件，不升高 `schema_version`，也不内置出站通知传输通道。

### 为什么

目标机器是低配个人 VPS，大约 2 个 vCPU、4 GiB 内存。高吞吐时，用户态抓包会多一次内存拷贝，占 CPU，也可能丢包。这些机器不按流量计费，也没有自定义结算日，所以 Phase 1 不做账单日和配额。

### 代价

不能按连接或源 IP 查看。不能读 `vnstat` 的数据库。Phase 1 没有自定义结算日，也没有月度配额告警。

### 什么时候重估

如果以后要管带自定义结算日或月流量配额的机器，再用可选配置补上，并保持旧数据能读。这项归到 Phase 3 的 #8。按连接排障应另外做工具。

## ADR-2 用一个 Rust `musl` 静态二进制

### 做法

用 Rust 实现。默认打出 `linux/amd64` 和 `linux/arm64` 的 `musl` 静态二进制。依赖保持纯 Rust，不连接外部数据库或消息队列。新增 crate 要有明确理由。

### 为什么

用 Rust 自带的 `rust-lld` 和 self-contained musl 链接，不需要另装 C 交叉编译器，就能得到没有动态库依赖的 ELF。拷到常见 Linux 发行版上即可运行。Phase 2 的 eBPF 也可以留在同一套 Rust 工具链里。

### 代价

序列化、命令行和时区需要少量 crate。编译时间比 Go 长。

### 什么时候重估

如果某项功能必须依赖很重的 C 库，导致 `musl` 静态交叉编译维持不下去，再单独评估静态链接或换实现。

## ADR-3 只由一个常驻的 `netledger.service` 采样

### 做法

周期采样只由一直运行的 `netledger.service` 做。不再用 systemd timer，也不再单独做关机前补采。网卡和服务在同一次采样里写入，共用一把 `flock` 和一个 `seq`。手动的 `netledger sample` 仍是采一次，不进入常驻循环。

### 为什么

Phase 2 的 eBPF 程序必须留在内核里。cgroup 创建或销毁时，计数也要跟着更新。timer 拉起的进程一退出，这些挂载就没了，所以改成常驻服务。要不要统计服务（`services.enabled`）、要不要丢掉权限，以及 `general.data_dir`，都在启动时决定，修改这些项必须重启 `netledger.service`；权限一旦清掉，进程在运行中绝不重新获取权限，也不尝试把程序挂进内核。其余运行配置（`interfaces`、`general.timezone`、`services.units`）支持通过两阶段 `ExecReload`（先运行只读 `netledger check-config` 同步校验，通过后再发送 `SIGHUP`）原地热重载：无热变更时直接短路跳过写盘与 cgroup 扫描，有热变更时先按旧配置把待提交增量写盘，最后原地切换并刷新监听与 eBPF 槽位（无效配置直接拒绝并保留旧配置）。正常关机时，常驻进程会先把还没写盘的增量写完再退出，且退出信号优先于重载信号，所以不再需要单独的补采单元。所有模式下，常驻进程启动时都会先写入一次初始基线，再进入平时每 60 秒写一次的周期，避免首次启动出现空白期或丢掉首分钟增量。eBPF 程序加载之后，如果某个 unit 的 cgroup id 变了，会马上写入当前计数，不等下一个周期。

### 代价

常驻进程一直占用少量内存和 CPU。systemd 限额是 `MemoryHigh=32M`、`MemoryMax=64M`、`CPUQuota=10%`、`LimitMEMLOCK=8M`。`LimitMEMLOCK` 保持有限，不用 `infinity`。Linux 5.10 把 BPF 内存算在 `RLIMIT_MEMLOCK` 里，非 root 默认 64 KiB 会让加载失败。5.11 起改记到 memcg，这个限额仍然不放成无限。

整机断电会丢掉最后一段还没写盘的流量。只是采集进程崩溃时，eBPF map 里的服务累计值会丢。网卡计数还在 `/proc/net/dev` 里，下次采样可以接上。实时速率由 Phase 3 的单独命令 `live` 提供，`collect` 仍只负责周期持久化。

### 什么时候重估

如果这台机器的内存、CPU，或 5.10 上的锁页配额不够，只改这一个单元的限额。不要把周期采样再拆成多个单元。

## ADR-4 用 JSON 文件落盘，不用 SQLite

### 做法

统计数据用纯 Rust 的 JSON，不引入 SQLite。

`current.json` 保存各采集对象的游标和当前这一天的累加值。每次落盘都原子更新它。

`ledger-YYYY.json` 按年保存已经结束的自然日。只有跨日时才写它。

跨日时先把要归档的日桶和下一份状态写进 `pending.json`，再写 `ledger-YYYY.json`，然后写 `current.json`，最后删除 `pending.json`。中断后按 `pending.json` 重做。

每个文件都先写临时文件并 fsync，再 rename 成正式文件，然后 fsync 目录。写入时用 `netledger.lock` 做 `flock`。查询不加锁。查询会把还没完成的 `pending.json` 合并进结果。

数据文件解析失败，或者 `schema_version` 不是 1 时，命令快速失败（包括 `collect` 启动首采阶段，而不是延迟到首个周期落盘）。不会跳过这个文件，也不会自动重建。

### 为什么

一台个人 VPS 上多年的日桶仍然很小。引入 `libsqlite3-sys` 会带上 C 库，`musl` 静态交叉编译更难，WAL 只读查询还会碰到 `-shm` 的权限问题。`pending.json` 把这一次要写的内容先记下来，避免年份文件已经写完、`current.json` 却还停在前一天。

### 代价

不能做任意 SQL。跨日查询要读对应年份的 JSON，在内存里汇总。

如果只是采集进程崩溃，主机没有重启，网卡的 ifindex 也没变，下次采样会用已经落盘的游标去读 `/proc/net/dev`，把还没写入的网卡增量补上。eBPF 里还没刷出来的服务计数会丢。整机断电时，这两部分都会丢。

### 什么时候重估

启动时固定做 1 次基线 fsync，平时 60 秒 fsync 一次。eBPF 程序加载之后，cgroup id 变化会再写一次。如果这些 fsync 太频繁，再把平时的周期调长。如果需要随意查询，或者日桶到了百万级，再考虑紧凑的二进制格式或嵌入式事务引擎。

## ADR-5 权限只给常驻采集进程

### 做法

Phase 1 的采样和查询以非 root 运行，只读 `/proc/net/dev`、网卡 `ifindex` 和 `boot_id`。

默认不监听任何端口。如果 Phase 3 增加 `/metrics`，只能绑 `127.0.0.1` 和 `::1`，并且只暴露固定的、基数很低的指标。

`netledger.service` 的 bounding set 只有 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`。单元只放行 `AF_NETLINK`，不放行 `AF_INET` 和 `AF_INET6`。

`services.enabled = false` 时，进程读完配置就清空 ambient、effective、permitted、inheritable。如果还持有 `CAP_SETPCAP`，同时清空 bounding。`netledger.service` 不授予 `CAP_SETPCAP`。加上 `NoNewPrivileges=yes`，这些权限不能再恢复。之后不能加载 eBPF，只读 `/proc/net/dev`。

`services.enabled = true` 时保留上面三项，用来把计数程序挂进内核。

`netledger.service` 把 `LimitMEMLOCK` 限在 8 MiB。不用 `infinity`，也不提高整机默认的 memlock。

`init`、`status`、`history`、`check-config`、`sample`、`live`、`alert`、`metrics` 不持有这些权限，也不调用 `bpf(2)`。

### 为什么

`netledger` 会长期在公网 VPS 上自己运行，所以高权限只给常驻采集进程。把程序挂到 cgroup 上，以及在主网卡出口挂上 clsact，都需要 `CAP_NET_ADMIN`。只给 `CAP_BPF` 和 `CAP_PERFMON` 完成不了这些挂载。clsact 的 qdisc 操作走 netlink，所以单元必须放行 `AF_NETLINK`。`RestrictAddressFamilies=none` 会让这次套接字创建失败，出口挂载会一直停在 degraded。关闭服务统计后，进程清掉 ambient、effective、permitted 和 inheritable。查询命令只读数据文件，不需要这些权限。

Linux 5.11 起，BPF 内存记入 memcg。5.10 仍记入 `RLIMIT_MEMLOCK`。单元以非 root 运行，默认 64 KiB 会让加载返回 `EPERM`。把 8 MiB 留在这个单元上，5.10 能加载小 map，又不会把整机的锁页放成无限。

### 代价

采集进程比只读查询多持有 `CAP_NET_ADMIN`。关闭服务统计后，进程能用的权限被清空。没有 `CAP_SETPCAP` 时，bounding 里可能还留着单元授予的三项，但进程不能再使用它们。在 5.10 上，该进程最多锁住 8 MiB。

### 什么时候重估

如果 5.10 上的 map 超过 8 MiB，只提高这一单元的 `LimitMEMLOCK`，或者不再支持 5.10。只有目标机器不能用 systemd 限制进程权限时，再另找办法收紧。

## ADR-6 计数器容错、IEC 单位和离线测试

### 做法

只面向 64 位 Linux，也就是 `linux/amd64` 和 `linux/arm64` 上的 `rtnl_link_stats64`。不再兼容 32 位历史计数器。

采样结合 `boot_id`、`ifindex`（作为 `generation_id`）和单调时钟 `CLOCK_BOOTTIME`，区分正常增长、主机重启归零、网卡重建归零、64 位回绕、异常重置，以及网卡短暂消失。异常重置带有单调速率上限，避免驱动清零被记成一次巨大的增长。采样间隔和速率校验用单调时钟。自然日用配置里的 IANA 时区。跨日那一次采样按时间比例分到两天。

展示单位固定为 `vnstat` 默认的 IEC 1024，也就是 `B`、`KiB`、`MiB`、`GiB`、`TiB`。没有单位切换开关。

`CounterSource` 和 `Clock` 这两个 trait 把计数器和时钟抽开，使回绕、重启、跨日和 NTP 跳变都能在没有 root、没有公网的环境里用确定性测试覆盖。

### 为什么

VPS 长期运行时，重启、网卡重置和 NTP 校时是统计失真的主要来源。单位只有一种，输出就不会和 `vnstat` 对不上口径。

### 代价

没有十进制的 `GB` 和 `TB` 输出。

### 什么时候重估

如果外部系统必须看十进制，调用方读取 `--json` 里的原始字节再换算。文本输出不改。

## ADR-7 服务字节、差额和查询时核对

### 做法

服务字节继续写入 Phase 1 已有的 `EntityKey::Service`、`cursors.services` 和日桶里的 `services`。`schema_version` 保持 1。网卡的 `generation_id` 是 `ifindex`。unit 重启或目录重建时，沿用 Phase 1 的计数归零规则。`generation_id` 只取这个 unit 自己的 cgroup id，不取子目录的 id。

落盘键就是配置里的 unit 字符串。`*.service` 和 `*.socket` 都可以，各占一行。目录先找 `system.slice/<unit>`。这条路径没有 id 时，再在 cgroup 树里按目录名做有限次查找，取最浅的同名目录，所以目录可以不在 `system.slice/` 下；但查找会直接跳过 `user.slice/`，inotify 也不监听 `user.slice/`，并且对 inotify 触发的重扫做最小间隔防抖。这样出于多用户安全考虑，明确排除 `user.slice/` 下的 systemd `--user` unit，防止普通本地用户伪造系统 unit 归属、耗尽搜索节点上限或制造重扫风暴。不把 `<name>.socket` 并进 `<name>.service`。

主机总量以主网卡的 `/proc/net/dev` 为准。服务只统计经过这块主网卡的流量。`lo` 上的回环不记入服务，也不记入主网卡。

内核用 `bpf_skb_cgroup_id` 读包所属套接字的 cgroup，不用 `bpf_get_current_cgroup_id`。用户态用 `name_to_handle_at` 返回的 handle 得到同一个 cgroup id。不调用 `open_by_handle_at`，也不调用 `systemctl`。

一个 unit 下面的子 cgroup 都算到这个 unit。已配置的 unit 互相嵌套时，目录更深的那个拥有重叠的 id，同一个包只进入一个服务。

`unattributed` 只在查询时按方向计算。`unattributed_rx` 等于主网卡接收字节减去各 unit 的接收字节，发送方向同样计算。结果可以是负数，不能改成 0。它不写回 `services`，也不写入日桶。

### 为什么

Phase 1 的键和日桶已经能放下服务字节，所以不升高 `schema_version`。`bpf_get_current_cgroup_id` 读的是当前任务。收发包时，当前任务常常不是套接字所属的服务，所以改读套接字的 cgroup。回环流量会在两端各记一次，再记进服务会把差额打成负数，所以排除 `lo`。`.socket` 和 `.service` 的生命周期各自独立，不合成一行。数据文件只保存读到的计数。`unattributed` 留到查询时再算。

### 代价

各服务字节加起来不会和主网卡逐字节相等。一个进程只在一个 cgroup 里，不能按 SNI 把同一个前端进程拆开。用户态扫描和内核 map 都有上限。没能进入 map、祖先回溯也没命中的 cgroup，对应流量留在 `unattributed`。

要统计 socket activation 的流量，必须把对应的 `*.socket` 写进配置。只配置 `ssh.service` 时，这部分字节留在 `unattributed`。同名的 `.service` 和 `.socket` 同时配置时各占一行，查询不会自动相加。`user.slice/` 下的 systemd `--user` unit 不会进入服务统计，对应流量留在 `unattributed`。有限次查找找不到目录，或者超出搜索上限时，这个 unit 本轮没有 id，流量留在 `unattributed`。优先路径已经有 id 时，更深处的同名目录不参与。

### 什么时候重估

如果要按 SNI 或按用户拆开同一个进程的流量，去读这个代理自己的计数器，不要放进 cgroup eBPF。如果要把同名的 `.socket` 和 `.service` 合成一行，先规定两边各自重启时 `generation_id` 怎么取。在此之前，一行对应一个解析到的目录。如果有限次查找经常选错目录，再改成只认 `system.slice/<unit>`。

## ADR-8 把 eBPF 字节码嵌进 `musl` 二进制

### 做法

Cargo feature `ebpf` 默认关闭。关闭时不编译 BPF，也不链接 `aya`。打开时，`aya-ebpf` 编译一份 `bpfel-unknown-none` ELF，用 `include_bytes!` 嵌进 `x86_64-unknown-linux-musl` 和 `aarch64-unknown-linux-musl` 两份静态二进制。目标机上不另放 `.bpf.o`。用户态用 `aya` 加载，不链接 `libbpf`、`libelf`、`zlib` 或 `libbpf-rs`。

程序只放行流量。入口 `cgroup_skb/ingress` 返回 1。出口 `sched_cls` 返回 `TC_ACT_OK`。不丢包，不改写，不重定向。

主网卡 ifindex 放在只读配置 map 里，不写进字节码，所以同一份 ELF 可以用于不同主机。出口程序挂在主网卡上，回环包不会进入。套接字属于哪个 cgroup，规则见 ADR-7。

计数按 CPU 分开累加，用户态再求和，避免在收发包路径上做跨 CPU 原子操作。link 不 pin 到 bpffs，所以不依赖 bpffs 挂载。

内核至少 5.10，并且 cgroup v2 是统一挂载时，才把入口挂到 cgroup 根，把出口挂到主网卡的 clsact。clsact 不存在才创建。只添加、也只摘除本进程的 filter。不删除 clsact，不替换根 qdisc，也不修改 `mq`、`fq` 或拥塞控制。内核 6.6 及以上的 tcx 只是可选项，默认仍是 clsact。

没打开 `ebpf`、内核过旧、不是统一的 cgroup v2，或者挂载失败时，记为 `degraded` 并留下原因。进程不退出，继续采集主网卡，并按采样周期重试。

采集健康状态写在 `collect-health.json`，单独原子写入，不进入统计数据的 `seq`。

### 为什么

字节码跟着二进制走，目标机不用另放文件，也不用安装 LLVM。默认构建仍用现有的 stable 工具链。clsact 的检查和删除不是同一次操作。删掉 qdisc 可能带走其他程序刚加上的 filter，所以只动自己的 filter，也不替换根 qdisc。

### 代价

打开这个 feature 的构建需要单独的 nightly 和固定版本的 `bpf-linker`。每个 unit 在用户态保留的 cgroup id 有自己的上限。所有 unit 共用一个内核 map 上限，写满就停止。

### 什么时候重估

如果 `aya-ebpf` 在固定的 nightly 上编不过，只把 ELF 的生成改成 `clang -target bpfel`。加载仍用 `aya`。
