# 架构设计与核心取舍

本文档以轻量 ADR（Architecture Decision Record）形式记录 `netledger` 的关键设计选择。每条记录明确写出结论、取舍原因、接受的代价与重估前提，作为后续功能演进与 AI 协作的长期护栏。

---

## ADR-1 聚焦自然日/月主机账本与服务分流，不做 `vnstat` 复刻与用户态抓包

- **决策**：`netledger` 聚焦轻量主网卡自然日/自然月流量账本底座（Phase 1）与 `vnstat` 原生缺失的按 systemd 服务 / cgroup v2 分流统计（Phase 2）。禁止采用 `libpcap` 等用户态逐包抓包方案；Phase 1 不引入自定义账单日、月度流量配额与超额告警逻辑。
- **原因与取舍**：低配个人 VPS（2 vCPU、约 4 GiB 内存）上，用户态抓包在高吞吐场景会引入额外内存拷贝、CPU 占用与丢包风险；当前目标宿主机均为不限流量且无自定义结算日需求，砍掉多余计费配置与周期日历复杂度，可保持底座极简并更快落地真正不可替代的服务级分流能力。
- **接受的代价**：不提供逐连接/源 IP 解析、不兼容 `vnstat` 数据库格式，Phase 1 不支持自定义结算日与月度配额告警。
- **重估条件**：若未来管理带自定义结算日或月流量配额的 VPS，再以向后兼容的可选配置段增量补齐（归入 Phase 3 / #8）；若需连接级排障，应作为独立工具实现。

## ADR-2 选用 Rust 单一 `musl` 静态二进制，克制第三方 crate

- **决策**：使用 Rust 实现，默认面向 `linux/amd64` 与 `linux/arm64` 构建 `musl` 静态单一二进制；严格控制第三方 crate 数量并保持纯 Rust 依赖树，零外部服务依赖。
- **原因与取舍**：纯 Rust + `musl`（借助 Rust 自带 `rust-lld` 与 self-contained musl 链接）无需外部 C 交叉编译器即可稳定产出零动态依赖的静态 ELF，直接拷贝到任意主流 Linux 发行版即可运行，同时为 Phase 2 集成 eBPF（如纯 Rust eBPF 生态）提供统一工具链与极低内存开销。
- **接受的代价**：相比标准库全包的 Go，Rust 需引入少量基础 crate（如序列化、CLI、时区），且编译耗时略高。
- **重估条件**：若某个核心功能必须依赖重型 C 库导致 `musl` 静态交叉编译不可维护，需单独评估静态链接方案或替代实现。

## ADR-3 周期采样由单一 `netledger.service` 常驻执行

- **决策**：周期采样由一直运行的 `netledger.service` 执行。它每 60 秒调用一次 `sample_once`。同一次调用写入网卡和服务的样本，共用一把 `flock` 和一个 `seq`。不再使用 `systemd timer`。也不再使用关机前补采单元。进程收到 `SIGTERM` 时，先把还没写盘的增量写入账本，然后退出。`sample_once` 只负责采样和写账。何时调用它由外部决定。手动命令 `netledger sample` 仍是单次采样，不进入这个常驻循环。
- **原因与取舍**：Phase 2 需要 eBPF 程序一直挂在内核里。cgroup 创建或销毁时，计数也要跟着更新。用 timer 拉起的进程一旦退出，这些挂载就消失了。因此改成一个常驻服务。这个进程在启动时决定是否统计服务，也在启动时决定要不要放弃能力。采样仍是每 60 秒一次。
- **接受的代价**：进程不再是采样完就退出。内存软限制是 `MemoryHigh=32M`。内存硬限制是 `MemoryMax=64M`。CPU 限额是 `CPUQuota=10%`。机器硬断电时，最后一段还没写盘的流量会丢掉。进程崩溃时，eBPF map 里的服务累计值也会丢掉。网卡计数在 `/proc/net/dev` 里，下次采样可以接上。仍不做亚秒级实时速率。那留给 Phase 3 的独立命令。
- **重估条件**：如果这台机器的内存或 CPU 配额不够，只调整这一个单元的限额。不要把周期采样再拆成多个单元。

## ADR-4 采用纯 Rust 两层 JSON 账本与 POSIX 原子替换，不引入 SQLite

- **决策**：账本存储采用纯 Rust 两层 JSON 结构，不引入嵌入式 SQLite：
  - `current.json`（约 400–800 字节）：保存各采集实体上次采样游标及当前活跃日累加值，每次采样原子更新。
  - `ledger-YYYY.json`：按年归档已完结的自然日桶，仅在跨自然日或显式 flush 时写入。
  - 写入端通过 `netledger.lock`（`flock`）互斥，落盘严格执行 `write(tmp) -> fsync(tmp) -> rename(tmp, target) -> fsync(dir)`；查询端无锁只读。
- **原因与取舍**：
  - 个人 VPS 账本 10 年数据仅数万条日桶（数百 KB），引入 `libsqlite3-sys` 会增加 C 跨平台静态编译负担、二进制体积以及 WAL 模式下只读查询的 `-shm` 权限坑。
  - 写盘开销经量化可控：单次 `current.json` 写入不足 1 个 4 KiB 块，含 ext4 元数据提交约 16–32 KiB，60s 周期折合每日约 25–45 MiB（约 0.8–1.3 GiB/月，IOPS 仅 0.017/s），与 `vnstatd` 及 `journald` 日常写入同量级；CPU 单次执行仅数毫秒（`< 0.01%`）。
- **接受的代价**：不具备任意复杂 SQL 即席查询能力；跨日查询需读取对应年份 JSON 并在内存聚合（毫秒级）。
- **重估条件**：如果低端云盘承受不了这么频繁的 `fsync`，把 `netledger collect` 的采样周期调到 3 到 5 分钟即可。现在仍每 60 秒写一次盘。这次不把周期改长。如果以后记录多到百万级，再评估紧凑二进制或嵌入式事务引擎。

## ADR-5 最小权限与安全边界

- **决策**：
  - Phase 1 全流程（采样与查询）以非 root 低权用户运行，仅读取 `/proc/net/dev`、`/sys/class/net/<iface>/ifindex` 与 `/proc/sys/kernel/random/boot_id`。
  - 默认不开放任何网络监听端口；若 Phase 3 增加 `/metrics`，强制校验仅允许绑定回环地址（`127.0.0.1`、`::1`）且仅暴露固定低基数指标。
  - `netledger.service` 的 bounding set 只有 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`。bounding set 是这个进程还能持有的能力上限。
  - `services.enabled = false` 时，进程读完配置就清空自己的能力。被清空的包括 ambient、effective、permitted、inheritable 和 bounding。清空之后它不能再加载 eBPF。
  - `services.enabled = true` 时，进程保留上面三项能力，用来把计数程序挂进内核。
  - `status`、`history`、`check-config`、`sample` 不持有这些能力，也不调用 `bpf(2)`。
- **原因与取舍**：账本会长期在公网 VPS 上自己运行。高权限只给 `netledger.service`。关闭服务统计后，这个进程自己丢掉全部能力。查询命令不需要这些能力。把程序挂到 cgroup 上需要 `CAP_NET_ADMIN`。在网卡出口挂上 clsact 也需要它。clsact 是挂在网卡上的过滤器，用来在出口给包计数。只给 `CAP_BPF` 和 `CAP_PERFMON` 完成不了这些挂载。
- **接受的代价**：采集单元比只读账本多持有 `CAP_NET_ADMIN`。`services.enabled = false` 之后，常驻进程不再持有任何 capability。
- **重估条件**：只有目标机器不能用 systemd 限制进程能力时，再另找办法收紧权限。

## ADR-6 计数器容错模型、单一 IEC 展示口径与离线确定性测试

- **决策**：
  - 仅面向现代 64 位 Linux（`linux/amd64`、`linux/arm64`，64 位内核字节计数器 `rtnl_link_stats64`），放弃 32 位历史计数器兼容逻辑。
  - 采样引擎结合 `boot_id`、`ifindex`（通用 `generation_id`）与单调时钟 `CLOCK_BOOTTIME` 区分正常递增、主机重启归零、网卡重建归零、64 位计数器回绕/异常重置（带单调速率上限护栏防驱动清零虚增）与网卡短暂缺失；采样间隔与速率校验用单调时钟，自然日分桶用显式 IANA 时区墙上时钟，跨日边界采样按时间比例分摊。
  - 展示单位固定对齐 `vnstat` 默认 IEC 1024 进制（`B`、`KiB`、`MiB`、`GiB`、`TiB`），不提供单位切换开关。
  - 通过抽象 `CounterSource` 与 `Clock` trait，确保全部边界场景在无 root、无公网环境下可 100% 离线确定性单测。
- **原因与取舍**：VPS 长期运行中重启、网卡重置与 NTP 校时是账本失真的主要根源；单一展示口径消除输出歧义，便于直接与 `vnstat` 并列对照。
- **接受的代价**：不提供十进制（`GB`/`TB`）输出切换选项。
- **重估条件**：若未来接入强依赖十进制展示的外部系统，可由调用方直接消费 `--json` 中的原始字节字段自行换算，不污染文本展示层。

## ADR-7 Phase 2（cgroup v2 / eBPF）归属、差额与查询时核对

- **决策**：
  - 账本继续使用 `EntityKey::Interface`、`EntityKey::Service` 和 `generation_id`。网卡的 `generation_id` 是 `ifindex`。服务的 `generation_id` 是该 unit 目录自己的 cgroup id。子目录的 cgroup id 不拿来当 `generation_id`。服务重启后，cgroup 计数从 0 开始，沿用 Phase 1 处理计数归零的办法。`schema_version` 保持 1。服务字节写入已有的 `cursors.services` 和日桶 `services`。
  - 主机总量以主网卡的 `/proc/net/dev` 为准。服务只统计经过这块主网卡的流量。`lo` 上的回环转发不记入服务，也不记入主网卡。主网卡计数里本来就没有这些回环字节。如果把回环也记进服务，同一段流量会在回环的两端各记一次。查询时用主网卡减去各服务，结果就会变成负数。
  - 内核用 `bpf_skb_cgroup_id` 读取这个包所属套接字的 cgroup。不用 `bpf_get_current_cgroup_id`。后者读的是当前正在运行的任务。收发包时，当前任务经常不是这个套接字所属的服务。用它来记账会记到错误的服务上。用户态用 `name_to_handle_at` 返回的 handle 字节得到同一个 cgroup id。不调用 `open_by_handle_at`。系统 unit 先找 `system.slice/<name>.service`。找不到时，再在 cgroup 根下按 unit 名查找。查找的层数和访问的目录数都有上限。不调用 `systemctl`。写入账本的键仍是配置里的 `*.service` 字符串。
  - 一个 unit 下面的子 cgroup 都记到这个 unit 的同一笔账上。从 unit 目录向下最多 8 层。每个 unit 最多保留 64 个 cgroup id。最多配置 32 个 unit。一个已配置 unit 的目录位于另一个已配置 unit 里面时，目录更深的那个拥有重叠的 id。同一个包只进入一个服务。unit 目录的 cgroup id 变了，表示这个服务的目录重建过。处理顺序是固定的。先用旧 id 和旧的累计字节调用 `sample_once`，把上次采样之后新增的字节写入账本。然后把这个 unit 的计数清零。之后只把新 id 下面重新从 0 累加的字节入账。
  - 查询时按方向相减。`unattributed_rx = primary_rx - Σ unit_rx`。`unattributed_tx` 用同样的办法计算。`Σ unit_rx` 是各服务接收字节之和。结果可以是负数。禁止把负数改成 0。`unattributed` 只在查询时计算。它不写入 `services`，也不写入日桶。
  - `status` 和 `history` 只在查看主网卡且 `services.enabled = true` 时展示服务段。`status` 按今天和本月分别列出各 unit 与带符号的 `unattributed`。`history` 默认仍是网卡表。加上 `--by-service` 后，每个周期才列出主网卡、各 unit 和 `unattributed`。归属关闭时，这个选项退出码为 1。`-i` 指向非主网卡时不附服务段。
  - 某一期的日桶里没有 `services` 时，JSON 省略 `services` 和 `unattributed`，文本也不打印服务段。关闭归属时，`status` 和 `history` 的 JSON 与只统计网卡时相同。
  - `collect-health.json` 的 `bpf` 为 `degraded` 或 `off` 时，查询在服务段位置打印 `reason`。这一期没有真实服务字节时，不编造全 0 的服务账。
  - `check-config` 在归属打开时只读检查 cgroup v2、内核是否至少 5.10、主网卡 ifindex，以及当前进程的能力位。能力位只作提示。`unprivileged_bpf_disabled`、`bpf_jit_enable` 和 BTF 记为 notes。这条命令不调用 `bpf(2)`。
  - 账本不把这些差额补回去。主网卡计数是链路层长度，包含以太网头。eBPF 使用的 `skb->len` 通常是网络层长度，不含这个以太网头。只看同一批包时，主网卡往往更大，`unattributed` 为正。VLAN 标签会多出额外字节。GSO 是内核先按一个大包计长度，再拆成多个小包发出。拆包前后的长度也不一样。没有套接字的内核包留在差额里。没有列入 `services.units` 的进程也留在差额里。eBPF 还没挂上时经过的流量同样留在差额里。服务如果记入了主网卡没有的字节，差额就是负数。把 `lo` 上的回环记进服务就是这种情形。
- **原因与取舍**：Phase 1 的键和日桶字段已经能放下服务字节，所以 `schema_version` 保持 1。`unattributed` 表示主网卡字节和服务字节对不上的部分。网卡多出来的以太网头通常让差额为正。服务多记了主网卡里没有的字节时，差额为负。两种结果都直接显示。账本里只保存实际读到的计数。
- **接受的代价**：各服务的字节加起来，不会和主网卡的字节逐字节相等。一个进程只在一个 cgroup 里。不能按 SNI 把一个前端进程拆成多本账。SNI 是 TLS 里的目标主机名。
- **重估条件**：如果要按 SNI 或按用户拆开同一个进程的流量，去读这个代理自己的计数器。不要放进 cgroup eBPF。

## ADR-8 服务计数的 eBPF 字节码嵌进 musl 二进制

- **决策**：
  - Cargo feature `ebpf` 默认关闭。关闭时不编译 BPF，也不链接 `aya`。
  - 打开时，`aya-ebpf` 编一份 `bpfel-unknown-none` ELF。`x86_64-unknown-linux-musl` 和 `aarch64-unknown-linux-musl` 两份静态二进制用 `include_bytes!` 嵌入同一份 ELF。目标机不另放 `.bpf.o`。用户态用 `aya` 加载。不链接 `libbpf`、`libelf`、`zlib` 或 `libbpf-rs`。
  - 程序只放行。`cgroup_skb/ingress` 返回 1。`sched_cls` 出口返回 `TC_ACT_OK`（0）。不丢包，不改写，不重定向。
  - 两个程序先用 `bpf_skb_cgroup_id`（helper 79）读套接字的 cgroup。map 没有这个 id 时，从绝对层级 8 到 1 调用 `bpf_skb_ancestor_cgroup_id`，最多 8 次。比套接字更深的层级返回 0，跳过。先命中更深的 unit。层级 0 是 cgroup 根，这次回溯不从根开始。禁止 `bpf_get_current_cgroup_id`（helper 80）和 `bpf_get_current_ancestor_cgroup_id`。
  - 入口只在 `ingress_ifindex` 等于只读配置 map 里的主网卡 ifindex 时，把 `skb->len` 加到 rx。ifindex 不写进字节码。配置值是 0 时表示用户态还没写入，入口不加字节。出口程序挂在主网卡上，回环包不会进入这个程序，程序内部不再看 ifindex。
  - `PERCPU_ARRAY` 有 32 个槽，每槽是 `{rx: u64, tx: u64}`。`HASH` 把 `cgroup_id` 映到槽号，最多 256 条。用户态把各 CPU 的值相加。不把 link pin 到 bpffs。
  - `netledger collect` 是常驻采样进程。`services.enabled = true` 可以通过配置校验。
  - `enabled = false` 时，进程读完配置、进入循环之前，用 `prctl` 和 `capset` 清空全部 capabilities。之后每 60 秒只读 `/proc/net/dev`，不调用 `bpf(2)`。`collect-health.json` 里 `bpf` 为 `off`。
  - `enabled = true` 时，内核至少 5.10，并且 cgroup v2 是统一挂载，才把 `cgroup_skb/ingress` 挂到 cgroup 根，把出口挂到主网卡的 clsact（`ffff:`）。clsact 不存在才创建。只加本进程的一个 filter。退出或崩溃后下次启动，只摘自己的 filter，不删 clsact。检查和删除不是同一次操作，删 qdisc 可能带走别人刚加上的 filter。不替换根 qdisc，不改 `mq`、`fq`，也不写拥塞控制。内核 6.6 及以上的 tcx 只是可选项，默认仍是 clsact。
  - 程序刚挂上时立刻采样一次。新 map 从 0 开始。旧游标还留着上一轮的累计值时，这次按计数归零处理，游标改到新 map 的当前值。之后的增量才入账。这样进程重启不会把新一轮流量少算。
  - 放弃能力时，先清 ambient，再丢掉 bounding set，最后才把 effective、permitted、inheritable 清零。bounding set 的删除需要 `CAP_SETPCAP`，必须发生在 `capset` 之前。进程本来就没有这些能力时，`EPERM` 不阻止网卡采样。
  - 没打开 `ebpf` feature、内核过旧、不是统一 cgroup v2，或挂载失败时，`bpf` 写 `degraded` 并记下原因。进程不退出，继续采主网卡，每 60 秒重试。
  - 每次落盘都是一次 `sample_once`。60 秒、cgroup 销毁或 unit id 变化、以及 `SIGTERM` 都会触发。`SIGTERM` 先落盘，再卸下 BPF，然后退出。
  - `collect-health.json` 和账本放在同一目录，写入顺序是 `tmp -> write -> fsync -> rename -> dir fsync`。字段是 `schema_version`、`bpf`、`reason`、`updated_at`。它不进入账本 `seq`。改 `enabled` 或 `units` 要重启进程。没有 reload。
- **原因与取舍**：字节码跟二进制走，目标机不用另放文件，也不用装 LLVM。默认构建仍用现在的 stable 工具链。helper 80 在软中断里读到的是当时正在跑的任务，不是套接字所属的服务。
- **接受的代价**：打开 feature 的构建要单独的 nightly 和固定版本的 `bpf-linker`。内核 map 最多放 256 个 cgroup id。用户态扫描一个 unit 时仍可看到更多 id，写入 map 时必须停在这个上限。
- **重估条件**：如果 `aya-ebpf` 在固定的 nightly 上编不过，只把 ELF 的生成改成 `clang -target bpfel`。加载仍用 `aya`。
