# 架构设计与核心取舍

本文档以轻量 ADR（Architecture Decision Record）形式记录 `netledger` 的关键设计选择。每条记录明确写出结论、取舍原因、接受的代价与重估条件，作为后续功能演进与 AI 协作的长期护栏。命令、字段和实现步骤见代码与 [使用指南](usage.md)，不写入 ADR。

---

## ADR-1 聚焦自然日/月主机流量与服务分流，不做 `vnstat` 复刻与用户态抓包

- **决策**：`netledger` 聚焦主网卡自然日/自然月流量统计（Phase 1），以及 `vnstat` 原生缺失的基于 cgroup v2 按 systemd 服务分流统计（Phase 2）。禁止采用 `libpcap` 等用户态逐包抓包；Phase 1 不引入自定义账单日、月度流量配额与超额告警。
- **原因与取舍**：低配个人 VPS（2 vCPU、约 4 GiB 内存）上，用户态抓包在高吞吐场景会引入额外内存拷贝、CPU 占用与丢包风险。目标宿主机不限流量，也没有自定义结算日，因此砍掉计费配置与周期日历，保持实现极简，并把力气放在服务级分流上。
- **接受的代价**：不提供逐连接或源 IP 解析，不兼容 `vnstat` 数据库格式。Phase 1 不支持自定义结算日与月度配额告警。
- **重估条件**：若未来管理带自定义结算日或月流量配额的 VPS，再以向后兼容的可选配置段增量补齐（归入 Phase 3 / #8）。连接级排障应作为独立工具实现。

## ADR-2 选用 Rust 单一 `musl` 静态二进制，克制第三方 crate

- **决策**：使用 Rust 实现，默认面向 `linux/amd64` 与 `linux/arm64` 构建 `musl` 静态单一二进制；严格控制第三方 crate 数量并保持纯 Rust 依赖树，零外部服务依赖。
- **原因与取舍**：纯 Rust + `musl`（借助 Rust 自带 `rust-lld` 与 self-contained musl 链接）无需外部 C 交叉编译器即可稳定产出零动态依赖的静态 ELF，直接拷贝到任意主流 Linux 发行版即可运行，同时为 Phase 2 集成 eBPF（如纯 Rust eBPF 生态）提供统一工具链与极低内存开销。
- **接受的代价**：相比标准库全包的 Go，Rust 需引入少量基础 crate（如序列化、CLI、时区），且编译耗时略高。
- **重估条件**：若某个核心功能必须依赖重型 C 库导致 `musl` 静态交叉编译不可维护，需单独评估静态链接方案或替代实现。

## ADR-3 周期采样由单一 `netledger.service` 常驻执行

- **决策**：周期采样只由一直运行的 `netledger.service` 执行，不再使用 `systemd timer`，也不再单独设置关机前补采单元。网卡与服务在同一次采样中写入，共用一把 `flock` 和一个 `seq`。手动 `netledger sample` 仍是单次采样，不进入常驻循环。
- **原因与取舍**：Phase 2 的 eBPF 程序必须留在内核里，cgroup 创建或销毁时计数也要跟着更新。timer 拉起的进程一旦退出，这些挂载就消失，所以改成常驻服务。是否统计服务、以及是否放弃能力，都在启动时决定；能力一旦清空，这个进程就不能再把程序挂进内核，运行中也不重新读取配置。正常关机时，常驻进程会先把未落盘的增量写完再退出，因此不再依赖单独的补采单元。采样间隔仍是 60 秒。
- **接受的代价**：常驻进程持续占用少量内存与 CPU（systemd 限额为 `MemoryHigh=32M`、`MemoryMax=64M`、`CPUQuota=10%`、`LimitMEMLOCK=8M`）。`LimitMEMLOCK` 保持有界，不用 `infinity`：Linux 5.10 把 BPF 内存记在 `RLIMIT_MEMLOCK`，非 root 默认 64 KiB 会让加载失败；5.11 起改记 memcg，这一限额仍然不放成无限。硬断电会丢掉最后一段尚未写盘的流量；进程崩溃时，eBPF map 里的服务累计值也会丢掉。网卡计数在 `/proc/net/dev`，下次采样可以接上。仍不做亚秒级实时速率，留给 Phase 3 的独立命令。
- **重估条件**：若这台机器的内存、CPU 或 5.10 上的锁页配额不够，只调整这一个单元的限额，不把周期采样再拆成多个单元。

## ADR-4 采用纯 Rust 两层 JSON 与 POSIX 原子替换，不引入 SQLite

- **决策**：统计数据采用纯 Rust 两层 JSON，不引入嵌入式 SQLite：
  - `current.json`（约 400–800 字节）：保存各采集实体上次采样游标及当前活跃日累加值，每次采样原子更新。
  - `ledger-YYYY.json`：按年归档已完结的自然日桶，仅在跨自然日或显式 flush 时写入。
  - 写入端通过 `netledger.lock`（`flock`）互斥，落盘严格执行 `write(tmp) -> fsync(tmp) -> rename(tmp, target) -> fsync(dir)`；查询端无锁只读。
- **原因与取舍**：
  - 个人 VPS 10 年的统计数据仅数万条日桶（数百 KB）。引入 `libsqlite3-sys` 会增加 C 跨平台静态编译负担、二进制体积，以及 WAL 模式下只读查询的 `-shm` 权限问题。
  - 写盘开销经量化可控：单次 `current.json` 写入不足 1 个 4 KiB 块，含 ext4 元数据提交约 16–32 KiB，60 秒周期折合每日约 25–45 MiB（约 0.8–1.3 GiB/月，IOPS 仅 0.017/s），与 `vnstatd` 及 `journald` 日常写入同量级；CPU 单次执行仅数毫秒（`< 0.01%`）。
- **接受的代价**：不具备任意复杂 SQL 即席查询能力；跨日查询需读取对应年份 JSON 并在内存聚合（毫秒级）。
- **重估条件**：若低端云盘无法承受每 60 秒一次的 `fsync`，可将采样周期调长至 3–5 分钟；若记录规模达到百万级，再评估紧凑二进制或嵌入式事务引擎。

## ADR-5 最小权限与安全边界

- **决策**：
  - Phase 1 的采样与查询以非 root 用户运行，仅读取 `/proc/net/dev`、网卡 `ifindex` 与 `boot_id`。
  - 默认不开放任何网络监听端口。若 Phase 3 增加 `/metrics`，强制仅允许绑定回环地址（`127.0.0.1`、`::1`），且仅暴露固定、低基数的指标。
  - `netledger.service` 的 bounding set 只有 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`。单元只放行 `AF_NETLINK`，不放行 `AF_INET` 与 `AF_INET6`。
  - `services.enabled = false` 时，进程读完配置就清空 ambient、effective、permitted、inheritable；持有 `CAP_SETPCAP` 时同时清空 bounding。`netledger.service` 不授予 `CAP_SETPCAP`。配合 `NoNewPrivileges=yes`，这些能力无法再恢复。之后不能加载 eBPF，只读 `/proc/net/dev`。
  - `services.enabled = true` 时保留上述三项，用来把计数程序挂进内核。
  - `netledger.service` 设置有界 `LimitMEMLOCK=8M`，不使用 `infinity`，也不提高主机默认的 memlock。
  - `status`、`history`、`check-config`、`sample` 不持有这些能力，也不调用 `bpf(2)`。
- **原因与取舍**：`netledger` 会长期在公网 VPS 上自行运行，因此高权限只给常驻采集进程。把程序挂到 cgroup 上，以及在主网卡出口挂上 clsact，都需要 `CAP_NET_ADMIN`。只给 `CAP_BPF` 和 `CAP_PERFMON` 完成不了这些挂载。clsact 的 qdisc 操作走 netlink，所以单元必须放行 `AF_NETLINK`；`RestrictAddressFamilies=none` 会让这次套接字创建失败，出口挂载一直停在 degraded。关闭服务统计后，进程清掉 ambient、effective、permitted 与 inheritable。查询命令只读数据文件，不需要这些能力。Linux 5.11 起 BPF 内存记入 memcg；5.10 仍记入 `RLIMIT_MEMLOCK`。单元以非 root 运行，默认 64 KiB 会让加载返回 `EPERM`。把 8 MiB 限额留在这个单元上，既能在 5.10 加载小 map，又不把主机锁页放成无限。
- **接受的代价**：采集进程比只读查询多持有 `CAP_NET_ADMIN`。关闭服务统计后，可用能力被清空；没有 `CAP_SETPCAP` 时 bounding 可能仍保留单元里的三项，但进程不能再使用。在 5.10 上，该进程最多锁住 8 MiB。
- **重估条件**：若 5.10 上的 map 超过 8 MiB 锁定额度，只提高这一单元的 `LimitMEMLOCK`，或放弃 5.10。只有目标机器不能用 systemd 限制进程能力时，再另找办法收紧权限。

## ADR-6 计数器容错模型、单一 IEC 展示口径与离线确定性测试

- **决策**：
  - 仅面向现代 64 位 Linux（`linux/amd64`、`linux/arm64`，64 位内核字节计数器 `rtnl_link_stats64`），放弃 32 位历史计数器兼容逻辑。
  - 采样引擎结合 `boot_id`、`ifindex`（通用 `generation_id`）与单调时钟 `CLOCK_BOOTTIME` 区分正常递增、主机重启归零、网卡重建归零、64 位计数器回绕/异常重置（带单调速率上限护栏防驱动清零虚增）与网卡短暂缺失；采样间隔与速率校验用单调时钟，自然日分桶用显式 IANA 时区墙上时钟，跨日边界采样按时间比例分摊。
  - 展示单位固定对齐 `vnstat` 默认 IEC 1024 进制（`B`、`KiB`、`MiB`、`GiB`、`TiB`），不提供单位切换开关。
  - 通过抽象 `CounterSource` 与 `Clock` trait，确保全部边界场景在无 root、无公网环境下可 100% 离线确定性单测。
- **原因与取舍**：VPS 长期运行中重启、网卡重置与 NTP 校时是统计失真的主要根源；单一展示口径消除输出歧义，便于直接与 `vnstat` 并列对照。
- **接受的代价**：不提供十进制（`GB`/`TB`）输出切换选项。
- **重估条件**：若未来接入强依赖十进制展示的外部系统，可由调用方直接消费 `--json` 中的原始字节字段自行换算，不污染文本展示层。

## ADR-7 Phase 2（cgroup v2 / eBPF）归属、差额与查询时核对

- **决策**：
  - 服务字节继续写入 Phase 1 已有的 `EntityKey::Service`、`cursors.services` 与日桶 `services`，`schema_version` 保持 1。网卡的 `generation_id` 是 `ifindex`。unit 重启或目录重建沿用 Phase 1 的计数归零模型。`generation_id` 只取该 unit 目录自身的 cgroup id，不取子目录 id。落盘键是配置里的 unit 字符串：`*.service` 与 `*.socket` 都接受，各占一行。目录解析优先 `system.slice/<unit>`；该路径没有 id 时，按目录名在 cgroup 树里做有界回退，取最浅的同名目录，因此目录可以不在 `system.slice/` 下。不把 `<name>.socket` 并进 `<name>.service`。
  - 主机总量以主网卡的 `/proc/net/dev` 为准。服务只统计经过这块主网卡的流量。`lo` 上的回环不记入服务，也不记入主网卡。
  - 内核用 `bpf_skb_cgroup_id` 读取包所属套接字的 cgroup，不用 `bpf_get_current_cgroup_id`。用户态用 `name_to_handle_at` 返回的 handle 得到同一个 cgroup id，不调用 `open_by_handle_at`，也不调用 `systemctl`。
  - 一个 unit 下的子 cgroup 都归到这个 unit。已配置的 unit 互相嵌套时，目录更深的那个拥有重叠的 id，同一个包只进入一个服务。
  - `unattributed` 只在查询时按方向计算：`unattributed_rx = primary_rx - Σ unit_rx`，`unattributed_tx` 同样计算。结果可以是负数，禁止改成 0。它不写回 `services`，也不写入日桶。
- **原因与取舍**：Phase 1 的键和日桶已经能放下服务字节，所以不升 `schema_version`。`bpf_get_current_cgroup_id` 读的是当前任务；收发包时，当前任务经常不是套接字所属的服务。回环流量会在两端各记一次，若再记进服务，主网卡减去各服务就会得到负数，因此排除 `lo`。数据文件只保存实际读到的计数。主网卡计数是链路层长度，含以太网头；eBPF 使用的 `skb->len` 通常是网络层长度。同一批包上，主网卡往往更大，`unattributed` 为正。VLAN 的额外字节、GSO 在拆包前后的长度差、没有套接字的内核包、未列入 `services.units` 的进程，以及 eBPF 尚未挂上时经过的流量，都留在这个差额里。服务若记入了主网卡没有的字节，差额为负。socket activation（如 Ubuntu 24.04 的 `ssh.socket`）通常把监听套接字放在 `system.slice/<name>.socket`。内核克隆已接受连接时（`sk_clone_lock` / `cgroup_sk_clone`）让子套接字继承监听套接字的 cgroup，流量因此留在 `.socket` 目录。`.socket` 与 `.service` 共用同一解析，不另写一套路径：优先路径已有 id 时，不再采用树里其余同名目录。两边各自重启，`generation_id` 不会互相归零。把 `.socket` 折进同名 `.service` 会把两条生命周期合成一行：socket 往往比 service 活得更久，无法决定该用哪一个目录 id，也和 `ss --cgroup` 对不上。
- **接受的代价**：各服务字节之和不会和主网卡逐字节相等。一个进程只在一个 cgroup 里，不能按 SNI 把同一个前端进程拆开。用户态扫描与内核 map 均有上限；未进入 map 且内核回溯祖先也未命中的 cgroup，对应流量才会留在 `unattributed`。统计 socket activation 的流量必须显式写入对应的 `*.socket`。只配置 `ssh.service` 时，这部分字节留在 `unattributed`。同名 `.service` 与 `.socket` 同时配置时各占一行，查询结果不会自动相加。有界回退找不到目录或超出搜索上限时，该 unit 本轮没有 id，对应流量留在 `unattributed`。优先路径已有 id 时，更深处的同名目录不参与。
- **重估条件**：若要按 SNI 或按用户拆开同一个进程的流量，去读这个代理自己的计数器，不要放进 cgroup eBPF。若需要把同名 `.socket` 与 `.service` 合成一行，再单独规定两边独立重启时的 `generation_id`。在此之前保持一行对应一个解析到的目录。若有界回退经常选错目录，再改为只认 `system.slice/<unit>`。

## ADR-8 服务计数的 eBPF 字节码嵌进 musl 二进制

- **决策**：
  - Cargo feature `ebpf` 默认关闭。关闭时不编译 BPF，也不链接 `aya`。打开时，`aya-ebpf` 编译一份 `bpfel-unknown-none` ELF，用 `include_bytes!` 嵌入 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl` 两份静态二进制。目标机不另放 `.bpf.o`。用户态用 `aya` 加载，不链接 `libbpf`、`libelf`、`zlib` 或 `libbpf-rs`。
  - 程序只放行：`cgroup_skb/ingress` 返回 1，出口 `sched_cls` 返回 `TC_ACT_OK`。不丢包，不改写，不重定向。
  - 主网卡 ifindex 放在只读配置 map 里，不写进字节码，因此同一份 ELF 可用于不同主机。出口程序挂在主网卡上，回环包不会进入。套接字 cgroup 的归属规则见 ADR-7。
  - 计数按 CPU 分开累加，用户态再求和，避免在收发包路径上做跨 CPU 原子操作。link 不 pin 到 bpffs，因此不依赖 bpffs 挂载。
  - 内核至少 5.10 且 cgroup v2 为统一挂载时，才把入口挂到 cgroup 根，把出口挂到主网卡的 clsact。clsact 不存在才创建。只添加、也只摘除本进程的 filter，不删除 clsact，不替换根 qdisc，也不修改 `mq`、`fq` 或拥塞控制。内核 6.6 及以上的 tcx 只是可选项，默认仍是 clsact。
  - 未打开 `ebpf`、内核过旧、不是统一 cgroup v2，或挂载失败时，记为 `degraded` 并留下原因。进程不退出，继续采集主网卡，并按采样周期重试。
  - 采集健康状态（`collect-health.json`）独立于主数据文件原子写入，不进入统计数据的 `seq`。
- **原因与取舍**：字节码跟二进制走，目标机不用另放文件，也不用安装 LLVM。默认构建仍使用现有的 stable 工具链。clsact 的检查和删除不是同一次操作，删掉 qdisc 可能带走其他程序刚加上的 filter，所以只动自己的 filter，也不替换根 qdisc。
- **接受的代价**：打开该 feature 的构建需要单独的 nightly 和固定版本的 `bpf-linker`。内核 map 最多存放 256 个 cgroup id。用户态扫描一个 unit 时仍可能看到更多 id，写入 map 时必须停在这个上限。
- **重估条件**：若 `aya-ebpf` 在固定的 nightly 上编不过，只把 ELF 的生成改成 `clang -target bpfel`。加载仍用 `aya`。
