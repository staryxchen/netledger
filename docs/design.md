# 架构设计与核心取舍

本文档以轻量 ADR（Architecture Decision Record）形式记录 `netledger` 的关键设计选择。每条记录明确写出结论、取舍原因、接受的代价与重估前提，作为后续功能演进与 AI 协作的长期护栏。

---

## ADR-1 定位为个人 VPS 流量账本，不做 `vnstat` 复刻与用户态抓包

- **决策**：`netledger` 专注两项 `vnstat` 原生缺失的能力——VPS 账单周期与配额核算（Phase 1）、按 systemd 服务 / cgroup v2 分流统计（Phase 2）。禁止采用 `libpcap` 等用户态逐包抓包方案。
- **原因与取舍**：低配个人 VPS（2 vCPU、约 4 GiB 内存）上，用户态抓包在高吞吐场景会引入额外内存拷贝、CPU 占用与丢包风险。聚焦网卡内核计数器（Phase 1）与内核态 eBPF 计数（Phase 2），能以极低开销直接解决账单预测与服务归因两个真实痛点。
- **接受的代价**：不提供逐连接、按源 IP 或应用层协议解析能力，也不兼容 `vnstat` 数据库文件格式。
- **重估条件**：若未来明确需要连接级排障能力，应作为独立抓包诊断工具实现，不混入常驻账本路径。

## ADR-2 选用 Rust 单一 `musl` 静态二进制，克制第三方 crate

- **决策**：使用 Rust 实现，默认面向 `linux/amd64` 与 `linux/arm64` 构建 `musl` 静态单一二进制；严格控制第三方 crate 数量并保持纯 Rust 依赖树，零外部服务依赖。
- **原因与取舍**：纯 Rust + `musl`（借助 Rust 自带 `rust-lld` 与 self-contained musl 链接）无需外部 C 交叉编译器即可稳定产出零动态依赖的静态 ELF，直接拷贝到任意主流 Linux 发行版即可运行，同时为 Phase 2 集成 eBPF（如纯 Rust eBPF 生态）提供统一工具链与极低内存开销。
- **接受的代价**：相比标准库全包的 Go，Rust 需引入少量基础 crate（如序列化、CLI、时区），且编译耗时略高。
- **重估条件**：若某个核心功能必须依赖重型 C 库导致 `musl` 静态交叉编译不可维护，需单独评估静态链接方案或替代实现。

## ADR-3 Phase 1 采用 `systemd timer`（60s）周期单次采样，保持 0 常驻内存

- **决策**：Phase 1 默认通过 `systemd timer` 每 60 秒触发一次 `netledger sample`，并配合 `systemd` 关机前补采服务，在正常关机前刷新最后一段增量；采样核心（`sample_once`）与调度外壳完全解耦。
- **原因与取舍**：单次采样常驻内存为 0 MiB（优于 `vnstatd` 的 ~0.9 MiB），复用了 systemd 的调度、日志与低权沙盒，无需维护常驻进程的保活与信号处理；60s 间隔下即便面对 32 位网卡计数器在百兆级流量也能安全避免单周期多次回绕。
- **接受的代价**：仅在非正常硬断电时会丢失最后一个 ≤60s 采样窗口内的增量；不支持亚秒级实时速率（留待 Phase 3 独立命令按需读取）。
- **重估条件**：进入 Phase 2 需要维护常驻 eBPF 挂载与 systemd cgroup 生命周期监听时，按需引入轻量 collector 进程并复用同一 `sample_once` 落盘引擎。

## ADR-4 采用纯 Rust 两层 JSON 账本与 POSIX 原子替换，不引入 SQLite

- **决策**：账本存储采用纯 Rust 两层 JSON 结构，不引入嵌入式 SQLite：
  - `current.json`（约 400–800 字节）：保存各采集实体上次采样游标及当前活跃日累加值，每次采样原子更新。
  - `ledger-YYYY.json`：按年归档已完结的自然日桶，仅在跨自然日或显式 flush 时写入。
  - 写入端通过 `netledger.lock`（`flock`）互斥，落盘严格执行 `write(tmp) -> fsync(tmp) -> rename(tmp, target) -> fsync(dir)`；查询端无锁只读。
- **原因与取舍**：
  - 个人 VPS 账本 10 年数据仅数万条日桶（数百 KB），引入 `libsqlite3-sys` 会增加 C 跨平台静态编译负担、二进制体积以及 WAL 模式下只读查询的 `-shm` 权限坑。
  - 写盘开销经量化可控：单次 `current.json` 写入不足 1 个 4 KiB 块，含 ext4 元数据提交约 16–32 KiB，60s 周期折合每日约 25–45 MiB（约 0.8–1.3 GiB/月，IOPS 仅 0.017/s），与 `vnstatd` 及 `journald` 日常写入同量级；CPU 单次执行仅数毫秒（`< 0.01%`）。
- **接受的代价**：不具备任意复杂 SQL 即席查询能力；跨日查询需读取对应年份 JSON 并在内存聚合（毫秒级）。
- **重估条件**：若低端云盘对 `fsync` 频率极度敏感，可先通过调整 timer 间隔至 3–5 分钟零代码降频；若 Phase 2 引入常驻 collector，可进一步改为“内存 60s 采样 + 5 分钟/关机落盘”；若未来数据维度扩张到百万级记录，再评估紧凑二进制或嵌入式事务引擎。

## ADR-5 最小权限与安全边界

- **决策**：
  - Phase 1 全流程（采样与查询）以非 root 低权用户运行，仅读取 `/proc/net/dev`、`/sys/class/net/<iface>/ifindex` 与 `/proc/sys/kernel/random/boot_id`。
  - 默认不开放任何网络监听端口；若 Phase 3 增加 `/metrics`，强制校验仅允许绑定回环地址（`127.0.0.1`、`::1`）且仅暴露固定低基数指标。
  - Phase 2 的 eBPF 采集权限收口至最小 Linux capabilities（`CAP_BPF` / `CAP_PERFMON`），普通 CLI 查询始终保持零特权只读。
- **原因与取舍**：账本工具长期在公网 VPS 自动运行，权限最小化与零暴露端口可把潜在攻击面压到最低，并让外部监控脚本无需提权即可安全读取账单状态。
- **接受的代价**：Phase 2 需将高权限采集面与普通查询 CLI 做明确隔离，部署模板略多一个能力配置项。
- **重估条件**：仅当部署在无 systemd 能力隔离能力的特殊内核环境时，再评估替代提权收口方式。

## ADR-6 计数器容错模型、单一 IEC 展示口径与离线确定性测试

- **决策**：
  - 采样引擎结合 `boot_id`、`ifindex`（通用 `generation_id`）与单调时钟 `CLOCK_BOOTTIME` 区分正常递增、主机重启归零、网卡重建归零、32/64 位计数器回绕与网卡短暂缺失；采样间隔与速率校验用单调时钟，自然日/结算日分桶用显式 IANA 时区墙上时钟，跨边界采样按时间比例分摊。
  - 展示单位固定对齐 `vnstat` 默认 IEC 1024 进制（`B`、`KiB`、`MiB`、`GiB`、`TiB`），不提供单位切换开关；配置文件中的 `billing.quota` 兼容带单位输入（IEC/SI）并统一换算为精确字节。
  - 通过抽象 `CounterSource` 与 `Clock` trait，确保全部边界场景在无 root、无公网环境下可 100% 离线确定性单测。
- **原因与取舍**：VPS 长期运行中重启、网卡重置、NTP 校时与云厂商计费口径差异是账本失真的主要根源；单一展示口径消除输出歧义，便于直接与 `vnstat` 并列对照。
- **接受的代价**：不提供十进制（`GB`/`TB`）输出切换选项。
- **重估条件**：若未来接入强依赖十进制展示的外部系统，可由调用方直接消费 `--json` 中的原始字节字段自行换算，不污染文本展示层。

## ADR-7 Phase 2（cgroup v2 / eBPF）抽象预留与未归属流量核对

- **决策**：
  - 核心账本从 Phase 1 起统一使用 `EntityKey::Interface(String)` / `EntityKey::Service(String)` 与 `generation_id`（网卡对应 `ifindex`，systemd 服务对应 `cgroup_id`），服务重启导致的 cgroup 计数器归零直接复用 Phase 1 容错逻辑。
  - 日桶 schema 原生预留 `services` 映射（Phase 1 为空时省略），账单总额始终以 `primary` 主网卡为准。
  - Phase 2 通过 `cgroup_skb`（按主网卡 `ifindex` 过滤排除 `lo` 回环干扰）统计目标 unit 流量，并显式输出 `unattributed = primary_nic - sum(services)` 交叉核对差额。
- **原因与取舍**：前置抽象避免 Phase 2 重写账本引擎或迁移历史数据；显式展示未归属流量可防止内核协议栈、短生命周期进程或未纳入监控的服务形成账目黑盒。
- **接受的代价**：Phase 1 数据结构中保留少量面向多实体的泛化字段。
- **重估条件**：若内核 cgroup v2 统计口径与网卡链路层包头开销差异过大，将在 Phase 2 文档中明确 L3/L2 字节统计偏差说明。
