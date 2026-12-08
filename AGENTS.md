# AGENTS.md

本文件面向参与 `netledger` 开发的 AI 编程助手与维护者，定义不可破坏的架构边界、本地验证命令与协作流程。完整架构决策见 [docs/design.md](docs/design.md)。

## 项目定位

`netledger` 是面向低配个人 Linux VPS 的轻量网络流量统计工具，使用 Rust 实现并交付单一静态二进制。它不做 `vnstat` 的 1:1 复刻，而是分阶段交付主网卡自然日/自然月流量统计（Phase 1）以及基于 cgroup v2 按 systemd 服务分流统计与交叉核对（Phase 2）。

## 仓库结构

- `src/`：Rust 源码与离线单元测试。
- `deploy/`：单一 `netledger.service` 与示例配置。
- `scripts/`：多架构静态构建（`build-release.sh`）、Release 发布（`publish-release.sh`）、离线仓库检查（`verify-repo.sh`）、离线验证（`verify-e2e.sh`）、可选的真机 eBPF 冒烟（`verify-ebpf.sh`），以及 `scripts/tests/` 下的脚本测试。
- `docs/`：架构决策（`design.md`）及使用/部署文档。
- `.github/`：PR 模板与 GitHub Actions 流水线（`ci.yml`、`nightly.yml`、`release.yml`）。

## 硬性约束（修改代码时不可破坏）

1. **零外部服务依赖与克制第三方 crate**：不依赖外部数据库或消息队列；保持纯 Rust 依赖树（避免引入 C 库阻碍 `musl` 静态交叉编译），新增 crate 需有明确理由。Cargo feature `ebpf` 默认关闭。默认的 `cargo test`、`cargo clippy` 和 CI 的 `test` job 不安装 LLVM，不编译 BPF，也不链接 `aya`。打开该 feature 时，用 `aya` 加载、用 `aya-ebpf` 编译，不链接 `libbpf`、`libelf`、`zlib` 或 `libbpf-rs`。
2. **轻量低耗与禁止用户态抓包**：禁止 `libpcap`，也禁止在用户态逐包拷贝。周期采样只由一个 `netledger.service` 执行。`services.enabled = false` 时，进程一启动就放弃全部 capabilities，之后只读 `/proc/net/dev`，不加载 eBPF。`services.enabled = true` 时，字节在内核里用 eBPF 累加，用户态不逐包读取。
3. **最小权限与安全边界**：
   - Phase 1 必须支持非 root 运行，仅读取 `/proc/net/dev` 与 sysfs 计数器。
   - 默认不监听任何网络端口；若 Phase 3 引入 `/metrics`，必须强制校验仅允许回环地址（`127.0.0.1`、`::1`）且仅暴露固定低基数指标。
   - Phase 2 的高权限只放在 `netledger.service` 上。它的 bounding set 只有 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`。
   - `services.enabled = false` 时，进程启动后自己丢掉全部 capabilities。
   - `netledger.service` 只放行 `AF_NETLINK`（clsact 需要 netlink），不放行 `AF_INET` 与 `AF_INET6`，不监听端口。
   - `netledger.service` 设置有界 `LimitMEMLOCK=8M`，不用 `infinity`。Linux 5.10 把 BPF 内存记在 `RLIMIT_MEMLOCK`，非 root 默认 64 KiB 会让加载失败。
   - `status`、`history`、`check-config`、`sample` 不持有这些能力，也不调用 `bpf(2)`。
4. **统计准确性与原子落盘**：
   - 仅面向 64 位 Linux（`u64` 计数器），必须正确处理 64 位计数器回绕/异常归零、主机重启归零、网卡重建/短暂缺失与 NTP 墙上时钟跳变（采样间隔基于 `CLOCK_BOOTTIME`，归档分桶基于显式时区墙上时钟）。
   - 统计数据落盘必须保证崩溃一致性：`flock` 写互斥 + `tmp -> write -> fsync -> rename -> dir fsync`，查询端保持无锁只读。
5. **单一展示口径**：流量展示统一对齐 `vnstat` 默认 IEC 1024 进制（`B`、`KiB`、`MiB`、`GiB`、`TiB`），不增加展示单位切换逻辑。
6. **离线可测试**：计数器回绕、重启归零、跨自然日切分、NTP 跳变与月度统计汇总必须全部在无 root、无公网环境下通过确定性单元测试验证。
7. **禁止泄露私有信息**：代码、文档、脚本、测试、Commit、PR 与 Issue 中严禁出现真实个人域名、VPS 公网 IP、白名单 IP、自定义 SSH 端口或凭据，统一使用占位符。

## 本地构建、测试与冒烟验证

依赖环境为 Rust stable（`rustfmt`、`clippy`），多架构静态构建需安装 `x86_64-unknown-linux-musl` 与 `aarch64-unknown-linux-musl` target。全部测试离线运行，无需 root。

```sh
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --locked
./scripts/verify-repo.sh
./scripts/build-release.sh --smoke dist
./scripts/verify-e2e.sh dist/netledger-linux-amd64
```

默认 Clippy 带 `--workspace`，这样 `netledger-bpf-abi` 是检查目标。带 `ebpf` feature 的检查不加 `--workspace`，命令是 `cargo clippy --all-targets --features ebpf -- -D warnings`，因为该 feature 只定义在根包上。

`scripts/verify-ebpf.sh` 需要 root 和 `--ebpf` 二进制，不进入上述本地命令。`ci.yml`、`nightly.yml` 与 `release.yml` 都把 `ebpf-smoke` 当作硬门槛：失败会让流水线变红，并拦住 nightly 与 release 的发布。`ci.yml` 的 `publish-dry-run` 用只读 `contents: read` 与 `GH_TOKEN` 运行 `publish-release.sh --dry-run`，在打标签前拦住发布脚本的 `gh` 参数回归。离线对应检查由 `./scripts/verify-repo.sh` 运行 `scripts/tests/`（含 `test-publish-release.sh`）。

## Issue 驱动、分支与 PR 规范

- **Issue 驱动**：工作围绕 Roadmap Issue（#1）及其 sub-issues 拆解推进，逐项闭环，PR 正文使用 `Closes #<id>` 关联对应 sub-issue。
- **分支与提交**：基于最新 `main` 拉取分支（`feat/...`、`fix/...`、`docs/...`、`ci/...`、`chore/...`），禁止直接推送 `main`。
- **Rebase 与单 Commit**：PR 统一以 **rebase** 合入，且每个 PR 保持 **单个 commit**（修改反馈时使用 `git commit --amend` 或交互式 rebase 整理，不保留零散修补提交）。
- **Co-author 署名**：AI 助手可在 commit message 末尾添加 `Co-authored-by` 署名。
- **语言与精简风格**：文档（`README.md`、`AGENTS.md`、`docs/`）使用精简中文；commit message、PR 标题/正文与 GitHub Issue 使用精简英文。中文文档中提及工具或项目本身时直接写 `netledger`（`README.md` 与本文件首次介绍可写「轻量网络流量统计工具」）；提及磁盘持久化数据时写「统计数据」或「数据文件」（需要点名文件时写 `current.json` / `ledger-YYYY.json`），避免将 ledger 直译为中文名词。不改代码标识符、文件名和 CLI 参数。
- **ADR 同步**：若变更涉及安全边界、资源策略、数据文件格式或核心设计取舍，必须在同一 PR 中同步更新 [docs/design.md](docs/design.md)。该文件只记录架构决策与取舍：选定的方案、放弃的方案、安全与数据边界、接受的代价、重估条件。实现步骤、字段清单、运行时过程，以及 [docs/usage.md](docs/usage.md) 已有的命令、参数与退出码，不写入 ADR。
