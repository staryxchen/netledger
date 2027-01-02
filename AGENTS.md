# AGENTS.md

这份文件写给参与 `netledger` 开发的 AI 编程助手和维护者。它规定不能破坏的架构边界，以及 Issue、分支和 PR 怎么做。架构决策的全文在 [docs/design.md](docs/design.md)。本地开发可先运行 `./scripts/install-hooks.sh` 启用提交前钩子（`.githooks/pre-commit`），每次提交自动运行 `cargo fmt --check`、`cargo fmt --check --manifest-path netledger-ebpf/Cargo.toml`、`cargo clippy --workspace --all-targets --locked -- -D warnings` 和 `./scripts/verify-repo.sh`。改脚本或流水线后，可在本地运行 `shellcheck -x scripts/*.sh scripts/tests/*.sh .githooks/pre-commit completions/netledger.bash`、`actionlint .github/workflows/*.yml`，或用 `NETLEDGER_REQUIRE_LINTERS=1 ./scripts/verify-repo.sh` 强制要求 `python3`（Python 脚本语法检查）、`shellcheck`、`actionlint`、手册页检查以及 `zsh` 和 `fish` 补全语法检查。完整的 CI 检查（包括 `cargo test --locked` 和按 `Cargo.toml` 中 `rust-version` 执行的 `cargo +<rust-version> check --workspace --all-targets --locked` MSRV 检查）以 [`.github/workflows/ci.yml`](.github/workflows/ci.yml) 为准。其他流水线在 [`.github/workflows/`](.github/workflows/)。

## 项目是做什么的

`netledger` 是给低配个人 Linux VPS 用的轻量网络流量统计工具。它用 Rust 写成一个静态二进制。Phase 1 统计主网卡的自然日和自然月。Phase 2 用 cgroup v2 按 systemd 服务拆分主网卡流量，并和主网卡核对。

## 仓库里有什么

`src/` 放 Rust 源码和离线单元测试。`tests/` 放计数逻辑的确定性不变量测试。`netledger-bpf-abi/` 是工作区成员，放用户态和 eBPF 程序共用的边界常量。`netledger-ebpf/` 不在工作区成员里，放用 `aya-ebpf` 编译、只放行的服务计数程序。`deploy/` 放 systemd 单元和示例配置。`man/` 放静态手册页 `netledger.1`。`completions/` 放 Bash、Zsh、Fish 静态补全脚本。`scripts/` 放构建、发布、钩子安装和离线检查。`.githooks/` 放受版本控制的 Git 钩子。`docs/` 放架构决策，以及使用、部署文档。`.github/` 放 PR 模板和 GitHub Actions 流水线。

## 不能破坏的约束

1. 不依赖外部数据库或消息队列。依赖树保持纯 Rust，避免 C 库挡住 `musl` 静态交叉编译。新增 crate 要有明确理由。Cargo feature `ebpf` 默认关闭。默认的 `cargo test`、`cargo clippy` 以及 CI 的 `test`、`msrv` job 不安装 LLVM，不编译 BPF，也不链接 `aya`。打开这个 feature 时，用 `aya` 加载，用 `aya-ebpf` 编译，不链接 `libbpf`、`libelf`、`zlib` 或 `libbpf-rs`。

2. 禁止 `libpcap`，也禁止在用户态逐包拷贝。周期采样只由一个 `netledger.service` 执行。`services.enabled = false` 时，进程一启动就丢掉全部 capabilities，之后只读 `/proc/net/dev`，不加载 eBPF。`services.enabled = true` 时，字节在内核里用 eBPF 累加，用户态不逐包读取。

3. Phase 1 必须能以非 root 运行，只读 `/proc/net/dev` 和 sysfs 计数器。默认不监听任何端口。如果 Phase 3 做 `/metrics`，必须只允许 `127.0.0.1` 和 `::1`，并且只暴露固定的、基数很低的指标。

   Phase 2 的高权限只放在 `netledger.service` 上。它的 bounding set 只有 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`。`services.enabled = false` 时，进程启动后自己丢掉全部 capabilities。

   `netledger.service` 只放行 `AF_NETLINK`，因为 clsact 需要 netlink。不放行 `AF_INET` 和 `AF_INET6`，不监听端口。`LimitMEMLOCK` 设成 `8M`，不用 `infinity`。Linux 5.10 把 BPF 内存算在 `RLIMIT_MEMLOCK` 里，非 root 默认 64 KiB 会让加载失败。

   `init`、`status`、`history`、`check-config`、`sample`、`live`、`alert`、`metrics` 不持有这些权限，也不调用 `bpf(2)`。

4. 只面向 64 位 Linux 的 `u64` 计数器。必须正确处理 64 位回绕、异常归零、主机重启归零、网卡重建或短暂消失，以及 NTP 引起的墙上时钟跳变。采样间隔用 `CLOCK_BOOTTIME`。按日归档用配置里写明的时区。统计数据落盘必须能在崩溃后保持一致。写入时用 `flock` 加锁。每个文件先写临时文件并 fsync，再 rename 成正式文件，然后 fsync 目录。查询不加锁，只读。

5. 流量展示对齐 `vnstat` 默认的 IEC 1024，单位是 `B`、`KiB`、`MiB`、`GiB`、`TiB`。不要加单位切换。

6. 计数器回绕、重启归零、跨自然日切分、NTP 跳变和月度汇总，都必须能在没有 root、没有公网的环境里用确定性单元测试验证。

7. 代码、文档、脚本、测试、commit、PR 和 Issue 里不能出现真实个人域名、VPS 公网 IP、白名单 IP、自定义 SSH 端口或凭据。例子一律用占位符。

## Issue、分支和 PR

工作围绕 Roadmap Issue（#1）和它的 sub-issue 推进，做完一项关一项。PR 正文用 `Closes #<id>` 关联对应的 sub-issue。

从最新的 `main` 拉分支，名字用 `feat/...`、`fix/...`、`docs/...`、`ci/...` 或 `chore/...`。不要直接推 `main`。

PR 用 rebase 合入。每个 PR 只留一个 commit。根据反馈修改时，用 `git commit --amend` 或交互式 rebase 整理，不要留一串修补提交。

AI 助手可以在 commit message 末尾加 `Co-authored-by`。

`README.md`、`AGENTS.md` 和 `docs/` 用简洁的中文。commit message、PR 标题、PR 正文和 GitHub Issue 用简洁的英文。提到这个工具时写 `netledger`。`README.md` 和本文件第一次介绍时，可以写「轻量网络流量统计工具」。提到磁盘上的数据时，写「统计数据」或「数据文件」。需要点名文件时写 `current.json` 或 `ledger-YYYY.json`。不要把 ledger 直译成中文名词。不要改代码标识符、文件名和 CLI 参数。

如果改动涉及安全边界、资源策略、数据文件格式或核心取舍，必须在同一个 PR 里更新 [docs/design.md](docs/design.md)。那份文件只记录选定的方案、放弃的方案、安全与数据边界、接受的代价和重估条件。实现步骤、字段清单、运行过程，以及 [docs/usage.md](docs/usage.md) 里已有的命令、参数和退出码，不要写进 ADR。

如果改动涉及 CLI 子命令、参数、退出码或默认路径，必须在同一个 PR 里同步更新 `man/netledger.1`、`completions/` 和 [docs/usage.md](docs/usage.md)。
