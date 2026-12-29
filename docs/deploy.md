# 部署与运维指南

`netledger` 只安装一个常驻单元 `netledger.service`，由它运行 `netledger collect`。启动后会先写入一次初始基线，平时每 60 秒把已配置网卡的计数写入数据文件。eBPF 程序加载之后，如果某个 unit 的 cgroup id 变了，会马上再写一次。

默认 `services.enabled = false`。进程启动后丢掉全部 capabilities，只读 `/proc/net/dev`，不加载 eBPF。改成 `true` 以后，同一个单元保留 `CAP_BPF`、`CAP_PERFMON` 和 `CAP_NET_ADMIN`，按 cgroup v2 统计主网卡上各 systemd 服务的流量。查询命令不需要这些权限，也不监听端口。

## 1. 安装二进制和部署文件

### 从 GitHub Release 下载

没有 Rust 环境时，可以直接下载 `linux/amd64` 或 `linux/arm64` 静态二进制，并核对 `SHA256SUMS`。同时下载同一版本标签里的 `deploy/`。任何一步校验失败都会停下来，不会继续安装。

```sh
VERSION="v0.3.0"
case "$(uname -m)" in
  x86_64) ARCH="amd64" ;;
  aarch64) ARCH="arm64" ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
BIN="netledger-linux-${ARCH}"
BASE_URL="https://github.com/staryxchen/netledger/releases/download/${VERSION}"
SRC_URL="https://github.com/staryxchen/netledger/archive/refs/tags/${VERSION}.tar.gz"
TMP_DIR="$(mktemp -d)"

(
  set -euo pipefail
  curl -fsSL -o "${TMP_DIR}/${BIN}" "${BASE_URL}/${BIN}"
  curl -fsSL -o "${TMP_DIR}/SHA256SUMS" "${BASE_URL}/SHA256SUMS"
  (
    cd "${TMP_DIR}"
    awk -v bin="${BIN}" '$2 == bin || $2 == "*" bin { line = $0; n++ } END { if (n == 1) print line; else exit 1 }' SHA256SUMS | sha256sum -c -
  )
  chmod 0755 "${TMP_DIR}/${BIN}"
  "${TMP_DIR}/${BIN}" --version
  install -m 0755 "${TMP_DIR}/${BIN}" /usr/local/bin/netledger.new
  mv -f /usr/local/bin/netledger.new /usr/local/bin/netledger

  curl -fsSL -o "${TMP_DIR}/src.tar.gz" "${SRC_URL}"
  tar -xzf "${TMP_DIR}/src.tar.gz" -C "${TMP_DIR}"
) && cd "${TMP_DIR}/netledger-${VERSION#v}" || { rm -rf "${TMP_DIR}"; exit 1; }
```

如果本机安装了 GitHub CLI（`gh`），也可以在 `SHA256SUMS` 校验之后、执行或 `install` 之前额外验证构建来源证明（可选）；如果已经安装，也可以直接对 `/usr/local/bin/netledger` 验证：

```sh
gh attestation verify "${TMP_DIR}/${BIN}" --repo staryxchen/netledger
# 已安装时也可验证：
# gh attestation verify /usr/local/bin/netledger --repo staryxchen/netledger
```

做完第 2 节和第 3 节之后，再清理临时目录。

```sh
cd / && rm -rf "${TMP_DIR}"
```

### 在仓库里编译

在仓库根目录执行 `./scripts/build-release.sh --smoke dist`，然后安装。开发时要跑哪些检查，见 [AGENTS.md](../AGENTS.md)。

```sh
install -m 0755 dist/netledger-linux-amd64 /usr/local/bin/netledger
```

直接运行 `./scripts/build-release.sh` 时，二进制里没有 eBPF。GitHub Release 和 nightly 发布的 `linux/amd64`、`linux/arm64` 是用 `--ebpf` 把 ELF 嵌进去的。本地要打出同样的二进制，执行 `./scripts/build-release.sh --ebpf dist-ebpf`，再安装 `dist-ebpf/netledger-linux-amd64` 或对应的 `arm64` 文件。

### 可选：安装手册页与 Shell 补全脚本

仓库根目录的 `man/` 和 `completions/`，以及 GitHub Release 附带的 `netledger-man-completions.tar.gz`（已包含在 `SHA256SUMS` 与构建来源证明中），均提供标准手册页与 bash/zsh/fish 补全脚本。

如果从 Release 下载独立压缩包，可先校验再解压到临时目录：

```sh
curl -fsSL -o "${TMP_DIR}/netledger-man-completions.tar.gz" "${BASE_URL}/netledger-man-completions.tar.gz"
(
  cd "${TMP_DIR}"
  awk '$2 == "netledger-man-completions.tar.gz" || $2 == "*netledger-man-completions.tar.gz" { line = $0; n++ } END { if (n == 1) print line; else exit 1 }' SHA256SUMS | sha256sum -c -
)
tar -xzf "${TMP_DIR}/netledger-man-completions.tar.gz" -C "${TMP_DIR}"
```

在包含 `man/` 和 `completions/` 的目录中，按需安装到系统标准路径：

```sh
# 手册页（安装后可执行 man netledger）
install -D -m 0644 man/netledger.1 /usr/local/share/man/man1/netledger.1

# Bash 补全
install -D -m 0644 completions/netledger.bash /usr/share/bash-completion/completions/netledger

# Zsh 补全
install -D -m 0644 completions/_netledger /usr/local/share/zsh/site-functions/_netledger

# Fish 补全
install -D -m 0644 completions/netledger.fish /usr/share/fish/vendor_completions.d/netledger.fish
```

下面第 2 节和第 3 节都要在带有 `deploy/` 的目录里执行。

## 2. 创建系统用户和配置

先建立一个不能登录的系统用户 `netledger`，并用 `netledger init --write` 自动探测本机主网卡与时区，原子生成 `/etc/netledger/config.toml`（默认保持 `services.enabled = false`）。写盘前也可以先运行 `netledger init` 预览结果；如需覆盖默认值，可传入 `-i <NAME>`、`--timezone <IANA>` 或 `--data-dir <PATH>`。示例模板仍保留在 [deploy/config.toml.example](../deploy/config.toml.example) 供参考。

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin netledger || true
/usr/local/bin/netledger init --write
```

如果 `/etc/netledger/config.toml` 已存在，`--write` 会拒绝覆盖；确认需要覆盖时再加 `--force`。然后创建数据目录，并用 `netledger` 用户检查配置和数据目录。

```sh
install -d -o netledger -g netledger -m 0755 /var/lib/netledger
su -s /bin/sh netledger -c '/usr/local/bin/netledger check-config'
```

## 3. 启用 `netledger.service`

仓库里只有这一份单元文件，见 [deploy/netledger.service](../deploy/netledger.service)。

`ExecStart` 是 `/usr/local/bin/netledger -c /etc/netledger/config.toml collect --quiet`。`AmbientCapabilities` 和 `CapabilityBoundingSet` 只有 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`。`NoNewPrivileges=yes`，`ProtectControlGroups=no`，`MemoryDenyWriteExecute=yes`。

地址族只放行 `AF_NETLINK`。出口 clsact 要通过 netlink 安装。不放行 `AF_INET` 和 `AF_INET6`。进程不监听，也不向外连接。

内存和 CPU 限额是 `MemoryHigh=32M`、`MemoryMax=64M`、`CPUQuota=10%`。`LimitMEMLOCK` 是 8 MiB，不能写成无限。Linux 5.10 把 BPF 内存算在 `RLIMIT_MEMLOCK` 里，非 root 默认只有 64 KiB，加载会失败。5.11 起 BPF 内存改记到 memcg。

`ExecReload` 按顺序执行两步：先运行 `/usr/local/bin/netledger -c /etc/netledger/config.toml check-config` 同步校验配置，仅当退出码为 0 时再执行 `/bin/kill -HUP $MAINPID`；若配置存在语法或参数错误或 `data_dir` 不可写，`systemctl reload netledger.service` 会立即以非 0 退出码失败且不发送 `SIGHUP`。收到 `SIGHUP` 时，若仅修改了需重启生效的 `services.enabled` 或 `general.data_dir`（或无热重载项变更），采集进程只记录告警/提示日志并跳过多余落盘与 cgroup 扫描，不会误报已重载；若包含可热重载变更，则先把旧增量写盘，再原地重载 `interfaces`、`general.timezone` 和 `services.units`。`KillSignal=SIGTERM`，`TimeoutStopSec=15`，收到 `SIGTERM` 后先把当前增量写完再退出。

安装并启用。

```sh
install -m 0644 deploy/netledger.service /etc/systemd/system/netledger.service
systemctl daemon-reload
systemctl enable --now netledger.service
systemctl status netledger.service --no-pager
netledger status
```

`netledger collect` 在所有模式（默认关闭服务统计、eBPF 正常挂载或降级）下都会在启动时立即写入初始基线到 `current.json`，因此启用服务后紧接着运行 `netledger status` 即可看到更新时间与 0 增量基线，无需等待 60 秒；如果 `current.json` 损坏、`schema_version` 不兼容或 `data_dir` 不可写，进程会在启动阶段立即报错退出。

`services.enabled = false` 时，主进程的 `CapEff`、`CapPrm`、`CapAmb`、`CapInh` 都应为 0。`/var/lib/netledger/collect-health.json` 里的 `bpf` 为 `off`。

```sh
pid="$(systemctl show -p MainPID --value netledger.service)"
grep -E '^(CapInh|CapPrm|CapEff|CapAmb):' "/proc/${pid}/status"
```

要按服务统计时，把 `enabled` 改成 `true`，并写上 unit，例如 `edge-proxy.service` 和 `app.service`。Ubuntu 24.04 上 ssh 的流量在 `ssh.socket`，它和 `ssh.service` 各占一行。修改 `services.enabled` 或 `general.data_dir` 后需要执行 `systemctl restart netledger.service`；如果把 `services.enabled` 由 `false` 改为 `true` 或由 `true` 改为 `false` 后只执行了 `systemctl reload netledger.service` 而尚未重启，`netledger status`（含默认表格、`--compact`、`--json` 与 `--all` 的主网卡条目）会在健康状态里明确提示执行 `systemctl restart netledger.service`。之后再增删 `services.units`、调整网卡或时区时，可直接执行 `systemctl reload netledger.service`。重启后 `bpf` 应为 `ok`。`netledger status` 会在主网卡表后面给出各 unit 和 `unattributed`。挂载失败时 `bpf` 为 `degraded`。进程继续只统计已配置网卡，不会因为挂载失败而退出。

`netledger status` 和 `netledger history` 不加锁，只读数据文件。`/var/lib/netledger` 保持 `0755` 时，普通用户和巡检脚本可以直接查询。单元里已经设置了 `StateDirectoryMode=0755` 和 `UMask=0022`。

## 4. 从 Phase 1 的定时器升级

Phase 1 的 `netledger-sample.timer`、`netledger-sample.service` 和 `netledger-shutdown.service` 已经删除。现在由 `SIGTERM` 在退出前写盘，不再单独做关机补采。升级时先停掉同名残留单元，再启用 `netledger.service`。

```sh
systemctl disable --now netledger-sample.timer netledger-sample.service netledger-shutdown.service || true
rm -f /etc/systemd/system/netledger-sample.timer \
      /etc/systemd/system/netledger-sample.service \
      /etc/systemd/system/netledger-shutdown.service
install -m 0644 deploy/netledger.service /etc/systemd/system/netledger.service
systemctl daemon-reload
systemctl enable --now netledger.service
```

平时的写入间隔固定在二进制里，是 60 秒，不能再用 timer 的 drop-in 修改。eBPF 程序加载之后，cgroup id 变化会提前写入。这个提前写入同样不能用 timer 修改。

## 5. 升级、数据目录和 clsact

升级二进制时，先按第 1 节校验新版本，再用 `install` 和 `mv -f` 覆盖 `/usr/local/bin/netledger`，然后 `systemctl restart netledger.service`。正在运行的进程不会自己换成新文件。

如果把 `/etc/netledger/config.toml` 里的 `data_dir` 改成 `/var/lib/netledger` 以外的路径，要给 `netledger.service` 加 drop-in，放开那个目录的写入，例如 `ReadWritePaths=/srv/netledger`。

进程崩溃或退出后，主网卡上可能留下空的 clsact qdisc。它挂在 `ffff:`，不替换根 qdisc，也不修改 `mq`、`fq` 或拥塞控制。可以留着，下次启动会继续用。不要执行 `tc qdisc replace root`。

## 6. 可选的 eBPF 检查

`scripts/verify-ebpf.sh` 在本机检查服务统计有没有按预期加载。缺哪些依赖，脚本启动时会自己检查并报错。至少要有 root，或者同时具备 `CAP_BPF`、`CAP_PERFMON` 和 `CAP_NET_ADMIN`。还需要 `python3`、正在运行的 systemd、统一挂载的 cgroup v2，以及 `./scripts/build-release.sh --ebpf` 打出的二进制。BPF 那一部分还需要 `bpftool`、`tc` 和 `systemd-run`。

```sh
./scripts/build-release.sh --ebpf dist-ebpf
sudo ./scripts/verify-ebpf.sh dist-ebpf/netledger-linux-amd64
```

默认网卡是 `eth0`。没有 `eth0` 时，选用带 sysfs `device` 链接的第一块非回环网卡。也可以设置 `NETLEDGER_SMOKE_IFACE`。

## 7. 卸载

```sh
systemctl disable --now netledger.service || true
systemctl disable --now netledger-sample.timer netledger-sample.service netledger-shutdown.service || true
rm -f /etc/systemd/system/netledger.service \
      /etc/systemd/system/netledger-sample.timer \
      /etc/systemd/system/netledger-sample.service \
      /etc/systemd/system/netledger-shutdown.service
systemctl daemon-reload
rm -f /usr/local/bin/netledger

# 可选：如已安装手册页与 Shell 补全脚本，一并移除
rm -f /usr/local/share/man/man1/netledger.1 \
      /usr/share/bash-completion/completions/netledger \
      /usr/local/share/zsh/site-functions/_netledger \
      /usr/share/fish/vendor_completions.d/netledger.fish

# 可选：如需彻底删除配置、统计数据与系统用户
rm -rf /etc/netledger /var/lib/netledger
userdel netledger || true
```
