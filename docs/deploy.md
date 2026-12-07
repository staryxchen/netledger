# 部署与运维指南

`netledger` 只安装一个常驻单元 `netledger.service`，每 60 秒执行 `netledger collect`。默认 `services.enabled = false`：进程启动后放弃全部 capabilities，只读 `/proc/net/dev`，不加载 eBPF。改成 `true` 后，同一单元保留 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`，按 cgroup v2 统计主网卡上各 systemd 服务的流量。查询命令不需要这些能力，也不监听端口。

## 1. 安装二进制与部署模板

### 方式 A：从 GitHub Release 下载静态二进制（推荐）

无 Rust 环境的 Linux 服务器可直接下载 `linux/amd64` 或 `linux/arm64` 静态二进制并核对 `SHA256SUMS`，同时拉取同版本标签的 `deploy/` 模板文件；任一步校验失败均立即中止而不执行后续安装：

```sh
VERSION="v0.1.0"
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

完成第 2、3 节安装后清理临时目录：`cd / && rm -rf "${TMP_DIR}"`。

### 方式 B：在仓库内本地构建安装

按 [AGENTS.md](../AGENTS.md) 在仓库根目录执行 `./scripts/build-release.sh --smoke dist` 后直接安装：

```sh
install -m 0755 dist/netledger-linux-amd64 /usr/local/bin/netledger
```

直接运行 `./scripts/build-release.sh` 时默认不含 eBPF。GitHub Release 和 nightly 发布的 `linux/amd64`、`linux/arm64` 已用 `--ebpf` 嵌入 ELF。本地要打出同样的二进制，执行 `./scripts/build-release.sh --ebpf dist-ebpf`，再安装 `dist-ebpf/netledger-linux-amd64`（或 `arm64`）。

（以下第 2、3 节均在包含 `deploy/` 的目录中执行。）

## 2. 创建系统用户与配置文件

1. 创建无登录权限的专用低权系统用户（`netledger`）与配置目录：

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin netledger || true
install -d -m 0755 /etc/netledger
install -m 0644 deploy/config.toml.example /etc/netledger/config.toml
```

2. 按需编辑 `/etc/netledger/config.toml`（确认主网卡名如 `eth0` 与 `timezone`）。示例里的 `services.enabled` 保持 `false`。然后以 `netledger` 用户预检配置与数据目录权限：

```sh
install -d -o netledger -g netledger -m 0755 /var/lib/netledger
su -s /bin/sh netledger -c '/usr/local/bin/netledger check-config'
```

## 3. 启用 `netledger.service`

仓库只提供这一份加固单元：[deploy/netledger.service](../deploy/netledger.service)。

- `ExecStart` 为 `/usr/local/bin/netledger -c /etc/netledger/config.toml collect --quiet`。
- `AmbientCapabilities` 与 `CapabilityBoundingSet` 只有 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`。
- `NoNewPrivileges=yes`，`ProtectControlGroups=no`，`MemoryDenyWriteExecute=yes`。
- `RestrictAddressFamilies=AF_NETLINK`。出口 clsact 要通过 netlink 安装；不放行 `AF_INET` 与 `AF_INET6`，进程不监听、不对外连接。
- 资源限额为 `MemoryHigh=32M`、`MemoryMax=64M`、`CPUQuota=10%`、`LimitMEMLOCK=8M`。Linux 5.10 把 BPF 内存记在 `RLIMIT_MEMLOCK`，非 root 默认 64 KiB 会让加载失败；限额保持 8 MiB，不用无限。5.11 起 BPF 内存改记 memcg。
- `KillSignal=SIGTERM`，`TimeoutStopSec=15`。收到 `SIGTERM` 后先把当前增量写完再退出。

安装并启用：

```sh
install -m 0644 deploy/netledger.service /etc/systemd/system/netledger.service
systemctl daemon-reload
systemctl enable --now netledger.service
systemctl status netledger.service --no-pager
netledger status
```

`services.enabled = false` 时，主进程的 `CapEff`、`CapPrm`、`CapAmb`、`CapInh` 都应为 0，`/var/lib/netledger/collect-health.json` 里 `bpf` 为 `off`：

```sh
pid="$(systemctl show -p MainPID --value netledger.service)"
grep -E '^(CapInh|CapPrm|CapEff|CapAmb):' "/proc/${pid}/status"
```

打开服务归属时，把 `enabled` 改成 `true` 并写上要统计的 unit（例如 `edge-proxy.service`、`app.service`；Ubuntu 24.04 上 ssh 的流量在 `ssh.socket`，与 `ssh.service` 各占一行），然后执行 `systemctl restart netledger.service`。没有 reload。重启后 `bpf` 应为 `ok`，`netledger status` 在主网卡表后面给出各 unit 与 `unattributed`。挂载失败时 `bpf` 为 `degraded`，进程继续只统计已配置网卡，不会因为挂载失败而退出。

> [!NOTE]
> `netledger status` 与 `netledger history` 为无锁只读操作，只要 `/var/lib/netledger` 保持 `0755`（单元内已设置 `StateDirectoryMode=0755` 与 `UMask=0022`），普通用户与巡检脚本均可零特权直接查询。

## 4. 从 Phase 1 定时器升级

Phase 1 的 `netledger-sample.timer`、`netledger-sample.service`、`netledger-shutdown.service` 已删除。`SIGTERM` 写盘代替原来的关机补采。升级时先停掉同名残留单元，再启用 `netledger.service`：

```sh
systemctl disable --now netledger-sample.timer netledger-sample.service netledger-shutdown.service || true
rm -f /etc/systemd/system/netledger-sample.timer \
      /etc/systemd/system/netledger-sample.service \
      /etc/systemd/system/netledger-shutdown.service
install -m 0644 deploy/netledger.service /etc/systemd/system/netledger.service
systemctl daemon-reload
systemctl enable --now netledger.service
```

采样周期固定为二进制里的 60 秒，不能再用 timer drop-in 修改。

## 5. 升级、路径与 clsact

- **原子升级**：按第 1 节校验新版本后执行 `install` + `mv -f` 覆盖 `/usr/local/bin/netledger`，然后 `systemctl restart netledger.service`。常驻进程不会自己换成新文件。
- **自定义 `data_dir`**：若修改 `/etc/netledger/config.toml` 中的 `data_dir` 为非 `/var/lib/netledger` 路径，给 `netledger.service` 加 drop-in 放开目录写入权限（例如 `ReadWritePaths=/srv/netledger`）。
- **空 clsact**：进程崩溃或退出后，主网卡上可能留下空的 clsact qdisc。它挂在 `ffff:`，不替换根 qdisc，也不修改 `mq`、`fq` 或拥塞控制。可以留着，下次启动会复用；不要执行 `tc qdisc replace root`。

## 6. 可选的 eBPF 冒烟

`scripts/verify-ebpf.sh` 在本机检查服务归属是否按预期挂上。它需要 root（或同时具备 `CAP_BPF`、`CAP_PERFMON`、`CAP_NET_ADMIN`）、`bpftool`、`tc`、`systemd-run`，以及 `--ebpf` 构建的二进制。脚本会检查：关闭归属后四个 capability 字段为空；程序已加载且返回值只放行、不带拥塞标记；根 qdisc 不变；`systemd-run` 拉起的短单元出现在 map 中；回环流量不增加任何 slot；进程退出后没有残留 link。

```sh
./scripts/build-release.sh --ebpf dist-ebpf
sudo ./scripts/verify-ebpf.sh dist-ebpf/netledger-linux-amd64
```

默认网卡是 `eth0`。没有 `eth0` 时选用带 sysfs `device` 链接的第一块非回环网卡。也可以设置 `NETLEDGER_SMOKE_IFACE`。

## 7. 卸载与清理

```sh
systemctl disable --now netledger.service || true
systemctl disable --now netledger-sample.timer netledger-sample.service netledger-shutdown.service || true
rm -f /etc/systemd/system/netledger.service \
      /etc/systemd/system/netledger-sample.timer \
      /etc/systemd/system/netledger-sample.service \
      /etc/systemd/system/netledger-shutdown.service
systemctl daemon-reload
rm -f /usr/local/bin/netledger

# 可选：如需彻底删除配置、统计数据与系统用户
rm -rf /etc/netledger /var/lib/netledger
userdel netledger || true
```
