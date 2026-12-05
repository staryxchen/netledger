# 部署与运维指南

`netledger` Phase 1 通过 `systemd timer`（默认 60s）单次采样并配合关机补采服务，实现 **0 MiB 常驻内存**与**非 root 运行**。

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

（以下第 2、3 节均在包含 `deploy/` 的目录中执行。）

## 2. 创建系统用户与配置文件

1. 创建无登录权限的专用低权系统用户（`netledger`）与配置目录：

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin netledger || true
install -d -m 0755 /etc/netledger
install -m 0644 deploy/config.toml.example /etc/netledger/config.toml
```

2. 按需编辑 `/etc/netledger/config.toml`（确认主网卡名如 `eth0` 与 `timezone`），然后以 `netledger` 用户预检配置与数据目录权限：

```sh
install -d -o netledger -g netledger -m 0755 /var/lib/netledger
su -s /bin/sh netledger -c '/usr/local/bin/netledger check-config'
```

## 3. 启用 `systemd` 定时器与关机补采

仓库提供了三份加固单元模板：

- [deploy/netledger-sample.service](../deploy/netledger-sample.service)：单次采样（非 root `netledger` 用户、`StateDirectory=netledger`、`ProtectSystem=strict`、`NoNewPrivileges=yes`、`MemoryMax=32M`）。
- [deploy/netledger-sample.timer](../deploy/netledger-sample.timer)：开机 15s 后首次采样，之后每 60s 触发一次。
- [deploy/netledger-shutdown.service](../deploy/netledger-shutdown.service)：开机与正常关机/重启前各补采一次，减少停机窗口增量丢失。

安装并启用：

```sh
install -m 0644 deploy/netledger-sample.service /etc/systemd/system/netledger-sample.service
install -m 0644 deploy/netledger-sample.timer /etc/systemd/system/netledger-sample.timer
install -m 0644 deploy/netledger-shutdown.service /etc/systemd/system/netledger-shutdown.service
systemctl daemon-reload
systemctl enable --now netledger-sample.timer netledger-shutdown.service
```

验证定时器与流量统计：

```sh
systemctl list-timers netledger-sample.timer --no-pager
systemctl status netledger-sample.timer netledger-shutdown.service --no-pager
netledger status
```

> [!NOTE]
> `netledger status` 与 `netledger history` 为无锁只读操作，只要 `/var/lib/netledger` 保持 `0755`（单元内已设置 `StateDirectoryMode=0755` 与 `UMask=0022`），普通用户与巡检脚本均可零特权直接查询。

## 4. 升级、调频与自定义路径

- **原子升级**：按第 1 节校验新版本后执行 `install` + `mv -f` 覆盖 `/usr/local/bin/netledger` 即可；定时器下次唤醒会自动使用新二进制。
- **调整采样间隔**：`systemd` 定时器表达式在主单元与 drop-in 间是**累加**而非覆盖关系。若需将 60s 放宽至 3 分钟或 5 分钟，必须先用空值清空原有触发器再重新设定：
  ```sh
  systemctl edit netledger-sample.timer
  ```
  填入：
  ```ini
  [Timer]
  OnBootSec=
  OnUnitActiveSec=
  OnBootSec=15s
  OnUnitActiveSec=3min
  ```
  保存后执行 `systemctl restart netledger-sample.timer`。
- **自定义 `data_dir`**：若修改 `/etc/netledger/config.toml` 中的 `data_dir` 为非 `/var/lib/netledger` 路径，需同时为 `netledger-sample.service` 与 `netledger-shutdown.service` 添加 drop-in 放开目录写入权限（例如 `ReadWritePaths=/srv/netledger`）。

## 5. 卸载与清理

```sh
systemctl disable --now netledger-sample.timer netledger-shutdown.service
rm -f /etc/systemd/system/netledger-sample.timer \
      /etc/systemd/system/netledger-sample.service \
      /etc/systemd/system/netledger-shutdown.service
systemctl daemon-reload
rm -f /usr/local/bin/netledger

# 可选：如需彻底删除配置、统计数据与系统用户
rm -rf /etc/netledger /var/lib/netledger
userdel netledger || true
```
