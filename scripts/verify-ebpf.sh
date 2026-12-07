#!/usr/bin/env bash
# Real-host smoke for the eBPF collector. ci.yml, nightly.yml, and release.yml
# run this script in the ebpf-smoke job.
# Requires root, or CAP_BPF + CAP_PERFMON + CAP_NET_ADMIN, plus python3.
# systemctl and systemd-run also need root and a running systemd.
# The BPF half also needs bpftool, tc, a cgroup v2 mount, and a binary built
# by scripts/build-release.sh --ebpf. Loopback is not a valid NIC.

ebpf_helper_python() {
  cat <<'PY'
import ctypes, json, os, re, struct, subprocess, sys, time

def die(message):
    sys.stderr.write(f"error: {message}\n")
    raise SystemExit(1)

def bpftool_bin():
    return os.environ.get("BPFTOOL") or "bpftool"

def bpf_json(args):
    try:
        raw = subprocess.check_output([bpftool_bin(), *args, "--json"], text=True)
    except subprocess.CalledProcessError as err:
        die(f"{bpftool_bin()} {' '.join(args)} failed: {err}")
    raw = raw.strip()
    if not raw:
        return []
    data = json.loads(raw)
    if isinstance(data, dict):
        for key in ("progs", "programs", "maps"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    if data is None:
        return []
    return data

def programs():
    return [prog for prog in bpf_json(["prog", "show"]) if isinstance(prog, dict) and "id" in prog]

def netledger_progs(skip_ids):
    found = []
    for prog in programs():
        if int(prog["id"]) in skip_ids:
            continue
        if str(prog.get("name", "")).startswith("netledger_"):
            found.append(prog)
    return found

def load_ids(path):
    ids = set()
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                ids.add(int(line))
    return ids

def disasm_lines(prog_id):
    text = subprocess.check_output(
        [bpftool_bin(), "prog", "dump", "xlated", "id", str(prog_id)],
        text=True,
    )
    return [line.strip() for line in text.splitlines() if line.strip()]

ASSIGN_RE = re.compile(r"\b[rw]0\s*=(?!=)\s*(-?(?:0x[0-9a-fA-F]+|\d+))\b")
WRITE_RE = re.compile(r"\b[rw]0\s*(?:<<|>>|[-+*/&|^])?=(?!=)")
INSN_RE = re.compile(r"^\s*(\d+):\s*(?:\([^)]*\)\s*)?(.*)$")
GOTO_RE = re.compile(r"\bgoto\s+pc([+-]\d+)\b")

def _exit_sort_key(value):
    return (value is None, 0 if value is None else value)

def exit_immediates(lines):
    # bpftool prints "N:" as the instruction PC. lddw occupies two slots, so
    # the next line may be N+2. "goto pc+K" targets this PC + 1 + K.
    # Fallthrough follows the next dumped line. An unknown target fails closed.
    insns = []
    for line in lines:
        matched = INSN_RE.match(line.strip())
        if matched:
            insns.append((int(matched.group(1)), matched.group(2).strip()))
    if not insns:
        return [None]
    pc_to_index = {pc: index for index, (pc, _body) in enumerate(insns)}
    work = [(0, frozenset([None]))]
    seen = set()
    found = set()
    invalid = False
    while work:
        index, incoming = work.pop()
        marker = (index, incoming)
        if marker in seen:
            continue
        seen.add(marker)
        pc, body = insns[index]
        outgoing = set(incoming)
        called = re.search(r"\bcall\b", body) is not None
        if called:
            outgoing = {None}
        elif WRITE_RE.search(body):
            assigned = ASSIGN_RE.search(body)
            if assigned:
                outgoing = {int(assigned.group(1), 0)}
            else:
                outgoing = {None}
        if re.search(r"\bexit\b", body):
            found.update(outgoing)
            continue
        vals = frozenset(outgoing)
        goto = GOTO_RE.search(body)
        has_goto = re.search(r"\bgoto\b", body) is not None
        if has_goto and goto is None:
            invalid = True
            continue
        if goto is not None:
            target = pc + 1 + int(goto.group(1))
            if target not in pc_to_index:
                invalid = True
            else:
                work.append((pc_to_index[target], vals))
            if re.search(r"\bif\b", body):
                if index + 1 >= len(insns):
                    invalid = True
                else:
                    work.append((index + 1, vals))
            continue
        if index + 1 >= len(insns):
            invalid = True
        else:
            work.append((index + 1, vals))
    if invalid:
        found.add(None)
    if not found:
        return [None]
    return sorted(found, key=_exit_sort_key)

def program_role(prog):
    name = str(prog.get("name", ""))
    ptype = str(prog.get("type", ""))
    if ptype == "cgroup_skb" or (not ptype and "ingre" in name):
        return "ingress", 1, "cgroup_skb allow"
    if ptype == "sched_cls" or (not ptype and "egres" in name):
        return "egress", 0, "TC_ACT_OK"
    die(f"unrecognized program {name} type {ptype}")

def byte_list(seq):
    out = bytearray()
    for item in seq:
        if isinstance(item, int):
            out.append(item & 0xFF)
        elif isinstance(item, str):
            out.append(int(item, 16) & 0xFF)
        else:
            die("unexpected map byte")
    return bytes(out)

def counter_pairs(node, found):
    if isinstance(node, list):
        for item in node:
            counter_pairs(item, found)
        return
    if not isinstance(node, dict):
        return
    per_cpu = node.get("values")
    if isinstance(per_cpu, list):
        before = len(found)
        counter_pairs(per_cpu, found)
        if len(found) > before:
            return
    raw = node.get("value")
    raw_bytes = None
    if isinstance(raw, list) and raw and not isinstance(raw[0], (dict, list)):
        blob = byte_list(raw)
        if len(blob) >= 16:
            raw_bytes = blob
    if raw_bytes is not None:
        rx, tx = struct.unpack_from("<QQ", raw_bytes[:16])
        found.append((rx, tx))
        for key, item in node.items():
            if key in {"value", "formatted"}:
                continue
            counter_pairs(item, found)
        return
    formatted = None
    if isinstance(node.get("formatted"), dict):
        formatted = node["formatted"]
    elif isinstance(raw, dict):
        formatted = raw
    if isinstance(formatted, dict) and "rx" in formatted and "tx" in formatted:
        found.append((int(formatted["rx"]), int(formatted["tx"])))
        skip = "formatted" if isinstance(node.get("formatted"), dict) else "value"
        for key, item in node.items():
            if key == skip:
                continue
            counter_pairs(item, found)
        return
    for item in node.values():
        counter_pairs(item, found)

def require_counter_sum(blob):
    pairs = []
    counter_pairs(blob, pairs)
    if len(pairs) < 32:
        die(f"decoded {len(pairs)} counter values, want at least 32")
    rx = sum(one_rx for one_rx, _tx in pairs)
    tx = sum(one_tx for _rx, one_tx in pairs)
    return rx, tx

def map_ids_by_name(skip_ids):
    counters, slots = [], []
    seen = set()
    for prog in netledger_progs(skip_ids):
        for map_id in prog.get("map_ids") or []:
            map_id = int(map_id)
            if map_id in seen:
                continue
            seen.add(map_id)
            info = bpf_json(["map", "show", "id", str(map_id)])
            meta = info[0] if info else {}
            name = str(meta.get("name", ""))
            if name == "COUNTERS":
                counters.append(map_id)
            elif name == "CGROUP_SLOTS":
                slots.append(map_id)
    return counters, slots

def counter_sum(map_ids):
    rx = tx = 0
    for map_id in map_ids:
        one_rx, one_tx = require_counter_sum(bpf_json(["map", "dump", "id", str(map_id)]))
        rx += one_rx
        tx += one_tx
    return rx, tx

def keys_from_dump(blob):
    keys = set()
    entries = blob if isinstance(blob, list) else [blob]
    for entry in entries:
        if not isinstance(entry, dict) or "key" not in entry:
            continue
        key = entry["key"]
        if isinstance(key, list):
            raw = byte_list(key)
            if len(raw) >= 8:
                keys.add(struct.unpack_from("<Q", raw[:8])[0])
        elif isinstance(key, int):
            keys.add(int(key))
        elif isinstance(key, str):
            keys.add(int(key, 0))
    return keys

def slot_keys(map_ids):
    keys = set()
    for map_id in map_ids:
        keys.update(keys_from_dump(bpf_json(["map", "dump", "id", str(map_id)])))
    return keys

def cgroup_id(dir_path):
    class FileHandle(ctypes.Structure):
        _fields_ = [
            ("handle_bytes", ctypes.c_uint),
            ("handle_type", ctypes.c_int),
            ("f_handle", ctypes.c_ubyte * 8),
        ]

    libc = ctypes.CDLL(None, use_errno=True)
    name_to_handle_at = libc.name_to_handle_at
    name_to_handle_at.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.POINTER(FileHandle),
        ctypes.POINTER(ctypes.c_int),
        ctypes.c_int,
    ]
    name_to_handle_at.restype = ctypes.c_int
    fh = FileHandle()
    fh.handle_bytes = 8
    mount_id = ctypes.c_int()
    rc = name_to_handle_at(-100, dir_path.encode(), ctypes.byref(fh), ctypes.byref(mount_id), 0)
    if rc != 0:
        die(f"name_to_handle_at failed: {ctypes.get_errno()}")
    if fh.handle_type != 0xFE or fh.handle_bytes != 8:
        die(f"unexpected file handle type {fh.handle_type} bytes {fh.handle_bytes}")
    cid = struct.unpack("=Q", bytes(fh.f_handle))[0]
    if cid == 0:
        die("cgroup id is zero")
    return cid
PY
}

py() {
  local src
  src="$(
    ebpf_helper_python
    printf '\n'
    cat <<'PY'
cmd = sys.argv[1]

if cmd == "require-priv":
    status = {}
    with open("/proc/self/status", encoding="utf-8") as handle:
        for line in handle:
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            status[key] = val.strip()
    uid = int(status.get("Uid", "1").split()[0])
    if uid == 0:
        raise SystemExit(0)
    eff = int(status.get("CapEff", "0").replace(" ", ""), 16)
    need = (("CAP_NET_ADMIN", 12), ("CAP_PERFMON", 38), ("CAP_BPF", 39))
    missing = [name for name, bit in need if eff & (1 << bit) == 0]
    if missing:
        die("need root or " + ", ".join(missing))

elif cmd == "caps-empty":
    pid = sys.argv[2]
    want = ("CapInh", "CapPrm", "CapEff", "CapAmb")
    found = {}
    with open(f"/proc/{pid}/status", encoding="utf-8") as handle:
        for line in handle:
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            if key in want:
                found[key] = val.strip()
    missing = [key for key in want if key not in found]
    if missing:
        die("missing " + ", ".join(missing))
    for key in want:
        if int(found[key].replace(" ", ""), 16) != 0:
            die(f"{key}={found[key]} is not empty")

elif cmd == "health-bpf":
    with open(sys.argv[2], encoding="utf-8") as handle:
        print(json.load(handle)["bpf"])

elif cmd == "health-reason":
    with open(sys.argv[2], encoding="utf-8") as handle:
        print(json.load(handle).get("reason", ""))

elif cmd == "prog-ids":
    for prog in programs():
        print(prog["id"])

elif cmd == "check-returns":
    new = netledger_progs(load_ids(sys.argv[2]))
    classified = []
    roles = set()
    for prog in new:
        role, want, kind = program_role(prog)
        classified.append((prog, want, kind))
        roles.add(role)
    if "ingress" not in roles or "egress" not in roles:
        die("expected both a cgroup_skb ingress program and a sched_cls egress program")
    with open(sys.argv[3], "w", encoding="utf-8") as handle:
        for prog, _want, _kind in classified:
            handle.write(f"{int(prog['id'])}\n")
    for prog, want, kind in classified:
        name = str(prog.get("name", ""))
        exits = exit_immediates(disasm_lines(prog["id"]))
        if not exits:
            die(f"no exit in program {name}")
        for got in exits:
            if got != want:
                die(f"{name} returned {got}, want {want} ({kind}, not a congestion mark)")

elif cmd == "snapshot-map":
    cgroup, state_path, ids_path = sys.argv[2], sys.argv[3], sys.argv[4]
    skip = load_ids(ids_path)
    cid = cgroup_id(cgroup)
    deadline = time.time() + 15
    counters, slots = [], []
    while time.time() < deadline:
        counters, slots = map_ids_by_name(skip)
        if slots and cid in slot_keys(slots):
            break
        time.sleep(0.2)
    else:
        die(f"cgroup id {cid} did not appear in CGROUP_SLOTS")
    if not counters:
        die("COUNTERS map is missing")
    rx, tx = counter_sum(counters)
    with open(state_path, "w", encoding="utf-8") as handle:
        handle.write(f"{rx} {tx}\n")

elif cmd == "counters-unchanged":
    skip = load_ids(sys.argv[3])
    with open(sys.argv[2], encoding="utf-8") as handle:
        before_rx, before_tx = (int(part) for part in handle.read().split())
    counters, _slots = map_ids_by_name(skip)
    if not counters:
        die("COUNTERS map disappeared")
    rx, tx = counter_sum(counters)
    if (rx, tx) != (before_rx, before_tx):
        die(f"loopback changed counters from {before_rx}/{before_tx} to {rx}/{tx}")

elif cmd == "progs-gone":
    live = load_ids(sys.argv[2])
    still = []
    for prog in programs():
        prog_id = int(prog["id"])
        if prog_id in live:
            still.append(str(prog_id))
    if still:
        die("programs still loaded: " + ", ".join(still))
    for link in bpf_json(["link", "show"]):
        if not isinstance(link, dict):
            continue
        prog_id = link.get("prog_id")
        if prog_id is not None and int(prog_id) in live:
            die(f"bpf link {link.get('id')} still references program {prog_id}")

else:
    die(f"unknown helper command {cmd}")
PY
  )"
  python3 - "$@" <<<"$src"
}

# Read a command's full stdout before matching. `grep -q` and `awk ... exit`
# close a pipe on the first hit; under `set -o pipefail` the producer then
# dies with SIGPIPE (141) and the pipeline status is non-zero even when the
# match succeeded.
read_cmd_stdout() {
  local out rc=0
  out="$("$@")" || rc=$?
  if ((rc != 0)); then
    return "$rc"
  fi
  printf '%s\n' "$out"
}

root_qdisc_line() {
  awk '/ root( |$)/ { print; exit }' <<<"$1"
}

qdisc_text_has_clsact() {
  grep -q 'qdisc clsact ' <<<"$1"
}

filter_text_has_netledger() {
  grep -Eq 'netledger|pref 20044' <<<"$1"
}

# `if` suppresses `set -e`, and command substitutions do not inherit it.
# Record the producer status and `exit` on failure so a broken `tc` is not
# reported as "no clsact" or an empty root qdisc.
root_qdisc() {
  local out rc=0
  out="$(read_cmd_stdout tc qdisc show dev "$1")" || rc=$?
  if ((rc != 0)); then
    echo "error: tc qdisc show dev ${1} failed (${rc})" >&2
    exit "$rc"
  fi
  root_qdisc_line "$out"
}

# `tc qdisc show` exits 0 when the device exists, with or without clsact.
qdisc_has_clsact() {
  local out rc=0
  out="$(read_cmd_stdout tc qdisc show dev "$1")" || rc=$?
  if ((rc != 0)); then
    echo "error: tc qdisc show dev ${1} failed (${rc})" >&2
    exit "$rc"
  fi
  qdisc_text_has_clsact "$out"
}

# `tc filter show dev IFACE egress` exits 0 and prints nothing both when
# clsact is absent and when clsact has no filters (iproute2 6.1, Linux 6.18).
# Non-zero is a real failure, such as a missing device. Treating it as
# "no filter" would hide that error and could skip a netledger egress filter.
egress_has_netledger() {
  local out rc=0
  out="$(read_cmd_stdout tc filter show dev "$1" egress)" || rc=$?
  if ((rc != 0)); then
    echo "error: tc filter show dev ${1} egress failed (${rc})" >&2
    exit "$rc"
  fi
  filter_text_has_netledger "$out"
}

cleanup() {
  if [[ -n "${collect_pid:-}" ]] && kill -0 "$collect_pid" 2>/dev/null; then
    kill -TERM "$collect_pid" 2>/dev/null || true
    local i
    for ((i = 0; i < 50; i++)); do
      if ! kill -0 "$collect_pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$collect_pid" 2>/dev/null; then
      kill -KILL "$collect_pid" 2>/dev/null || true
    fi
    wait "$collect_pid" 2>/dev/null || true
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop netledger-smoke.service >/dev/null 2>&1 || true
    systemctl reset-failed netledger-smoke.service >/dev/null 2>&1 || true
  fi
  if [[ -n "${tmp_dir:-}" ]]; then
    rm -rf "$tmp_dir"
  fi
}

stop_collect() {
  if [[ -z "${collect_pid}" ]]; then
    return 0
  fi
  if kill -0 "$collect_pid" 2>/dev/null; then
    kill -TERM "$collect_pid" 2>/dev/null || true
  fi
  local rc=0
  wait "$collect_pid" || rc=$?
  collect_pid=""
  if ((rc != 0)); then
    echo "error: collect exited ${rc}" >&2
    return 1
  fi
}

wait_health() {
  local path="$1"
  local want="$2"
  local i bpf=""
  for ((i = 0; i < 150; i++)); do
    if [[ -f "$path" ]]; then
      bpf="$(py health-bpf "$path")"
      if [[ "$bpf" == "$want" ]]; then
        return 0
      fi
      if [[ "$want" == "ok" && ( "$bpf" == "degraded" || "$bpf" == "off" ) ]]; then
        echo "error: health bpf=${bpf} reason=$(py health-reason "$path")" >&2
        return 1
      fi
    fi
    if [[ -n "${collect_pid}" ]] && ! kill -0 "$collect_pid" 2>/dev/null; then
      echo "error: collect exited before bpf=${want}" >&2
      return 1
    fi
    sleep 0.2
  done
  echo "error: timed out waiting for bpf=${want}" >&2
  if [[ -f "$path" ]]; then
    echo "error: health bpf=$(py health-bpf "$path") reason=$(py health-reason "$path")" >&2
  fi
  return 1
}

resolve_bpftool() {
  local candidate path found=""
  if [[ -n "${BPFTOOL:-}" ]]; then
    if [[ -x "${BPFTOOL}" ]] && "${BPFTOOL}" version >/dev/null 2>&1; then
      export BPFTOOL
      return 0
    fi
    echo "error: BPFTOOL=${BPFTOOL} is not a working bpftool" >&2
    return 1
  fi
  if candidate="$(command -v bpftool 2>/dev/null)" && "${candidate}" version >/dev/null 2>&1; then
    BPFTOOL="$candidate"
    export BPFTOOL
    return 0
  fi
  while IFS= read -r path; do
    if [[ -x "$path" ]] && "$path" version >/dev/null 2>&1; then
      found="$path"
      break
    fi
  done < <(printf '%s\n' /usr/lib/linux-tools/*/bpftool 2>/dev/null | LC_ALL=C sort)
  if [[ -n "$found" ]]; then
    BPFTOOL="$found"
    export BPFTOOL
    return 0
  fi
  echo "error: bpftool is required for the eBPF smoke" >&2
  return 1
}

main() {
  if (($# != 1)) || [[ "$1" == -* ]]; then
    echo "usage: $0 BINARY" >&2
    echo "BINARY must be built with scripts/build-release.sh --ebpf" >&2
    exit 1
  fi

  caller_pwd="$(pwd -P)"
  case "$1" in
    /*) bin_path="$1" ;;
    *) bin_path="${caller_pwd}/$1" ;;
  esac
  if [[ ! -x "$bin_path" ]]; then
    echo "error: netledger binary is missing or not executable: ${bin_path}" >&2
    exit 1
  fi

  if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 is required" >&2
    exit 1
  fi

  py require-priv

  tmp_dir="$(mktemp -d)"
  collect_pid=""
  trap cleanup EXIT

  off_dir="${tmp_dir}/off"
  off_cfg="${tmp_dir}/off.toml"
  off_log="${tmp_dir}/off.log"
  mkdir -p "$off_dir"
  cat >"$off_cfg" <<EOF
[general]
data_dir = "${off_dir}"
timezone = "UTC"

[[interfaces]]
name = "lo"
primary = true

[services]
enabled = false
EOF

  "$bin_path" -c "$off_cfg" collect --quiet >"$off_log" 2>&1 &
  collect_pid=$!
  if ! wait_health "${off_dir}/collect-health.json" off; then
    echo "error: enabled=false collector log:" >&2
    cat "$off_log" >&2 || true
    exit 1
  fi
  py caps-empty "$collect_pid"
  stop_collect
  echo "verify-ebpf: capability drop OK"

  resolve_bpftool
  for cmd in tc systemd-run; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "error: ${cmd} is required for the eBPF smoke" >&2
      exit 1
    fi
  done

  if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
    echo "error: cgroup v2 unified hierarchy is required" >&2
    exit 1
  fi

  iface="${NETLEDGER_SMOKE_IFACE:-}"
  if [[ -z "$iface" && -e /sys/class/net/eth0/ifindex ]]; then
    iface="eth0"
  fi
  if [[ -z "$iface" ]]; then
    while IFS= read -r name; do
      base="$(basename "$name")"
      if [[ "$base" != "lo" && -e "${name}/device" && -e "${name}/ifindex" ]]; then
        iface="$base"
        break
      fi
    done < <(printf '%s\n' /sys/class/net/* | LC_ALL=C sort)
  fi
  if [[ -z "$iface" || "$iface" == "lo" || ! -e "/sys/class/net/${iface}/ifindex" ]]; then
    echo "error: set NETLEDGER_SMOKE_IFACE to a non-loopback interface" >&2
    exit 1
  fi

  root_before="$(root_qdisc "$iface")"
  if [[ -z "$root_before" ]]; then
    echo "error: no root qdisc on ${iface}" >&2
    exit 1
  fi
  clsact_before=0
  if qdisc_has_clsact "$iface"; then
    clsact_before=1
  fi

  ids_path="${tmp_dir}/prog-ids-before"
  py prog-ids >"$ids_path"

  on_dir="${tmp_dir}/on"
  on_cfg="${tmp_dir}/on.toml"
  on_log="${tmp_dir}/on.log"
  mkdir -p "$on_dir"
  cat >"$on_cfg" <<EOF
[general]
data_dir = "${on_dir}"
timezone = "UTC"

[[interfaces]]
name = "${iface}"
primary = true

[services]
enabled = true
units = ["netledger-smoke.service"]
EOF

  if egress_has_netledger "$iface"; then
    echo "error: ${iface} already has a netledger egress filter; stop netledger.service first or set NETLEDGER_SMOKE_IFACE to an isolated interface" >&2
    exit 1
  fi

  "$bin_path" -c "$on_cfg" collect --quiet >"$on_log" 2>&1 &
  collect_pid=$!
  if ! wait_health "${on_dir}/collect-health.json" ok; then
    echo "error: enabled=true collector log:" >&2
    cat "$on_log" >&2 || true
    exit 1
  fi

  root_live="$(root_qdisc "$iface")"
  if [[ "$root_live" != "$root_before" ]]; then
    echo "error: root qdisc changed on ${iface}" >&2
    echo "error: before: ${root_before}" >&2
    echo "error: after:  ${root_live}" >&2
    exit 1
  fi

  live_ids="${tmp_dir}/prog-ids-live"
  py check-returns "$ids_path" "$live_ids"

  ready="${tmp_dir}/ready"
  go="${tmp_dir}/go"
  done_flag="${tmp_dir}/done"
  stop_flag="${tmp_dir}/stop"
  helper="${tmp_dir}/smoke.sh"
  state_path="${tmp_dir}/counters"
  cat >"$helper" <<'EOS'
#!/bin/sh
set -eu
ready=$1
go=$2
done_flag=$3
stop_flag=$4
touch "$ready"
i=0
while [ ! -f "$go" ]; do
  i=$((i + 1))
  if [ "$i" -gt 400 ]; then
    echo "timed out waiting for loopback gate" >&2
    exit 1
  fi
  sleep 0.1
done
python3 - <<'PY'
import socket
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
cli = socket.create_connection(("127.0.0.1", port), timeout=2)
conn, _ = srv.accept()
payload = b"x" * 4096
cli.sendall(payload)
conn.recv(len(payload))
cli.close()
conn.close()
srv.close()
PY
touch "$done_flag"
i=0
while [ ! -f "$stop_flag" ]; do
  i=$((i + 1))
  if [ "$i" -gt 600 ]; then
    echo "timed out waiting for counter verification" >&2
    exit 1
  fi
  sleep 0.1
done
EOS
  chmod 0755 "$helper"

  systemctl stop netledger-smoke.service >/dev/null 2>&1 || true
  systemctl reset-failed netledger-smoke.service >/dev/null 2>&1 || true
  systemd-run --unit=netledger-smoke.service --collect \
    "$helper" "$ready" "$go" "$done_flag" "$stop_flag" >/dev/null

  i=0
  while [[ ! -f "$ready" ]]; do
    i=$((i + 1))
    if ((i > 100)); then
      echo "error: netledger-smoke.service did not start" >&2
      exit 1
    fi
    sleep 0.1
  done

  cgroup_path="/sys/fs/cgroup/system.slice/netledger-smoke.service"
  if [[ ! -d "$cgroup_path" ]]; then
    cgroup_path="$(find /sys/fs/cgroup -type d -name 'netledger-smoke.service' -print -quit 2>/dev/null || true)"
  fi
  if [[ -z "$cgroup_path" || ! -d "$cgroup_path" ]]; then
    echo "error: netledger-smoke.service cgroup was not created" >&2
    exit 1
  fi

  py snapshot-map "$cgroup_path" "$state_path" "$ids_path"
  touch "$go"

  i=0
  while [[ ! -f "$done_flag" ]]; do
    i=$((i + 1))
    if ((i > 100)); then
      echo "error: loopback traffic inside netledger-smoke.service did not finish" >&2
      exit 1
    fi
    sleep 0.1
  done
  py counters-unchanged "$state_path" "$ids_path"
  touch "$stop_flag"

  stop_collect
  sleep 0.5
  py progs-gone "$live_ids"

  if egress_has_netledger "$iface"; then
    echo "error: egress filter still present on ${iface}" >&2
    exit 1
  fi

  root_after="$(root_qdisc "$iface")"
  if [[ "$root_after" != "$root_before" ]]; then
    echo "error: root qdisc changed on ${iface} after exit" >&2
    echo "error: before: ${root_before}" >&2
    echo "error: after:  ${root_after}" >&2
    exit 1
  fi

  clsact_after=0
  if qdisc_has_clsact "$iface"; then
    clsact_after=1
  fi
  if ((clsact_before == 0 && clsact_after == 1)); then
    echo "verify-ebpf: note: an empty clsact qdisc remains on ${iface}; root qdisc was not changed"
  fi

  echo "verify-ebpf: OK (${bin_path})"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -euo pipefail
  main "$@"
fi
