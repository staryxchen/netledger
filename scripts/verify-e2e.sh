#!/usr/bin/env bash
set -euo pipefail

if (( $# > 1 )); then
  echo "usage: $0 [BINARY_PATH]" >&2
  exit 1
fi

caller_pwd="$(pwd -P)"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$repo_root"

if (( $# == 1 )); then
  case "$1" in
    /*) bin_path="$1" ;;
    *) bin_path="${caller_pwd}/$1" ;;
  esac
else
  cargo build --locked
  bin_path="${repo_root}/target/debug/netledger"
fi

if [[ ! -x "$bin_path" ]]; then
  echo "error: netledger binary is missing or not executable: ${bin_path}" >&2
  exit 1
fi

if [[ ! -r /proc/net/dev || ! -r /sys/class/net/lo/ifindex ]]; then
  echo "error: Linux /proc/net/dev and /sys/class/net/lo/ifindex are required for e2e verification" >&2
  exit 1
fi

tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "$tmp_dir"
}
trap cleanup EXIT

cfg_path="${tmp_dir}/config.toml"
data_dir="${tmp_dir}/data"
cat > "$cfg_path" <<EOF
[general]
data_dir = "${data_dir}"
timezone = "UTC"

[[interfaces]]
name = "lo"
primary = true
EOF

assert_json() {
  local payload="$1"
  local expr="$2"
  if command -v jq >/dev/null 2>&1; then
    jq -e "$expr" >/dev/null <<<"$payload"
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c '
import json, sys
data = json.loads(sys.argv[1])
mode = sys.argv[2]
if mode == "check":
    assert data["schema_version"] == 1
    assert data["ok"] is True
    assert data["summary"]["primary_interface"] == "lo"
elif mode == "status":
    assert data["schema_version"] == 1
    assert data["interface"] == "lo"
    assert data["missing"] is False
    assert data["today"]["total_bytes"] == data["today"]["rx_bytes"] + data["today"]["tx_bytes"]
elif mode == "status_all":
    assert data["schema_version"] == 1
    assert data["timezone"] == "UTC"
    assert isinstance(data["anomalies"], dict)
    assert isinstance(data["interfaces"], list) and len(data["interfaces"]) == 1
    entry = data["interfaces"][0]
    assert entry["interface"] == "lo"
    assert entry["primary"] is True
    assert entry["missing"] is False
    assert "anomalies" not in entry
    assert entry["today"]["total_bytes"] == entry["today"]["rx_bytes"] + entry["today"]["tx_bytes"]
elif mode == "history":
    assert data["schema_version"] == 1
    assert data["interface"] == "lo"
    assert data["granularity"] == "monthly"
    assert isinstance(data["window_start"], str) and len(data["window_start"]) == 7
    assert isinstance(data["window_end"], str) and len(data["window_end"]) == 7
    assert isinstance(data["rows"], list)
    rx_sum = sum(row["rx_bytes"] for row in data["rows"])
    tx_sum = sum(row["tx_bytes"] for row in data["rows"])
    assert data["total"]["rx_bytes"] == rx_sum
    assert data["total"]["tx_bytes"] == tx_sum
    assert data["total"]["total_bytes"] == rx_sum + tx_sum
    for row in data["rows"]:
        assert row["total_bytes"] == row["rx_bytes"] + row["tx_bytes"]
elif mode == "live_sample":
    assert data["schema_version"] == 1
    assert data["type"] == "sample"
    assert data["interface"] == "lo"
elif mode == "live_summary":
    assert data["schema_version"] == 1
    assert data["type"] == "summary"
    assert data["interface"] == "lo"
    assert data["samples"] == 1
else:
    raise AssertionError("unknown mode: " + mode)
' "$payload" "$expr"
  else
    echo "error: neither jq nor python3 is available to validate JSON" >&2
    exit 1
  fi
}

generate_loopback_traffic() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import socket
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]
cli = socket.create_connection(("127.0.0.1", port), timeout=2)
conn, _ = srv.accept()
cli.sendall(b"x" * 4096)
conn.recv(4096)
cli.close()
conn.close()
srv.close()
' >/dev/null 2>&1 || true
  fi
}

# 1. version / --version
ver_flag="$("$bin_path" --version)"
ver_sub="$("$bin_path" version)"
if [[ "$ver_flag" != netledger\ * || "$ver_flag" != "$ver_sub" ]]; then
  echo "error: version mismatch: '$ver_flag' vs '$ver_sub'" >&2
  exit 1
fi

# 2. invalid CLI flag -> exit code 2
bad_rc=0
"$bin_path" --unknown-flag >/dev/null 2>&1 || bad_rc=$?
if (( bad_rc != 2 )); then
  echo "error: expected exit code 2 for --unknown-flag, got ${bad_rc}" >&2
  exit 1
fi

# 3. check-config (text & JSON)
check_text="$("$bin_path" check-config -c "$cfg_path")"
grep -q "status: OK" <<<"$check_text"
check_json="$("$bin_path" check-config -c "$cfg_path" --json)"
if command -v jq >/dev/null 2>&1; then
  assert_json "$check_json" '.schema_version == 1 and .ok == true and .summary.primary_interface == "lo"'
else
  assert_json "$check_json" "check"
fi

# 4. baseline sample (--quiet)
quiet_out="$("$bin_path" sample -c "$cfg_path" --quiet)"
if [[ -n "$quiet_out" || ! -f "${data_dir}/current.json" ]]; then
  echo "error: baseline quiet sample did not write current.json cleanly" >&2
  exit 1
fi

# Generate bounded local loopback traffic so sample #2 sees positive deltas even on idle runners.
generate_loopback_traffic

# 5. second sample (text output)
sample_out="$("$bin_path" sample -c "$cfg_path")"
grep -q "^sampled " <<<"$sample_out"
grep -q "lo +" <<<"$sample_out"

# 6. status (vnstat-style table)
utc_month="$(TZ=UTC date '+%Y-%m')"
status_table="$("$bin_path" status -c "$cfg_path")"
grep -q "lo (UTC, updated " <<<"$status_table"
grep -q "today:" <<<"$status_table"
grep -q "${utc_month}:" <<<"$status_table"

# 7. status (--compact)
status_compact="$("$bin_path" status -c "$cfg_path" --compact)"
grep -q "^lo today=" <<<"$status_compact"

# 8. status (--json)
status_json="$("$bin_path" status -c "$cfg_path" --json)"
if command -v jq >/dev/null 2>&1; then
  assert_json "$status_json" '.schema_version == 1 and .interface == "lo" and .missing == false and (.today.total_bytes == (.today.rx_bytes + .today.tx_bytes))'
else
  assert_json "$status_json" "status"
fi

# 8b. status --all (table, compact, JSON)
status_all_table="$("$bin_path" status -c "$cfg_path" --all)"
grep -q "lo \[primary\] (UTC, updated " <<<"$status_all_table"
status_all_compact="$("$bin_path" status -c "$cfg_path" --all --compact)"
grep -q "^lo today=" <<<"$status_all_compact"
status_all_json="$("$bin_path" status -c "$cfg_path" --all --json)"
if command -v jq >/dev/null 2>&1; then
  assert_json "$status_all_json" '.schema_version == 1 and .timezone == "UTC" and (.anomalies | type == "object") and (.interfaces | length == 1) and .interfaces[0].interface == "lo" and .interfaces[0].primary == true and (.interfaces[0] | has("anomalies") | not)'
else
  assert_json "$status_all_json" "status_all"
fi

# 9. history (daily table & monthly JSON)
hist_daily="$("$bin_path" history -c "$cfg_path" --days 7)"
grep -Eq '^lo daily [0-9]{4}-[0-9]{2}-[0-9]{2}\.\.[0-9]{4}-[0-9]{2}-[0-9]{2} \(UTC\)$' <<<"$hist_daily"
grep -q "^total " <<<"$hist_daily"
hist_monthly_json="$("$bin_path" history -c "$cfg_path" --months 3 --json)"
if command -v jq >/dev/null 2>&1; then
  assert_json "$hist_monthly_json" '.schema_version == 1 and .interface == "lo" and .granularity == "monthly" and (.window_start | test("^[0-9]{4}-[0-9]{2}$")) and (.window_end | test("^[0-9]{4}-[0-9]{2}$")) and (.rows | type == "array") and (.total.total_bytes == (.total.rx_bytes + .total.tx_bytes)) and all(.rows[]; .total_bytes == (.rx_bytes + .tx_bytes))'
else
  assert_json "$hist_monthly_json" "history"
fi

# 10. live (--duration 1 --json)
live_ndjson="$("$bin_path" live -c "$cfg_path" --duration 1 --json)"
live_lines=()
while IFS= read -r line; do
  live_lines+=("$line")
done <<<"$live_ndjson"
if (( ${#live_lines[@]} != 2 )); then
  echo "error: expected 2 NDJSON lines from live --duration 1 --json, got ${#live_lines[@]}" >&2
  exit 1
fi
if command -v jq >/dev/null 2>&1; then
  assert_json "${live_lines[0]}" '.schema_version == 1 and .type == "sample" and .interface == "lo"'
  assert_json "${live_lines[1]}" '.schema_version == 1 and .type == "summary" and .interface == "lo" and .samples == 1'
else
  assert_json "${live_lines[0]}" "live_sample"
  assert_json "${live_lines[1]}" "live_summary"
fi

# 11. unconfigured interface -> exit code 1
missing_rc=0
"$bin_path" status -c "$cfg_path" -i no_such_iface >/dev/null 2>&1 || missing_rc=$?
if (( missing_rc != 1 )); then
  echo "error: expected exit code 1 for unconfigured interface, got ${missing_rc}" >&2
  exit 1
fi

echo "verify-e2e: OK (${bin_path})"
