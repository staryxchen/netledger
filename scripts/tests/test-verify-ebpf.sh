#!/usr/bin/env bash
# Offline tests for scripts/verify-ebpf.sh.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
prod="${repo_root}/scripts/verify-ebpf.sh"

# shellcheck source=SCRIPTDIR/common.sh
source "${repo_root}/scripts/tests/common.sh"

assert_source_quiet "$prod"
# shellcheck source=SCRIPTDIR/../verify-ebpf.sh
source "$prod"
# Unset globals must not reach the host systemctl. The mock lives in this subshell.
sys_log="$(mktemp)"
(
  systemctl() {
    printf '%s\n' "$*" >>"$sys_log"
  }
  cleanup
)
if ! grep -F -x -q 'stop netledger-smoke.service' "$sys_log" \
  || ! grep -F -x -q 'reset-failed netledger-smoke.service' "$sys_log"; then
  rm -f "$sys_log"
  echo "error: unset cleanup did not stay on the mocked systemctl" >&2
  exit 1
fi
rm -f "$sys_log"

# Offline stand-in for `tc`. A hit is flushed, then padded past a 64KiB pipe
# buffer, so the old `tc | grep -q` / `awk ... exit` form dies with SIGPIPE.
tc_sigpipe_stub() {
  TC_MODE="$TC_MODE" TC_KIND="${1:-}" python3 -c '
import os, sys
mode = os.environ["TC_MODE"]
kind = os.environ["TC_KIND"]

def emit(text):
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except BrokenPipeError:
            pass
        raise SystemExit(141)

def emit_line(line):
    emit(line + "\n")

def emit_padding():
    # 1MiB, flushed in 2KiB chunks, so an early grep or gawk exit leaves
    # this producer blocked and it dies with SIGPIPE instead of exit 0.
    block = ("pad\n" * 512)
    for _ in range(512):
        emit(block)

if mode == "error":
    sys.stderr.write("Cannot find device \"eth0\"\n")
    raise SystemExit(1)
if mode == "empty":
    raise SystemExit(0)
if mode == "miss" and kind == "qdisc":
    emit_line("qdisc noqueue 0: root ")
    emit_line("qdisc fq 0: parent :1")
    emit_padding()
    raise SystemExit(0)
if mode == "miss" and kind == "filter":
    emit_line("filter protocol all pref 1 bpf other")
    emit_padding()
    raise SystemExit(0)
if mode == "hit" and kind == "qdisc":
    emit_line("qdisc mq 0: root ")
    emit_line("qdisc clsact ffff: parent ffff:fff1 ")
    emit_padding()
    raise SystemExit(0)
if mode == "hit" and kind == "filter":
    emit_line("filter protocol all pref 20044 bpf chain 0 handle 0x1 netledger_egres")
    emit_padding()
    raise SystemExit(0)
sys.stderr.write("unexpected tc mode=%s kind=%s\n" % (mode, kind))
raise SystemExit(9)
'
}

sigpipe_self_test() {
  local TC_MODE line qtext ftext gline rc merged
  TC_MODE=hit
  tc() { tc_sigpipe_stub "$@"; }

  # The fixture is large enough that these early exits must SIGPIPE. If one
  # of them returns 0, the self-test no longer reproduces the pipefail bug.
  rc=0
  (
    set -o pipefail
    tc qdisc show dev eth0 | command grep -q 'qdisc clsact '
  ) || rc=$?
  if ((rc == 0)); then
    echo "error: grep -q clsact check did not SIGPIPE under pipefail" >&2
    exit 1
  fi
  rc=0
  (
    set -o pipefail
    tc filter show dev eth0 egress | command grep -Eq 'netledger|pref 20044'
  ) || rc=$?
  if ((rc == 0)); then
    echo "error: grep -Eq egress check did not SIGPIPE under pipefail" >&2
    exit 1
  fi
  if command -v gawk >/dev/null 2>&1; then
    rc=0
    (
      set -o pipefail
      tc qdisc show dev eth0 | gawk '/ root( |$)/ { print; exit }' >/dev/null
    ) || rc=$?
    if ((rc == 0)); then
      echo "error: gawk early exit did not SIGPIPE under pipefail" >&2
      exit 1
    fi
  fi

  line="$(root_qdisc eth0)"
  if [[ "$line" != "qdisc mq 0: root " ]]; then
    echo "error: root qdisc line mismatch: [${line}]" >&2
    exit 1
  fi
  if ! qdisc_has_clsact eth0; then
    echo "error: clsact qdisc was missed under pipefail" >&2
    exit 1
  fi
  if ! egress_has_netledger eth0; then
    echo "error: netledger egress filter was missed under pipefail" >&2
    exit 1
  fi
  qtext="$(read_cmd_stdout tc qdisc show dev eth0)"
  ftext="$(read_cmd_stdout tc filter show dev eth0 egress)"
  grep -q 'qdisc clsact ' <<<"$qtext"
  grep -Eq 'netledger|pref 20044' <<<"$ftext"
  if command -v gawk >/dev/null 2>&1; then
    gline="$(gawk '/ root( |$)/ { print; exit }' <<<"$qtext")"
    if [[ "$gline" != "$line" ]]; then
      echo "error: gawk root qdisc match failed: [${gline}]" >&2
      exit 1
    fi
  fi

  TC_MODE=miss
  if qdisc_has_clsact eth0; then
    echo "error: absent clsact qdisc was reported present" >&2
    exit 1
  fi
  if egress_has_netledger eth0; then
    echo "error: absent egress filter was reported present" >&2
    exit 1
  fi
  line="$(root_qdisc eth0)"
  if [[ "$line" != "qdisc noqueue 0: root " ]]; then
    echo "error: miss-mode root qdisc line mismatch: [${line}]" >&2
    exit 1
  fi

  TC_MODE=empty
  if egress_has_netledger eth0; then
    echo "error: empty egress listing was reported present" >&2
    exit 1
  fi

  rc=0
  merged="$(
    {
      TC_MODE=error
      if qdisc_has_clsact eth0; then
        printf 'PRESENT\n'
      else
        printf 'ABSENT\n'
      fi
      printf 'CONTINUED\n'
    } 2>&1
  )" || rc=$?
  if ((rc == 0)) || [[ "$merged" == *CONTINUED* || "$merged" != *"tc qdisc show dev eth0 failed"* ]]; then
    echo "error: qdisc_has_clsact treated a tc failure as a normal result (rc=${rc}): ${merged}" >&2
    exit 1
  fi
  rc=0
  merged="$(
    {
      TC_MODE=error
      if egress_has_netledger eth0; then
        printf 'PRESENT\n'
      else
        printf 'ABSENT\n'
      fi
      printf 'CONTINUED\n'
    } 2>&1
  )" || rc=$?
  if ((rc == 0)) || [[ "$merged" == *CONTINUED* || "$merged" != *"tc filter show dev eth0 egress failed"* ]]; then
    echo "error: egress_has_netledger treated a tc failure as a normal result (rc=${rc}): ${merged}" >&2
    exit 1
  fi
  rc=0
  merged="$(
    {
      TC_MODE=error
      root_qdisc eth0
    } 2>&1
  )" || rc=$?
  if ((rc == 0)) || [[ "$merged" != *"tc qdisc show dev eth0 failed"* ]]; then
    echo "error: root_qdisc swallowed a tc failure (rc=${rc}): ${merged}" >&2
    exit 1
  fi

  unset -f tc
  unset TC_MODE
}

sigpipe_self_test

run_py_self_test() {
  local src
  src="$(
    ebpf_helper_python
    printf '\n'
    cat <<'PY'
def expect(cond, message):
    if not cond:
        die(message)

def expect_die(fn, message):
    import io
    old = sys.stderr
    sys.stderr = io.StringIO()
    try:
        try:
            fn()
        except SystemExit as err:
            if err.code in (0, None):
                sys.stderr = old
                die(message)
            return
        sys.stderr = old
        die(message)
    finally:
        sys.stderr = old

expect(exit_immediates(["0: (b7) w0 = 0", "1: (95) exit"]) == [0], "w0 = 0")
expect(exit_immediates(["0: (b7) w0 = 1", "1: (95) exit"]) == [1], "w0 = 1")
expect(exit_immediates(["0: (b7) r0 = 0x0", "1: (95) exit"]) == [0], "r0 = 0x0")
expect(exit_immediates(["0: (b7) r0 = 0x1", "1: (95) exit"]) == [1], "r0 = 0x1")
expect(exit_immediates(["0: (bf) r0 = r6", "1: (95) exit"]) == [None], "r0 = r6")
expect(
    exit_immediates(["0: (b7) r0 = 1", "1: (bf) r0 = r6", "2: (95) exit"]) == [None],
    "constant overwritten by r0 = r6",
)
expect(
    exit_immediates(["0: (b7) w0 = 1", "1: (07) r0 += 1", "2: (95) exit"]) == [None],
    "r0 +=")
expect(
    exit_immediates(["0: (61) r0 = *(u32 *)(r6 + 0)", "1: (95) exit"]) == [None],
    "r0 load",
)
expect(
    exit_immediates(["0: (b7) r0 = 1", "1: (85) call bpf_skb_cgroup_id#79", "2: (95) exit"])
    == [None],
    "call clears r0",
)
expect(
    exit_immediates(["0: (bf) r0 = r6", "1: (b7) w0 = 1", "2: (95) exit"]) == [1],
    "later w0 = 1",
)
expect(
    exit_immediates(["0: (b7) r0 = 1", "1: (15) if r0 == 0 goto pc+0", "2: (95) exit"]) == [1],
    "comparison is not a write",
)
expect(
    exit_immediates([
        "0: (b7) r0 = 2",
        "1: (15) if r1 == 0 goto pc+1",
        "2: (b7) r0 = 0",
        "3: (95) exit",
    ]) == [0, 2],
    "branch bypass keeps the jumped return",
)
expect(
    exit_immediates([
        "0: (b7) r0 = 1",
        "1: (05) goto pc+1",
        "2: (b7) r0 = 2",
        "3: (95) exit",
    ]) == [1],
    "unconditional jump skips the overwrite",
)
expect(
    exit_immediates([
        "0: (18) r6 = 0 ll",
        "2: (b7) r0 = 1",
        "3: (05) goto pc+1",
        "4: (b7) r0 = 2",
        "5: (95) exit",
    ]) == [1],
    "sparse lddw pc and goto pc+1",
)
expect(
    exit_immediates(["0: (b7) r0 = 1", "1: (05) goto pc+99", "2: (95) exit"]) == [None],
    "unknown goto fails closed",
)
expect(
    exit_immediates(["0: (b7) r0 = 1", "1: (05) goto label", "2: (95) exit"]) == [None],
    "unparseable goto fails closed",
)
ingress = {"name": "netledger_ingre", "type": "cgroup_skb", "id": 1}
egress = {"name": "netledger_egres", "type": "sched_cls", "id": 2}
expect(program_role(ingress)[0] == "ingress", "ingress role")
expect(program_role(egress)[:2] == ("egress", 0), "egress role")
expect_die(lambda: program_role({"name": "other", "type": "kprobe"}), "unknown type")
roles = {program_role(ingress)[0], program_role(egress)[0]}
expect(roles == {"ingress", "egress"}, "both roles")
only_ingress = {program_role({"name": "netledger_a", "type": "cgroup_skb"})[0], program_role({"name": "netledger_b", "type": "cgroup_skb"})[0]}
expect(only_ingress == {"ingress"}, "two ingress programs are not both roles")

zero = ["0x00"] * 16
raw_one = ["0x01", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00",
           "0x02", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]
mixed = []
for index in range(32):
    value = raw_one if index == 0 else zero
    mixed.append({"key": index, "values": [{"cpu": 0, "value": value, "formatted": {"rx": 99, "tx": 99}}]})
expect(require_counter_sum(mixed) == (1, 2), "raw bytes win over formatted")
btf_dump = []
for index in range(32):
    raw_value = raw_one if index == 0 else zero
    btf_dump.append({
        "key": ["0x00", "0x00", "0x00", "0x00"],
        "values": [{"cpu": 0, "value": raw_value}],
        "formatted": {
            "key": index,
            "values": [{"cpu": 0, "value": {"rx": 99, "tx": 99}}],
        },
    })
btf_pairs = []
counter_pairs(btf_dump, btf_pairs)
expect(len(btf_pairs) == 32, "BTF percpu entry is not double-counted")
expect(require_counter_sum(btf_dump) == (1, 2), "BTF formatted values are skipped")
formatted_only = [{"formatted": {"rx": 1, "tx": 2}} for _ in range(32)]
expect(require_counter_sum(formatted_only) == (32, 64), "formatted rx/tx fallback")
expect_die(lambda: require_counter_sum([]), "empty counter decode")
expect_die(lambda: require_counter_sum([{"foo": 1}]), "unrecognized counter shape")
expect_die(lambda: require_counter_sum(formatted_only[:1]), "fewer than 32 slots")
key = ["0x2a", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00", "0x00"]
expect(keys_from_dump([{"key": key}]) == {42}, "byte key")
expect(keys_from_dump([{"key": 42}]) == {42}, "integer key")
expect(keys_from_dump([{"key": "0x2a"}]) == {42}, "hex string key")
PY
  )"
  python3 - <<<"$src"
}
run_py_self_test

py_out="$(mktemp)"
py_err="$(mktemp)"
py_rc=0
py_failed=0
set +e
py self-test >"$py_out" 2>"$py_err"
py_rc=$?
set -e
if ((py_rc == 0)); then
  echo "error: py self-test still runs inside verify-ebpf.sh" >&2
  py_failed=1
elif ! grep -F -q 'unknown helper command self-test' "$py_err"; then
  echo "error: py self-test did not report an unknown command" >&2
  cat "$py_err" >&2
  py_failed=1
fi
rm -f "$py_out" "$py_err"
if ((py_failed != 0)); then
  exit 1
fi

assert_usage_rejects "$prod" --self-test
assert_usage_rejects "$prod" --self-test extra
assert_usage_rejects "$prod"
assert_usage_rejects "$prod" a b

echo "verify-ebpf: self-test OK"
