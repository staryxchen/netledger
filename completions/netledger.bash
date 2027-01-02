# bash completion for netledger
# shellcheck shell=bash

_netledger_interfaces() {
  local path name
  if [[ ! -d /sys/class/net || ! -r /sys/class/net ]]; then
    return 0
  fi
  for path in /sys/class/net/*; do
    [[ -e "$path" || -L "$path" ]] || continue
    name="${path##*/}"
    printf '%s\n' "$name"
  done
}

_netledger_is_value_opt() {
  case "$1" in
    -c|--config|-i|--interface|--timezone|--data-dir|--days|--weeks|--months|--years|--begin|--end|--top|--interval|--duration|--mode|--output)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

_netledger_complete_opt_value() {
  local opt="$1"
  local val="$2"
  local prefix="${3:-}"

  case "$opt" in
    -c|--config|--output)
      compopt -o filenames 2>/dev/null || true
      mapfile -t COMPREPLY < <(compgen -f -- "$val")
      ;;
    --data-dir)
      compopt -o filenames 2>/dev/null || true
      mapfile -t COMPREPLY < <(compgen -d -- "$val")
      ;;
    -i|--interface)
      mapfile -t COMPREPLY < <(compgen -W "$(_netledger_interfaces)" -- "$val")
      ;;
    --mode)
      mapfile -t COMPREPLY < <(compgen -W "rate transfer" -- "$val")
      ;;
    *)
      if _netledger_is_value_opt "$opt"; then
        COMPREPLY=()
        return 0
      fi
      return 1
      ;;
  esac

  if [[ -n "$prefix" && ${#COMPREPLY[@]} -gt 0 ]]; then
    COMPREPLY=("${COMPREPLY[@]/#/${prefix}}")
  fi
  return 0
}

_netledger_seen_any() {
  local seen_opts="$1"
  shift
  local opt
  for opt in "$@"; do
    if [[ "$seen_opts" == *" ${opt} "* ]]; then
      return 0
    fi
  done
  return 1
}

_netledger_opt_excluded() {
  local cmd="$1"
  local seen_opts="$2"
  local opt="$3"

  if _netledger_seen_any "$seen_opts" "$opt"; then
    return 0
  fi

  case "$opt" in
    -c|--config)
      _netledger_seen_any "$seen_opts" -c --config && return 0
      ;;
    -i|--interface)
      _netledger_seen_any "$seen_opts" -i --interface && return 0
      ;;
    -h|--help)
      _netledger_seen_any "$seen_opts" -h --help && return 0
      ;;
    -V|--version)
      _netledger_seen_any "$seen_opts" -V --version && return 0
      ;;
  esac

  case "${cmd}:${opt}" in
    status:-i|status:--interface)
      _netledger_seen_any "$seen_opts" --all && return 0
      ;;
    status:--all)
      _netledger_seen_any "$seen_opts" -i --interface --check-quota && return 0
      ;;
    status:--check-quota)
      _netledger_seen_any "$seen_opts" --all && return 0
      ;;
    status:--compact)
      _netledger_seen_any "$seen_opts" --oneline --csv --json && return 0
      ;;
    status:--oneline)
      _netledger_seen_any "$seen_opts" --compact --csv --json && return 0
      ;;
    status:--csv)
      _netledger_seen_any "$seen_opts" --compact --oneline --json && return 0
      ;;
    status:--json)
      _netledger_seen_any "$seen_opts" --compact --oneline --csv && return 0
      ;;
    alert:--quiet)
      _netledger_seen_any "$seen_opts" --json && return 0
      ;;
    alert:--json)
      _netledger_seen_any "$seen_opts" --quiet && return 0
      ;;
    history:-i|history:--interface)
      _netledger_seen_any "$seen_opts" --all && return 0
      ;;
    history:--all)
      _netledger_seen_any "$seen_opts" -i --interface --by-service && return 0
      ;;
    history:--by-service)
      _netledger_seen_any "$seen_opts" --all && return 0
      ;;
    history:--csv)
      _netledger_seen_any "$seen_opts" --json && return 0
      ;;
    history:--json)
      _netledger_seen_any "$seen_opts" --csv && return 0
      ;;
    history:--days|history:--weeks|history:--months|history:--years)
      _netledger_seen_any "$seen_opts" --days --weeks --months --years --begin --end --top && return 0
      ;;
    history:--begin|history:--end|history:--top)
      _netledger_seen_any "$seen_opts" --days --weeks --months --years && return 0
      ;;
    live:--stream)
      _netledger_seen_any "$seen_opts" --json && return 0
      ;;
    live:--json)
      _netledger_seen_any "$seen_opts" --stream && return 0
      ;;
  esac

  return 1
}

_netledger_filter_opts() {
  local cmd="$1"
  local seen_opts="$2"
  shift 2
  local opt
  filtered_opts=""

  for opt in "$@"; do
    if ! _netledger_opt_excluded "$cmd" "$seen_opts" "$opt"; then
      if [[ -n "$filtered_opts" ]]; then
        filtered_opts+=" ${opt}"
      else
        filtered_opts="$opt"
      fi
    fi
  done
}

_netledger_reply_filtered_opts() {
  local cmd="$1"
  local seen_opts="$2"
  local cur="$3"
  shift 3
  local filtered_opts=""

  _netledger_filter_opts "$cmd" "$seen_opts" "$@"
  mapfile -t COMPREPLY < <(compgen -W "$filtered_opts" -- "$cur")
}

_netledger() {
  local cur prev prev2 cmd i word opt val help_has_topic seen_opts
  local commands="init sample collect status history alert live metrics check-config version help"
  local global_opts=(-c --config -V --version -h --help)

  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev=""
  prev2=""
  if ((COMP_CWORD > 0)); then
    prev="${COMP_WORDS[COMP_CWORD - 1]}"
  fi
  if ((COMP_CWORD > 1)); then
    prev2="${COMP_WORDS[COMP_CWORD - 2]}"
  fi

  cmd=""
  help_has_topic=0
  seen_opts=" "
  i=1
  while ((i < COMP_CWORD)); do
    word="${COMP_WORDS[i]}"
    if _netledger_is_value_opt "$word"; then
      seen_opts+="${word} "
      if [[ "$word" == --* ]] && ((i + 1 < COMP_CWORD)) && [[ "${COMP_WORDS[i + 1]}" == "=" ]]; then
        ((i += 3))
      else
        ((i += 2))
      fi
      continue
    fi
    case "$word" in
      --)
        break
        ;;
      --*=*)
        seen_opts+="${word%%=*} "
        ((i += 1))
        continue
        ;;
      -*)
        seen_opts+="${word} "
        ((i += 1))
        continue
        ;;
      *)
        if [[ -z "$cmd" ]]; then
          cmd="$word"
        elif [[ "$cmd" == "help" ]]; then
          help_has_topic=1
        fi
        ((i += 1))
        ;;
    esac
  done

  # Handle --option= and --option=value forms split on '=' by default COMP_WORDBREAKS,
  # and space-separated option values, only when cur is actually the value of a preceding option.
  if ((i > COMP_CWORD)); then
    if [[ "$cur" == "=" && "$prev" == --* ]]; then
      _netledger_complete_opt_value "$prev" "" || true
      return 0
    fi
    if [[ "$prev" == "=" && "$prev2" == --* ]]; then
      _netledger_complete_opt_value "$prev2" "$cur" || true
      return 0
    fi

    if _netledger_complete_opt_value "$prev" "$cur"; then
      return 0
    fi
  fi

  # Handle --option=value forms when '=' is not in COMP_WORDBREAKS
  if [[ "$cur" == --*=* ]]; then
    opt="${cur%%=*}"
    val="${cur#*=}"
    _netledger_complete_opt_value "$opt" "$val" "${opt}=" || true
    return 0
  fi

  if [[ -z "$cmd" ]]; then
    if [[ "$cur" == -* ]]; then
      _netledger_reply_filtered_opts "" "$seen_opts" "$cur" "${global_opts[@]}"
    else
      mapfile -t COMPREPLY < <(compgen -W "$commands" -- "$cur")
    fi
    return 0
  fi

  case "$cmd" in
    init)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config -i --interface --write --force --timezone --data-dir -h --help
      ;;
    sample)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config --quiet -h --help
      ;;
    collect)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config --quiet -h --help
      ;;
    status)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config -i --interface --all --compact --oneline --csv --json --check-quota -h --help
      ;;
    alert)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config -i --interface --estimate --fail-on-unhealthy --quiet --json -h --help
      ;;
    history)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config -i --interface --all --days --weeks --months --years --begin --end --top --by-service --csv --json -h --help
      ;;
    live)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config -i --interface --interval --duration --mode --stream --json -h --help
      ;;
    metrics)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config -i --interface --output -h --help
      ;;
    check-config)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -c --config --json -h --help
      ;;
    version)
      _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -h --help
      ;;
    help)
      if [[ "$cur" == -* ]]; then
        _netledger_reply_filtered_opts "$cmd" "$seen_opts" "$cur" -h --help
      elif ((help_has_topic == 0)); then
        mapfile -t COMPREPLY < <(compgen -W "$commands" -- "$cur")
      fi
      ;;
  esac
}

complete -F _netledger netledger
