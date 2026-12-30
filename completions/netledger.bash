# bash completion for netledger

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
    --timezone|--days|--weeks|--months|--years|--begin|--end|--top|--interval|--duration)
      COMPREPLY=()
      return 0
      ;;
    *)
      return 1
      ;;
  esac

  if [[ -n "$prefix" && ${#COMPREPLY[@]} -gt 0 ]]; then
    COMPREPLY=("${COMPREPLY[@]/#/${prefix}}")
  fi
  return 0
}

_netledger() {
  local cur prev prev2 cmd i word opt val help_has_topic
  local commands="init sample collect status history alert live metrics check-config version help"
  local global_opts="-c --config -V --version -h --help"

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
  i=1
  while ((i < COMP_CWORD)); do
    word="${COMP_WORDS[i]}"
    case "$word" in
      -c|--config|-i|--interface|--timezone|--data-dir|--days|--weeks|--months|--years|--begin|--end|--top|--interval|--duration|--output)
        if [[ "$word" == --* && $((i + 1)) -lt COMP_CWORD && "${COMP_WORDS[i + 1]}" == "=" ]]; then
          ((i += 3))
        else
          ((i += 2))
        fi
        continue
        ;;
      -*)
        ((i += 1))
        continue
        ;;
      *)
        if [[ -z "$cmd" ]]; then
          cmd="$word"
          if [[ "$cmd" != "help" ]]; then
            break
          fi
        else
          help_has_topic=1
          break
        fi
        ((i += 1))
        ;;
    esac
  done

  # Handle --option=value forms when '=' is not in COMP_WORDBREAKS
  if [[ "$cur" == --*=* ]]; then
    opt="${cur%%=*}"
    val="${cur#*=}"
    _netledger_complete_opt_value "$opt" "$val" "${opt}=" || true
    return 0
  fi

  # Handle --option= and --option=value forms split on '=' by default COMP_WORDBREAKS
  if [[ "$cur" == "=" && "$prev" == --* ]]; then
    _netledger_complete_opt_value "$prev" "" || true
    return 0
  fi
  if [[ "$prev" == "=" && "$prev2" == --* ]]; then
    _netledger_complete_opt_value "$prev2" "$cur" || true
    return 0
  fi

  # Handle space-separated option values
  if _netledger_complete_opt_value "$prev" "$cur"; then
    return 0
  fi

  if [[ -z "$cmd" ]]; then
    if [[ "$cur" == -* ]]; then
      mapfile -t COMPREPLY < <(compgen -W "$global_opts" -- "$cur")
    else
      mapfile -t COMPREPLY < <(compgen -W "$commands" -- "$cur")
    fi
    return 0
  fi

  case "$cmd" in
    init)
      mapfile -t COMPREPLY < <(compgen -W "-c --config -i --interface --write --force --timezone --data-dir -h --help" -- "$cur")
      ;;
    sample)
      mapfile -t COMPREPLY < <(compgen -W "-c --config --quiet -h --help" -- "$cur")
      ;;
    collect)
      mapfile -t COMPREPLY < <(compgen -W "-c --config --quiet -h --help" -- "$cur")
      ;;
    status)
      mapfile -t COMPREPLY < <(compgen -W "-c --config -i --interface --all --compact --json --check-quota -h --help" -- "$cur")
      ;;
    alert)
      mapfile -t COMPREPLY < <(compgen -W "-c --config -i --interface --estimate --fail-on-unhealthy --quiet --json -h --help" -- "$cur")
      ;;
    history)
      mapfile -t COMPREPLY < <(compgen -W "-c --config -i --interface --all --days --weeks --months --years --begin --end --top --by-service --json -h --help" -- "$cur")
      ;;
    live)
      mapfile -t COMPREPLY < <(compgen -W "-c --config -i --interface --interval --duration --stream --json -h --help" -- "$cur")
      ;;
    metrics)
      mapfile -t COMPREPLY < <(compgen -W "-c --config -i --interface --output -h --help" -- "$cur")
      ;;
    check-config)
      mapfile -t COMPREPLY < <(compgen -W "-c --config --json -h --help" -- "$cur")
      ;;
    version)
      mapfile -t COMPREPLY < <(compgen -W "-h --help" -- "$cur")
      ;;
    help)
      if [[ "$cur" == -* ]]; then
        mapfile -t COMPREPLY < <(compgen -W "-h --help" -- "$cur")
      elif ((help_has_topic == 0)); then
        mapfile -t COMPREPLY < <(compgen -W "$commands" -- "$cur")
      fi
      ;;
  esac
}

complete -F _netledger netledger
