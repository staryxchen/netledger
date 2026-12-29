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

_netledger() {
  local cur prev cmd i word opt val
  local commands="init sample collect status history alert live metrics check-config version help"
  local global_opts="-c --config -V --version -h --help"

  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev=""
  if ((COMP_CWORD > 0)); then
    prev="${COMP_WORDS[COMP_CWORD - 1]}"
  fi

  cmd=""
  i=1
  while ((i < COMP_CWORD)); do
    word="${COMP_WORDS[i]}"
    case "$word" in
      -c|--config|-i|--interface|--timezone|--data-dir|--days|--weeks|--months|--years|--begin|--end|--top|--interval|--duration|--output)
        ((i += 2))
        continue
        ;;
      -*)
        ((i += 1))
        continue
        ;;
      *)
        cmd="$word"
        break
        ;;
    esac
  done

  # Handle --option=value forms
  if [[ "$cur" == --*=* ]]; then
    opt="${cur%%=*}"
    val="${cur#*=}"
    case "$opt" in
      --config|--output)
        mapfile -t COMPREPLY < <(compgen -f -- "$val")
        COMPREPLY=("${COMPREPLY[@]/#/${opt}=}")
        return 0
        ;;
      --data-dir)
        mapfile -t COMPREPLY < <(compgen -d -- "$val")
        COMPREPLY=("${COMPREPLY[@]/#/${opt}=}")
        return 0
        ;;
      --interface)
        mapfile -t COMPREPLY < <(compgen -W "$(_netledger_interfaces)" -- "$val")
        COMPREPLY=("${COMPREPLY[@]/#/${opt}=}")
        return 0
        ;;
      *)
        return 0
        ;;
    esac
  fi

  # Handle space-separated option values
  case "$prev" in
    -c|--config|--output)
      mapfile -t COMPREPLY < <(compgen -f -- "$cur")
      return 0
      ;;
    --data-dir)
      mapfile -t COMPREPLY < <(compgen -d -- "$cur")
      return 0
      ;;
    -i|--interface)
      mapfile -t COMPREPLY < <(compgen -W "$(_netledger_interfaces)" -- "$cur")
      return 0
      ;;
    --timezone|--days|--weeks|--months|--years|--begin|--end|--top|--interval|--duration)
      return 0
      ;;
  esac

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
      else
        mapfile -t COMPREPLY < <(compgen -W "$commands" -- "$cur")
      fi
      ;;
  esac
}

complete -F _netledger netledger
