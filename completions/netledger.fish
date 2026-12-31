# fish completion for netledger

function __netledger_interfaces
  if test -d /sys/class/net -a -r /sys/class/net
    for path in /sys/class/net/*
      test -e "$path" -o -L "$path"; or continue
      basename -- "$path"
    end
  end
end

function __netledger_subcommand
  set -l tokens (commandline -opc)
  set -l count (count $tokens)
  set -l i 2
  while test $i -le $count
    set -l tok $tokens[$i]
    switch $tok
      case -c --config -i --interface --timezone --data-dir --days --weeks --months --years --begin --end --top --interval --duration --mode --output
        set i (math $i + 2)
      case '-*'
        set i (math $i + 1)
      case '*'
        printf '%s\n' $tok
        return 0
    end
  end
  return 1
end

function __netledger_using_command
  set -l cmd (__netledger_subcommand)
  test -n "$cmd"; and test "$cmd" = "$argv[1]"
end

function __netledger_needs_command
  not __netledger_subcommand >/dev/null
end

function __netledger_has_opt
  set -l tokens (commandline -opc)
  set -l count (count $tokens)
  set -l i 2
  while test $i -le $count
    set -l tok $tokens[$i]
    set -l matched ""
    switch $tok
      case -c --config -i --interface --timezone --data-dir --days --weeks --months --years --begin --end --top --interval --duration --mode --output
        # Ignore a trailing value-taking option whose argument is currently being completed
        # so its own -x/-a rule stays active for space-separated value completion.
        if test $i -lt $count
          set matched $tok
        end
        set i (math $i + 2)
      case '--'
        break
      case '--*=*'
        set matched (string replace -r '=.*$' '' -- $tok)
        set i (math $i + 1)
      case '-*'
        set matched $tok
        set i (math $i + 1)
      case '*'
        set i (math $i + 1)
    end
    if test -n "$matched"; and contains -- $matched $argv
      return 0
    end
  end
  return 1
end

function __netledger_help_needs_topic
  set -l tokens (commandline -opc)
  set -l count (count $tokens)
  set -l i 2
  set -l seen_help 0
  while test $i -le $count
    set -l tok $tokens[$i]
    switch $tok
      case -c --config -i --interface --timezone --data-dir --days --weeks --months --years --begin --end --top --interval --duration --mode --output
        set i (math $i + 2)
      case '-*'
        set i (math $i + 1)
      case '*'
        if test $seen_help -eq 0
          if test "$tok" != help
            return 1
          end
          set seen_help 1
          set i (math $i + 1)
        else
          return 1
        end
    end
  end
  test $seen_help -eq 1
end

set -l __netledger_commands init sample collect status history alert live metrics check-config version help

complete -c netledger -f

# Global options (before subcommand)
complete -c netledger -n '__netledger_needs_command' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_needs_command' -s V -l version -d 'Print version information'
complete -c netledger -n '__netledger_needs_command' -s h -l help -d 'Print help message'

# Subcommands
complete -c netledger -n '__netledger_needs_command' -a init -d 'Detect host interface and timezone and generate config.toml'
complete -c netledger -n '__netledger_needs_command' -a sample -d 'Collect one counter snapshot and persist atomically'
complete -c netledger -n '__netledger_needs_command' -a collect -d 'Run the resident sampler until SIGTERM'
complete -c netledger -n '__netledger_needs_command' -a status -d 'Show traffic summary (yesterday, today, periods, all-time)'
complete -c netledger -n '__netledger_needs_command' -a history -d 'Show daily, weekly, monthly, or yearly traffic history'
complete -c netledger -n '__netledger_needs_command' -a alert -d 'Evaluate current billing period usage against configured quota'
complete -c netledger -n '__netledger_needs_command' -a live -d 'Stream live interface throughput rates'
complete -c netledger -n '__netledger_needs_command' -a metrics -d 'Export read-only Prometheus 0.0.4 text metrics'
complete -c netledger -n '__netledger_needs_command' -a check-config -d 'Validate config file and runtime environment'
complete -c netledger -n '__netledger_needs_command' -a version -d 'Print version information'
complete -c netledger -n '__netledger_needs_command' -a help -d 'Print global or command-specific help'

# init
complete -c netledger -n '__netledger_using_command init' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command init' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Override detected network interface'
complete -c netledger -n '__netledger_using_command init' -l write -d 'Write generated config to target path'
complete -c netledger -n '__netledger_using_command init' -l force -d 'Overwrite existing config file (requires --write)'
complete -c netledger -n '__netledger_using_command init' -l timezone -x -d 'Override detected IANA timezone'
complete -c netledger -n '__netledger_using_command init' -l data-dir -r -a '(__fish_complete_directories)' -d 'Override data_dir path'
complete -c netledger -n '__netledger_using_command init' -s h -l help -d 'Print help message'

# sample
complete -c netledger -n '__netledger_using_command sample' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command sample' -l quiet -d 'Suppress normal output'
complete -c netledger -n '__netledger_using_command sample' -s h -l help -d 'Print help message'

# collect
complete -c netledger -n '__netledger_using_command collect' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command collect' -l quiet -d 'Suppress normal output'
complete -c netledger -n '__netledger_using_command collect' -s h -l help -d 'Print help message'

# status
complete -c netledger -n '__netledger_using_command status' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command status; and not __netledger_has_opt -i --interface --all' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Target configured interface'
complete -c netledger -n '__netledger_using_command status; and not __netledger_has_opt --all -i --interface --check-quota' -l all -d 'Show all configured interfaces'
complete -c netledger -n '__netledger_using_command status; and not __netledger_has_opt --compact --oneline --csv --json' -l compact -d 'Single-line human-readable summary output'
complete -c netledger -n '__netledger_using_command status; and not __netledger_has_opt --oneline --compact --csv --json' -l oneline -d 'Semicolon-delimited raw-byte single-line output'
complete -c netledger -n '__netledger_using_command status; and not __netledger_has_opt --csv --compact --oneline --json' -l csv -d 'Emit RFC-4180 CSV output with header'
complete -c netledger -n '__netledger_using_command status; and not __netledger_has_opt --json --compact --oneline --csv' -l json -d 'Emit JSON output'
complete -c netledger -n '__netledger_using_command status; and not __netledger_has_opt --check-quota --all' -l check-quota -d 'Exit with quota status code (0/3/4)'
complete -c netledger -n '__netledger_using_command status' -s h -l help -d 'Print help message'

# alert
complete -c netledger -n '__netledger_using_command alert' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command alert' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Target configured interface'
complete -c netledger -n '__netledger_using_command alert' -l estimate -d 'Evaluate projected end-of-period traffic'
complete -c netledger -n '__netledger_using_command alert' -l fail-on-unhealthy -d 'Exit with code 1 when quota is ok and unhealthy'
complete -c netledger -n '__netledger_using_command alert; and not __netledger_has_opt --quiet --json' -l quiet -d 'Suppress normal output'
complete -c netledger -n '__netledger_using_command alert; and not __netledger_has_opt --json --quiet' -l json -d 'Emit JSON output'
complete -c netledger -n '__netledger_using_command alert' -s h -l help -d 'Print help message'

# history
complete -c netledger -n '__netledger_using_command history' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt -i --interface --all' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Target configured interface'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --all -i --interface --by-service' -l all -d 'Show all configured interfaces'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --days --weeks --months --years --begin --end --top' -l days -x -d 'Show last N days (1..=3650)'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --days --weeks --months --years --begin --end --top' -l weeks -x -d 'Show last N ISO weeks (1..=520)'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --days --weeks --months --years --begin --end --top' -l months -x -d 'Show last N months (1..=120)'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --days --weeks --months --years --begin --end --top' -l years -x -d 'Show last N years (1..=10)'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --begin --days --weeks --months --years' -l begin -x -d 'Start date for daily history (YYYY-MM-DD)'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --end --days --weeks --months --years' -l end -x -d 'End date for daily history (YYYY-MM-DD)'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --top --days --weeks --months --years' -l top -x -d 'Show top N days by total traffic (1..=3650)'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --by-service --all' -l by-service -d 'Show services and unattributed'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --csv --json' -l csv -d 'Emit RFC-4180 CSV output with header'
complete -c netledger -n '__netledger_using_command history; and not __netledger_has_opt --json --csv' -l json -d 'Emit JSON output'
complete -c netledger -n '__netledger_using_command history' -s h -l help -d 'Print help message'

# live
complete -c netledger -n '__netledger_using_command live' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command live' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Target interface or iface1+iface2 merge'
complete -c netledger -n '__netledger_using_command live' -l interval -x -d 'Polling interval in seconds (1..=60)'
complete -c netledger -n '__netledger_using_command live' -l duration -x -d 'Stop live monitoring after N seconds (1..=86400)'
complete -c netledger -n '__netledger_using_command live' -l mode -x -a 'rate transfer' -d 'Display mode (rate or transfer)'
complete -c netledger -n '__netledger_using_command live; and not __netledger_has_opt --stream --json' -l stream -d 'Emit timestamped line-by-line text'
complete -c netledger -n '__netledger_using_command live; and not __netledger_has_opt --json --stream' -l json -d 'Emit newline-delimited JSON output'
complete -c netledger -n '__netledger_using_command live' -s h -l help -d 'Print help message'

# metrics
complete -c netledger -n '__netledger_using_command metrics' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command metrics' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Export only a configured interface'
complete -c netledger -n '__netledger_using_command metrics' -l output -r -F -d 'Atomically write Prometheus text to file'
complete -c netledger -n '__netledger_using_command metrics' -s h -l help -d 'Print help message'

# check-config
complete -c netledger -n '__netledger_using_command check-config' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__netledger_using_command check-config' -l json -d 'Emit JSON output'
complete -c netledger -n '__netledger_using_command check-config' -s h -l help -d 'Print help message'

# version
complete -c netledger -n '__netledger_using_command version' -s h -l help -d 'Print help message'

# help
complete -c netledger -n '__netledger_using_command help' -s h -l help -d 'Print help message'
complete -c netledger -n '__netledger_help_needs_topic' -a "$__netledger_commands"
