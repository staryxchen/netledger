# fish completion for netledger

function __netledger_interfaces
  if test -d /sys/class/net -a -r /sys/class/net
    for path in /sys/class/net/*
      test -e "$path" -o -L "$path"; or continue
      basename -- "$path"
    end
  end
end

set -l __netledger_commands init sample collect status history alert live metrics check-config version help

complete -c netledger -f

# Global options (before subcommand)
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -s V -l version -d 'Print version information'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -s h -l help -d 'Print help message'

# Subcommands
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a init -d 'Detect host interface and timezone and generate config.toml'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a sample -d 'Collect one counter snapshot and persist atomically'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a collect -d 'Run the resident sampler until SIGTERM'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a status -d 'Show today and current-month traffic summary'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a history -d 'Show daily, weekly, monthly, or yearly traffic history'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a alert -d 'Evaluate current billing period usage against configured quota'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a live -d 'Stream live interface throughput rates'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a metrics -d 'Export read-only Prometheus 0.0.4 text metrics'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a check-config -d 'Validate config file and runtime environment'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a version -d 'Print version information'
complete -c netledger -n "not __fish_seen_subcommand_from $__netledger_commands" -a help -d 'Print global or command-specific help'

# init
complete -c netledger -n '__fish_seen_subcommand_from init' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from init' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Override detected network interface'
complete -c netledger -n '__fish_seen_subcommand_from init' -l write -d 'Write generated config to target path'
complete -c netledger -n '__fish_seen_subcommand_from init' -l force -d 'Overwrite existing config file (requires --write)'
complete -c netledger -n '__fish_seen_subcommand_from init' -l timezone -x -d 'Override detected IANA timezone'
complete -c netledger -n '__fish_seen_subcommand_from init' -l data-dir -r -a '(__fish_complete_directories)' -d 'Override data_dir path'
complete -c netledger -n '__fish_seen_subcommand_from init' -s h -l help -d 'Print help message'

# sample
complete -c netledger -n '__fish_seen_subcommand_from sample' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from sample' -l quiet -d 'Suppress normal output'
complete -c netledger -n '__fish_seen_subcommand_from sample' -s h -l help -d 'Print help message'

# collect
complete -c netledger -n '__fish_seen_subcommand_from collect' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from collect' -l quiet -d 'Suppress normal output'
complete -c netledger -n '__fish_seen_subcommand_from collect' -s h -l help -d 'Print help message'

# status
complete -c netledger -n '__fish_seen_subcommand_from status' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from status' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Target configured interface'
complete -c netledger -n '__fish_seen_subcommand_from status' -l all -d 'Show all configured interfaces'
complete -c netledger -n '__fish_seen_subcommand_from status' -l compact -d 'Single-line summary output'
complete -c netledger -n '__fish_seen_subcommand_from status' -l json -d 'Emit JSON output'
complete -c netledger -n '__fish_seen_subcommand_from status' -l check-quota -d 'Exit with quota status code (0/3/4)'
complete -c netledger -n '__fish_seen_subcommand_from status' -s h -l help -d 'Print help message'

# alert
complete -c netledger -n '__fish_seen_subcommand_from alert' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from alert' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Target configured interface'
complete -c netledger -n '__fish_seen_subcommand_from alert' -l estimate -d 'Evaluate projected end-of-period traffic'
complete -c netledger -n '__fish_seen_subcommand_from alert' -l fail-on-unhealthy -d 'Exit with code 1 when quota is ok and unhealthy'
complete -c netledger -n '__fish_seen_subcommand_from alert' -l quiet -d 'Suppress normal output'
complete -c netledger -n '__fish_seen_subcommand_from alert' -l json -d 'Emit JSON output'
complete -c netledger -n '__fish_seen_subcommand_from alert' -s h -l help -d 'Print help message'

# history
complete -c netledger -n '__fish_seen_subcommand_from history' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from history' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Target configured interface'
complete -c netledger -n '__fish_seen_subcommand_from history' -l all -d 'Show all configured interfaces'
complete -c netledger -n '__fish_seen_subcommand_from history' -l days -x -d 'Show last N days (1..=3650)'
complete -c netledger -n '__fish_seen_subcommand_from history' -l weeks -x -d 'Show last N ISO weeks (1..=520)'
complete -c netledger -n '__fish_seen_subcommand_from history' -l months -x -d 'Show last N months (1..=120)'
complete -c netledger -n '__fish_seen_subcommand_from history' -l years -x -d 'Show last N years (1..=10)'
complete -c netledger -n '__fish_seen_subcommand_from history' -l begin -x -d 'Start date for history (YYYY-MM-DD)'
complete -c netledger -n '__fish_seen_subcommand_from history' -l end -x -d 'End date for history (YYYY-MM-DD)'
complete -c netledger -n '__fish_seen_subcommand_from history' -l top -x -d 'Show top N days by total traffic (1..=3650)'
complete -c netledger -n '__fish_seen_subcommand_from history' -l by-service -d 'Show services and unattributed'
complete -c netledger -n '__fish_seen_subcommand_from history' -l json -d 'Emit JSON output'
complete -c netledger -n '__fish_seen_subcommand_from history' -s h -l help -d 'Print help message'

# live
complete -c netledger -n '__fish_seen_subcommand_from live' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from live' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Target interface or iface1+iface2 merge'
complete -c netledger -n '__fish_seen_subcommand_from live' -l interval -x -d 'Polling interval in seconds (1..=60)'
complete -c netledger -n '__fish_seen_subcommand_from live' -l duration -x -d 'Stop live monitoring after N seconds (1..=86400)'
complete -c netledger -n '__fish_seen_subcommand_from live' -l stream -d 'Emit timestamped line-by-line text'
complete -c netledger -n '__fish_seen_subcommand_from live' -l json -d 'Emit newline-delimited JSON output'
complete -c netledger -n '__fish_seen_subcommand_from live' -s h -l help -d 'Print help message'

# metrics
complete -c netledger -n '__fish_seen_subcommand_from metrics' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from metrics' -s i -l interface -x -a '(__netledger_interfaces)' -d 'Export only a configured interface'
complete -c netledger -n '__fish_seen_subcommand_from metrics' -l output -r -F -d 'Atomically write Prometheus text to file'
complete -c netledger -n '__fish_seen_subcommand_from metrics' -s h -l help -d 'Print help message'

# check-config
complete -c netledger -n '__fish_seen_subcommand_from check-config' -s c -l config -r -F -d 'Path to config file'
complete -c netledger -n '__fish_seen_subcommand_from check-config' -l json -d 'Emit JSON output'
complete -c netledger -n '__fish_seen_subcommand_from check-config' -s h -l help -d 'Print help message'

# version
complete -c netledger -n '__fish_seen_subcommand_from version' -s h -l help -d 'Print help message'

# help
complete -c netledger -n '__fish_seen_subcommand_from help' -s h -l help -d 'Print help message'
complete -c netledger -n '__fish_seen_subcommand_from help' -a "$__netledger_commands"
