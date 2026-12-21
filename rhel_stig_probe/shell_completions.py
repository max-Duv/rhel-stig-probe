"""Embedded shell completion scripts for air-gapped installs."""
from __future__ import annotations

BASH_COMPLETION = r'''# Bash completion for rhel-stig-probe
# Install: eval "$(rhel-stig-probe completions bash)"
#     Or:  rhel-stig-probe completions bash > /etc/bash_completion.d/rhel-stig-probe

_rhel_stig_probe() {
    local cur prev subcmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    subcmd=""
    for ((i=1; i < COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            scan|compare|aggregate|remote-scan|list-probes|verify-bundle|dump-config|completions)
                subcmd="${COMP_WORDS[i]}"
                break
                ;;
        esac
    done

    if [ -z "$subcmd" ]; then
        COMPREPLY=( $(compgen -W "scan compare aggregate remote-scan list-probes verify-bundle dump-config completions --version --help" -- "$cur") )
        return
    fi

    case "$prev" in
        --config|--benchmark|--exceptions|--compare|--sign-key|--ssh-key|--plugin-dir)
            COMPREPLY=( $(compgen -f -- "$cur") )
            return
            ;;
        --xccdf-results)
            COMPREPLY=( $(compgen -f -X '!*.xml' -- "$cur") )
            return
            ;;
        --out-dir)
            COMPREPLY=( $(compgen -d -- "$cur") )
            return
            ;;
        --profile|--stem|--ssh-port|--ssh-opts|--timeout|-j|--parallel)
            return
            ;;
        --formats)
            COMPREPLY=( $(compgen -W "all json csv ckl cklb ohdf oscal poam sarif xccdf sh yml html jsonl cef syslog" -- "$cur") )
            return
            ;;
    esac

    case "$subcmd" in
        scan)
            COMPREPLY=( $(compgen -W "--config --out-dir --stem --xccdf-results --run-oscap --benchmark --profile --exceptions --compare --allow-intrusive --skip-probes --bundle --sign-key --verbose -v --parallel -j --strict --nist-map --plugin-dir --formats --help" -- "$cur") )
            ;;
        compare)
            case "$cur" in
                -*) COMPREPLY=( $(compgen -W "--swap --help" -- "$cur") ) ;;
                *)  COMPREPLY=( $(compgen -f -X '!*.json' -- "$cur") ) ;;
            esac
            ;;
        aggregate)
            case "$cur" in
                -*) COMPREPLY=( $(compgen -W "--out-dir --stem --help" -- "$cur") ) ;;
                *)  COMPREPLY=( $(compgen -f -X '!*.json' -- "$cur") ) ;;
            esac
            ;;
        remote-scan)
            COMPREPLY=( $(compgen -W "--ssh-key --ssh-port --ssh-opts --out-dir --timeout --parallel -j --verbose -v --help" -- "$cur") )
            ;;
        verify-bundle)
            COMPREPLY=( $(compgen -f -X '!*.tar.gz' -- "$cur") )
            ;;
        completions)
            COMPREPLY=( $(compgen -W "bash zsh" -- "$cur") )
            ;;
    esac
}

complete -F _rhel_stig_probe rhel-stig-probe
complete -F _rhel_stig_probe python3\ -m\ rhel_stig_probe
'''

ZSH_COMPLETION = r'''#compdef rhel-stig-probe
# Zsh completion for rhel-stig-probe
# Install: eval "$(rhel-stig-probe completions zsh)"
#     Or:  rhel-stig-probe completions zsh > "${fpath[1]}/_rhel-stig-probe"

_rhel-stig-probe() {
    local -a subcmds
    subcmds=(
        'scan:Run OpenSCAP/XCCDF ingestion + active runtime probes'
        'compare:Diff two scan JSON files for regressions and drift'
        'aggregate:Merge multiple scan JSONs into fleet-level summary'
        'remote-scan:Scan remote hosts over SSH'
        'list-probes:List registered active runtime probe domains'
        'verify-bundle:Verify SHA-256 integrity of an evidence bundle'
        'dump-config:Print a sample INI config file'
        'completions:Output shell completion script'
    )

    _arguments -C \
        '--version[Show version]' \
        '--help[Show help]' \
        '1:subcommand:->subcmd' \
        '*::arg:->args'

    case "$state" in
        subcmd)
            _describe 'subcommand' subcmds
            ;;
        args)
            case "${words[1]}" in
                scan)
                    _arguments \
                        '--config[INI config file]:file:_files' \
                        '--out-dir[Output directory]:dir:_directories' \
                        '--stem[Output filename stem]:stem:' \
                        '--xccdf-results[XCCDF Results XML]:file:_files -g "*.xml"' \
                        '--run-oscap[Invoke local oscap]' \
                        '--benchmark[SCAP benchmark XML]:file:_files -g "*.xml"' \
                        '--profile[XCCDF profile ID]:profile:' \
                        '--exceptions[Exceptions JSON]:file:_files -g "*.json"' \
                        '--compare[Prior scan JSON]:file:_files -g "*.json"' \
                        '--allow-intrusive[Enable ephemeral probes]' \
                        '--skip-probes[Skip live host probes]' \
                        '--bundle[Package artifacts into tar.gz]' \
                        '--sign-key[GPG key ID]:key:' \
                        '(-v --verbose)'{-v,--verbose}'[Verbose progress]' \
                        '(-j --parallel)'{-j,--parallel}'[Parallel workers]:workers:' \
                        '--strict[Exit 1 on any open finding]' \
                        '--nist-map[Write NIST 800-53 mapping]' \
                        '--plugin-dir[Custom probe plugins]:dir:_directories' \
                        '--formats[Output formats]:formats:(all json csv ckl cklb ohdf oscal poam sarif xccdf sh yml html jsonl cef syslog)'
                    ;;
                compare)
                    _arguments \
                        '--swap[Swap prior/current]' \
                        '1:prior scan:_files -g "*.json"' \
                        '2:current scan:_files -g "*.json"'
                    ;;
                aggregate)
                    _arguments \
                        '--out-dir[Output directory]:dir:_directories' \
                        '--stem[Filename stem]:stem:' \
                        '*:scan files:_files -g "*.json"'
                    ;;
                remote-scan)
                    _arguments \
                        '--ssh-key[SSH private key]:file:_files' \
                        '--ssh-port[SSH port]:port:' \
                        '--ssh-opts[Extra SSH options]:opts:' \
                        '--out-dir[Output directory]:dir:_directories' \
                        '--timeout[Per-host timeout]:seconds:' \
                        '(-j --parallel)'{-j,--parallel}'[Parallel hosts]:workers:' \
                        '(-v --verbose)'{-v,--verbose}'[Verbose progress]' \
                        '*:target:_hosts'
                    ;;
                verify-bundle)
                    _arguments \
                        '1:bundle:_files -g "*.tar.gz"'
                    ;;
                completions)
                    _arguments \
                        '1:shell:(bash zsh)'
                    ;;
            esac
            ;;
    esac
}

_rhel-stig-probe "$@"
'''
