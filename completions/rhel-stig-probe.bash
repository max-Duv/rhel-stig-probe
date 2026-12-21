# Bash completion for rhel-stig-probe
# Install: eval "$(rhel-stig-probe completions bash)"
#     Or:  rhel-stig-probe completions bash > /etc/bash_completion.d/rhel-stig-probe

_rhel_stig_probe() {
    local cur prev subcmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    # Find the subcommand
    subcmd=""
    for ((i=1; i < COMP_CWORD; i++)); do
        case "${COMP_WORDS[i]}" in
            scan|compare|aggregate|remote-scan|list-probes|verify-bundle|dump-config|completions)
                subcmd="${COMP_WORDS[i]}"
                break
                ;;
        esac
    done

    # Complete subcommands
    if [ -z "$subcmd" ]; then
        COMPREPLY=( $(compgen -W "scan compare aggregate remote-scan list-probes verify-bundle dump-config completions --version --help" -- "$cur") )
        return
    fi

    # Argument-value completions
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
                -*)
                    COMPREPLY=( $(compgen -W "--swap --help" -- "$cur") )
                    ;;
                *)
                    COMPREPLY=( $(compgen -f -X '!*.json' -- "$cur") )
                    ;;
            esac
            ;;
        aggregate)
            case "$cur" in
                -*)
                    COMPREPLY=( $(compgen -W "--out-dir --stem --help" -- "$cur") )
                    ;;
                *)
                    COMPREPLY=( $(compgen -f -X '!*.json' -- "$cur") )
                    ;;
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
