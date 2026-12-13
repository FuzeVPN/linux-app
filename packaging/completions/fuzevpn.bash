# bash completion for fuzevpn
_fuzevpn() {
    local cur prev words cword
    _init_completion 2>/dev/null || {
        cur=${COMP_WORDS[COMP_CWORD]}
        prev=${COMP_WORDS[COMP_CWORD-1]}
        cword=$COMP_CWORD
        words=("${COMP_WORDS[@]}")
    }
    local commands="login logout connect disconnect status locations account devices settings set split diagnostics version help"
    if [[ $cword -eq 1 ]]; then
        COMPREPLY=($(compgen -W "$commands" -- "$cur"))
        return
    fi
    case "${words[1]}" in
        login) COMPREPLY=($(compgen -W "--email --no-browser" -- "$cur")) ;;
        connect)
            if [[ "$prev" == "--protocol" ]]; then
                COMPREPLY=($(compgen -W "auto wireguard openvpn" -- "$cur"))
            else
                COMPREPLY=($(compgen -W "--protocol" -- "$cur"))
            fi ;;
        devices) [[ $cword -eq 2 ]] && COMPREPLY=($(compgen -W "remove" -- "$cur")) ;;
        split)
            if [[ $cword -eq 2 ]]; then
                COMPREPLY=($(compgen -W "add remove reset" -- "$cur"))
            elif [[ $cword -eq 3 && "$prev" == reset ]]; then
                COMPREPLY=($(compgen -W "--confirm" -- "$cur"))
            fi ;;
        set)
            if [[ $cword -eq 2 ]]; then
                COMPREPLY=($(compgen -W "killswitch dns-protection webrtc-protection auto-reconnect protocol autoconnect lan split-tunnel split-mode" -- "$cur"))
            elif [[ $cword -eq 3 ]]; then
                case "$prev" in
                    protocol) COMPREPLY=($(compgen -W "auto wireguard openvpn stealth amneziawg" -- "$cur")) ;;
                    split-mode) COMPREPLY=($(compgen -W "exclude include" -- "$cur")) ;;
                    *) COMPREPLY=($(compgen -W "on off" -- "$cur")) ;;
                esac
            fi ;;
    esac
}
complete -F _fuzevpn fuzevpn
