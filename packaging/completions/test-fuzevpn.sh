#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -eu
source "$(dirname "$0")/fuzevpn.bash"

complete_protocol() {
    COMP_WORDS=(fuzevpn "$@" "")
    COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
    _fuzevpn
    printf '%s\n' "${COMPREPLY[*]}"
}

[[ "$(complete_protocol set protocol)" == "auto wireguard openvpn stealth amneziawg" ]]
[[ "$(complete_protocol connect --protocol)" == "auto wireguard openvpn" ]]
[[ "$(complete_protocol split)" == "add remove reset" ]]
[[ "$(complete_protocol split reset)" == "--confirm" ]]
