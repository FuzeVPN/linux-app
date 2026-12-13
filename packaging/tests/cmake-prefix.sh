#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run after Flutter has generated its Linux config. Configure only.
set -euo pipefail
cd "$(dirname "$0")/../.."
test -s linux/flutter/ephemeral/generated_config.cmake
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
unset CMAKE_INSTALL_PREFIX
configure() {
    local dir=$1
    shift
    cmake -S linux -B "$dir" -G Ninja -DCMAKE_BUILD_TYPE=Release "$@"
}
check_prefix() {
    local dir=$1 expected=$2
    grep -Fx "CMAKE_INSTALL_PREFIX:PATH=$expected" "$dir/CMakeCache.txt"
    grep -F "file(INSTALL DESTINATION \"$expected\" TYPE EXECUTABLE" "$dir/cmake_install.cmake"
}

if configure "$root/retry" -DPKG_CONFIG_EXECUTABLE=/bin/false > "$root/failed.log" 2>&1; then
    echo "Expected a pkg-config failure" >&2
    exit 1
fi
grep -Ei 'pkg-config|PkgConfig' "$root/failed.log"
configure "$root/retry" -DPKG_CONFIG_EXECUTABLE="$(command -v pkg-config)"
check_prefix "$root/retry" "$root/retry/bundle"
configure "$root/fresh"
check_prefix "$root/fresh" "$root/fresh/bundle"
configure "$root/custom" -DCMAKE_INSTALL_PREFIX="$root/native"
check_prefix "$root/custom" "$root/native"
CMAKE_INSTALL_PREFIX="$root/environment" configure "$root/from-env"
check_prefix "$root/from-env" "$root/environment"
