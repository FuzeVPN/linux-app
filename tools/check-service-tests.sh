#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# go test succeeds for packages without a single test file. Cover every
# local package linked into either binary (including internal/sysbus).
# The terminal entry point only forwards arguments to internal/cli.
set -euo pipefail
cd "$(dirname "$0")/../daemon"
missing=$(go list -deps -f '{{if and .Module .Module.Main (not (or .TestGoFiles .XTestGoFiles)) (ne .ImportPath (printf "%s/cmd/fuzevpn" .Module.Path))}}{{.ImportPath}}{{end}}' ./cmd/fuzevpnd ./cmd/fuzevpn)
if [[ -n "$missing" ]]; then
    printf 'packages without tests:\n%s\n' "$missing" >&2
    exit 1
fi
