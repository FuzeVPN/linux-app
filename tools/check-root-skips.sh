#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Compares the -test.v output of one test binary run as a regular user and
# then as root. Every test skipped in either run must pass in the other.
#
#   tools/check-root-skips.sh USER_LOG ROOT_LOG
#
# A test may skip as root on purpose (one that needs nft to fail, for
# instance) as long as it passed in the regular run, and a test skipped as a
# regular user ("needs root") must run as root. Skipping a parent can hide
# all its subtests from one log. A passing parent never covers a skipped
# child. The tests that never ran are printed, one per line.
set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 USER_LOG ROOT_LOG" >&2
    exit 2
fi
for log in "$1" "$2"; do
    if [ ! -f "$log" ] || [ ! -r "$log" ]; then
        echo "$0: cannot read $log" >&2
        exit 2
    fi
done

# Go prints each result as "    --- SKIP: TestA/sub (0.00s)".
never_ran=$(awk '
    $1 == "---" && $4 ~ /^\(/ {
        if ($2 == "SKIP:") skipped[$3] = 1
        if ($2 == "PASS:") passed[$3] = 1
    }
    END {
        for (name in skipped) if (!(name in passed)) print name
    }
' "$1" "$2" | LC_ALL=C sort)
if [ -n "$never_ran" ]; then
    printf '%s\n' "$never_ran"
    exit 1
fi
