#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Compares the -test.v output of one test binary run as a regular user and
# then as root, and fails if a test skipped as root did not pass as a
# regular user: that test never ran at all.
#
#   tools/check-root-skips.sh USER_LOG ROOT_LOG
#
# A test may skip as root on purpose (one that needs nft to fail, for
# instance) as long as it passed in the regular run, and a test skipped as a
# regular user ("needs root") must run as root. A subtest whose parent was
# skipped as a regular user never appears in the regular log, so it counts as
# never run when it skips as root too. The tests that never ran are printed,
# one per line.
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

# Names of the tests with the given result, subtests included:
# "    --- SKIP: TestA/sub (0.00s)" gives "TestA/sub".
results() {
    sed -nE "s/^[[:space:]]*--- $1: ([^[:space:]]+) \\(.*$/\\1/p" "$2" | LC_ALL=C sort -u
}

never_ran=$(LC_ALL=C comm -23 <(results SKIP "$2") <(results PASS "$1"))
if [ -n "$never_ran" ]; then
    printf '%s\n' "$never_ran"
    exit 1
fi
