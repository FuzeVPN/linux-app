#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Tests tools/check-root-skips.sh with -test.v logs written here.
#
#   tools/test-check-root-skips.sh
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
failures=0

# expect NAME STATUS EXPECTED_OUTPUT: runs the check on $T/user and $T/root.
expect() {
    local output status
    output=$("$ROOT/tools/check-root-skips.sh" "$T/user" "$T/root")
    status=$?
    if [ "$status" = "$2" ] && [ "$output" = "$3" ]; then
        echo "PASS: $1"
    else
        echo "FAIL: $1 (status $status, output: $output)"
        failures=$((failures + 1))
    fi
}

# Root tests skipped as a regular user and run as root; a test that skips
# as root on purpose after passing as a regular user.
cat > "$T/user" <<'EOF'
=== RUN   TestRendered
    policy_test.go:10: needs root
--- SKIP: TestRendered (0.00s)
=== RUN   TestFailedArmingLeavesNoOwner
--- PASS: TestFailedArmingLeavesNoOwner (0.01s)
=== RUN   TestTable
=== RUN   TestTable/ipv4
    --- PASS: TestTable/ipv4 (0.00s)
--- PASS: TestTable (0.00s)
PASS
EOF
cat > "$T/root" <<'EOF'
=== RUN   TestRendered
--- PASS: TestRendered (0.20s)
=== RUN   TestFailedArmingLeavesNoOwner
    engine_test.go:20: needs nft to fail: runs as a regular user
--- SKIP: TestFailedArmingLeavesNoOwner (0.00s)
=== RUN   TestTable
=== RUN   TestTable/ipv4
    --- PASS: TestTable/ipv4 (0.00s)
--- PASS: TestTable (0.00s)
PASS
EOF
expect "a skip as root after a pass as a regular user is accepted" 0 ""

# A tool missing on the runner: skipped in both runs.
cat > "$T/user" <<'EOF'
=== RUN   TestClientAgainstLocalServer
    client_test.go:5: needs root, in a network namespace of its own (unshare -n)
--- SKIP: TestClientAgainstLocalServer (0.00s)
=== RUN   TestProfile
--- PASS: TestProfile (0.00s)
PASS
EOF
cat > "$T/root" <<'EOF'
=== RUN   TestClientAgainstLocalServer
    client_test.go:9: OpenVPN 2.5 or later is not installed
--- SKIP: TestClientAgainstLocalServer (0.00s)
=== RUN   TestProfile
--- PASS: TestProfile (0.00s)
PASS
EOF
expect "a test skipped in both runs fails" 1 "TestClientAgainstLocalServer"

# A subtest of a test skipped as a regular user, skipped again as root.
cat > "$T/user" <<'EOF'
=== RUN   TestKernel
    kernel_test.go:3: needs root
--- SKIP: TestKernel (0.00s)
PASS
EOF
cat > "$T/root" <<'EOF'
=== RUN   TestKernel
=== RUN   TestKernel/ipv4
    --- PASS: TestKernel/ipv4 (0.10s)
=== RUN   TestKernel/ipv6
    kernel_test.go:9: no IPv6 stack
    --- SKIP: TestKernel/ipv6 (0.00s)
--- PASS: TestKernel (0.10s)
PASS
EOF
expect "a subtest that never ran in either run fails" 1 "TestKernel/ipv6"
# Reverse the logs. The parent is skipped as root, hiding the child that
# was skipped in the regular run. Its sibling and parent both passed.
mv "$T/root" "$T/first"
mv "$T/user" "$T/root"
mv "$T/first" "$T/user"
expect "a skip under a parent absent as root fails" 1 "TestKernel/ipv6"

cat > "$T/user" <<'EOF'
--- SKIP: TestOnlyAsUser (0.00s)
--- SKIP: TestBoth (0.00s)
EOF
cat > "$T/root" <<'EOF'
--- SKIP: TestOnlyAsRoot (0.00s)
--- SKIP: TestBoth (0.00s)
EOF
expect "the union of skipped tests is reported once, in order" 1 $'TestBoth\nTestOnlyAsRoot\nTestOnlyAsUser'

# A test that failed as a regular user and skipped as root did not pass.
cat > "$T/user" <<'EOF'
=== RUN   TestRecord
    record_test.go:4: broken
--- FAIL: TestRecord (0.00s)
FAIL
EOF
cat > "$T/root" <<'EOF'
=== RUN   TestRecord
    record_test.go:2: runs as a regular user
--- SKIP: TestRecord (0.00s)
PASS
EOF
expect "a skip as root after a failure as a regular user fails" 1 "TestRecord"

# Names are compared whole: a pass of TestA does not cover TestAB.
cat > "$T/user" <<'EOF'
--- PASS: TestA (0.00s)
--- SKIP: TestAB (0.00s)
EOF
cat > "$T/root" <<'EOF'
--- SKIP: TestAB (0.00s)
--- PASS: TestA (0.00s)
EOF
expect "test names are compared whole" 1 "TestAB"

: > "$T/user"
: > "$T/root"
expect "empty logs are accepted" 0 ""

# A missing log is an error, not an empty run.
rm -f "$T/root"
expect "a missing log is an error" 2 ""

if [ "$failures" -ne 0 ]; then
    echo "$failures failure(s)"
    exit 1
fi
echo "all checks passed"
