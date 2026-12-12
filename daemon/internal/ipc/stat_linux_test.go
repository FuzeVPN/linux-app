// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The start time of the peer binds an authorization to the process that
// connected: it tells a reused pid apart (Current) and keys the decisions
// the access control caches. It is read from a text whose second field the
// peer chooses. A wrong field would still be a stable number for every
// process (field 21 is always 0), and the other tests, which compare the
// parser with itself, would not see it.

// statLine is the text of /proc/<pid>/stat for a process named comm that
// started at start. Every other numeric field n holds 100*n, so a value
// read from the wrong field is never the expected one.
func statLine(comm string, start uint64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "4242 (%s) S", comm)
	for field := 4; field <= 52; field++ {
		if field == 22 {
			fmt.Fprintf(&b, " %d", start)
			continue
		}
		fmt.Fprintf(&b, " %d", 100*field)
	}
	b.WriteString("\n")
	return b.String()
}

func TestParseStartTime(t *testing.T) {
	for _, comm := range []string{
		"sleep",
		"",
		"Web Content",
		"a) S 1 2 3",
		"((x))",
		")",
		") 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 (",
		"a\nb) R 0 0",
		"tab\there",
		"kworker/0:1-eve",
	} {
		for _, start := range []uint64{0, 1, 987654321, 1<<64 - 1} {
			got, ok := parseStartTime(statLine(comm, start))
			if !ok || got != start {
				t.Errorf("command name %q: start time %d, %v; want %d", comm, got, ok, start)
			}
		}
	}
	// The line as the kernel prints it, checked field by field against
	// proc_pid_stat(5): pid, comm, state, then ppid .. itrealvalue (fields
	// 4 to 21), starttime (22), vsize (23).
	const kernel = "1 (systemd) S 0 1 1 0 -1 4194560 8312 1127649 87 3344 53 97 3185 1629 20 0 1 0 31 23842816 3418 18446744073709551615 1 1 0 0 0 0 671173123 4096 1260 0 0 0 17 5 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
	if got, ok := parseStartTime(kernel); !ok || got != 31 {
		t.Fatalf("line of the kernel: start time %d, %v; want 31", got, ok)
	}

	valid := statLine("sleep", 5)
	for name, text := range map[string]string{
		"empty":               "",
		"no command name":     "4242 S 1 2 3",
		"unclosed name":       "4242 (sleep S 1 2 3",
		"cut before field 22": strings.Join(strings.Fields(valid)[:21], " "),
		"not a number":        strings.Replace(valid, " 5 2300 ", " x 2300 ", 1),
		"negative":            strings.Replace(valid, " 5 2300 ", " -5 2300 ", 1),
		"too large":           strings.Replace(valid, " 5 2300 ", " 18446744073709551616 2300 ", 1),
	} {
		if got, ok := parseStartTime(text); ok {
			t.Errorf("%s: start time %d read from %q", name, got, text)
		}
	}
	// The cases above did change the line.
	if strings.Fields(valid)[21] != "5" || strings.Fields(valid)[22] != "2300" {
		t.Fatalf("unexpected test line %q", valid)
	}
	// Cut right after field 22, the line is still read.
	if got, ok := parseStartTime(strings.Join(strings.Fields(valid)[:22], " ")); !ok || got != 5 {
		t.Fatalf("line cut after field 22: %d, %v", got, ok)
	}
}

// uptimeTicks reads the time since boot, in the unit of the start time of
// the processes (USER_HZ, 100 per second on every Linux architecture).
func uptimeTicks(t *testing.T) uint64 {
	t.Helper()
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		t.Fatal(err)
	}
	// "12345.67 54321.00": seconds with two decimals.
	seconds, hundredths, ok := strings.Cut(strings.Fields(string(data))[0], ".")
	s, errSeconds := strconv.ParseUint(seconds, 10, 64)
	h, errHundredths := strconv.ParseUint(hundredths, 10, 64)
	if !ok || len(hundredths) != 2 || errSeconds != nil || errHundredths != nil {
		t.Fatalf("unexpected /proc/uptime: %q", data)
	}
	return s*100 + h
}

// startHeldHelper starts a copy of the test binary that lives until the
// returned function is called.
func startHeldHelper(t *testing.T) (pid int32, stop func()) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Env = append(os.Environ(), heldHelperEnv+"=1")
	hold, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			hold.Close()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(stop)
	return int32(cmd.Process.Pid), stop
}

// The field read on this kernel is the start time: for a process started
// between two readings of the uptime, it lies between them. Its neighbours
// (the timer value before it, always 0; the size of the address space after
// it) do not.
func TestProcessStartTimeIsTheStartTime(t *testing.T) {
	before := uptimeTicks(t)
	pid, stop := startHeldHelper(t)
	after := uptimeTicks(t)
	start, ok := processStartTime(pid)
	if !ok {
		t.Fatal("start time of a live process not read")
	}
	// The uptime is truncated to a hundredth of a second, like the start time.
	if start+1 < before || start > after+1 {
		t.Fatalf("start time %d of a process started between the uptimes %d and %d: not the start time", start, before, after)
	}
	if again, ok := processStartTime(pid); !ok || again != start {
		t.Fatalf("start time changed: %d then %d (%v)", start, again, ok)
	}
	stop()
	if got, ok := processStartTime(pid); ok {
		t.Fatalf("start time %d read for a process that is gone", got)
	}
}

// A process names itself: with a name made to look like the fields that
// follow it, the kernel's own text still gives the same start time.
func TestStartTimeIgnoresTheNameTheProcessChose(t *testing.T) {
	// The name belongs to the thread: stay on it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	task := fmt.Sprintf("/proc/self/task/%d/", unix.Gettid())
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(task + "stat")
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	original, err := os.ReadFile(task + "comm")
	if err != nil {
		t.Fatal(err)
	}
	original = bytes.TrimSuffix(original, []byte{'\n'})
	want, ok := parseStartTime(read())
	if !ok {
		t.Fatalf("start time of this thread not read from %q", read())
	}
	defer func() {
		if err := os.WriteFile(task+"comm", original, 0); err != nil {
			t.Errorf("name of the thread not restored: %v", err)
		}
	}()
	// At most 15 bytes (TASK_COMM_LEN).
	for _, name := range []string{"a) S 1 (2) 3 4", ") R 0 0 0 0 0 0", "x\ny) Z 9 9 9", "(((((((((((((((", ")))))))))))))))"} {
		if err := os.WriteFile(task+"comm", []byte(name), 0); err != nil {
			t.Fatalf("name %q not set: %v", name, err)
		}
		text := read()
		if !strings.Contains(text, "("+name+") ") {
			t.Fatalf("the kernel does not report the name %q: %q", name, text)
		}
		if got, ok := parseStartTime(text); !ok || got != want {
			t.Errorf("thread named %q: start time %d, %v; want %d\n%q", name, got, ok, want, text)
		}
	}
}

// Whatever the process calls itself, the start time read is the one of the
// line; and no text makes the parser fail otherwise than by refusing it.
func FuzzParseStartTime(f *testing.F) {
	f.Add("sleep", uint64(31), "1 (systemd) S 0 1 1 0 -1")
	f.Add("a) S 1 (2) 3 4", uint64(0), "")
	f.Add(") 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 (", uint64(1<<64-1), ")")
	f.Add("x\ny", uint64(987654321), "((((")
	f.Add("", uint64(7), "1 () S "+strings.Repeat("1 ", 30))
	f.Fuzz(func(t *testing.T, comm string, start uint64, text string) {
		if got, ok := parseStartTime(statLine(comm, start)); !ok || got != start {
			t.Fatalf("command name %q: start time %d, %v; want %d", comm, got, ok, start)
		}
		// Arbitrary text before a line is part of the name at worst.
		if got, ok := parseStartTime(text + statLine(comm, start)); !ok || got != start {
			t.Fatalf("text %q before the line: start time %d, %v; want %d", text, got, ok, start)
		}
		// Any text: an answer, never a panic, and the same one twice.
		first, firstOK := parseStartTime(text)
		if again, ok := parseStartTime(text); again != first || ok != firstOK {
			t.Fatalf("%q read as %d, %v then %d, %v", text, first, firstOK, again, ok)
		}
	})
}
