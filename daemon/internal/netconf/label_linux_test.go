// SPDX-License-Identifier: MPL-2.0

package netconf

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const netConfLabel = "system_u:object_r:net_conf_t:s0"

// stubLabels gives resolv.conf the context label and records every context
// the replacements set.
func stubLabels(t *testing.T, d *DNS, failure error) *[]string {
	t.Helper()
	var set []string
	oldGet, oldFile, oldLink := fileLabel, setFileLabel, setLinkLabel
	t.Cleanup(func() { fileLabel, setFileLabel, setLinkLabel = oldGet, oldFile, oldLink })
	fileLabel = func(path string) []byte {
		if path == d.resolvPath {
			return []byte(netConfLabel + "\x00")
		}
		return nil
	}
	setFileLabel = func(f *os.File, label []byte) error {
		if f.Name() == d.resolvPath || filepath.Dir(f.Name()) != filepath.Dir(d.resolvPath) {
			t.Errorf("context set on %s, not on a new file beside %s", f.Name(), d.resolvPath)
		}
		if data, err := os.ReadFile(f.Name()); err != nil || len(data) != 0 {
			t.Errorf("context set after the content was written (%d bytes, %v)", len(data), err)
		}
		set = append(set, "file "+strings.TrimRight(string(label), "\x00"))
		return failure
	}
	setLinkLabel = func(path string, label []byte) error {
		set = append(set, "link "+strings.TrimRight(string(label), "\x00"))
		return failure
	}
	return &set
}

func TestFileReplacementKeepsTheSELinuxContext(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	set := stubLabels(t, d, nil)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() {
		t.Fatal("Maintain did not put the VPN servers back")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	want := []string{"file " + netConfLabel, "file " + netConfLabel, "file " + netConfLabel}
	if !slices.Equal(*set, want) {
		t.Fatalf("contexts set: %q, want %q (connection, maintenance, restore)", *set, want)
	}
	if got := readFile(t, d.resolvPath); got != networkB {
		t.Fatalf("restored %q", got)
	}
}

func TestSymlinkRestoreKeepsTheSELinuxContext(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	set := stubLabels(t, d, nil)
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	// Another resolver manager replaces the file with a link meanwhile.
	target := filepath.Join(t.TempDir(), "resolvconf.conf")
	if err := os.WriteFile(target, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(d.resolvPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, d.resolvPath); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() {
		t.Fatal("Maintain left the symlink")
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(d.resolvPath); err != nil || got != target {
		t.Fatalf("symlink not restored: %q, %v", got, err)
	}
	want := []string{"file " + netConfLabel, "file " + netConfLabel, "link " + netConfLabel}
	if !slices.Equal(*set, want) {
		t.Fatalf("contexts set: %q, want %q", *set, want)
	}
}

func TestContextThatCannotBeKeptDoesNotStopTheDNS(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	stubLabels(t, d, errors.New("permission denied"))
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); !strings.Contains(got, "nameserver 10.64.0.1\n") {
		t.Fatalf("resolv.conf = %q", got)
	}
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	if got := readFile(t, d.resolvPath); got != networkA {
		t.Fatalf("restored %q", got)
	}
}

// The real calls on this system: the SELinux context where SELinux is
// enabled and the test runs as root, otherwise an attribute of the user
// namespace, which takes the same path through the replacement.
func TestFileReplacementKeepsTheContextOnThisSystem(t *testing.T) {
	d := testDNS(t, networkA, newFakeResolved())
	value := netConfLabel
	if os.Geteuid() != 0 || unix.Lsetxattr(d.resolvPath, labelAttr, []byte(value), 0) != nil {
		old := labelAttr
		t.Cleanup(func() { labelAttr = old })
		labelAttr, value = "user.fuzevpn-test", "kept"
		if err := unix.Lsetxattr(d.resolvPath, labelAttr, []byte(value), 0); err != nil {
			t.Skipf("no extended attributes on this file system: %v", err)
		}
	}
	check := func(step string) {
		t.Helper()
		if got := strings.TrimRight(string(lgetLabel(d.resolvPath)), "\x00"); got != value {
			t.Fatalf("%s: %s = %q, want %q", step, labelAttr, got, value)
		}
	}
	if err := d.Apply("fuzevpn-wg", testServers); err != nil {
		t.Fatal(err)
	}
	check("connected")
	if err := os.WriteFile(d.resolvPath, []byte(networkB), 0o644); err != nil {
		t.Fatal(err)
	}
	if !d.Maintain() {
		t.Fatal("Maintain did not put the VPN servers back")
	}
	check("maintained")
	if err := d.Revert(); err != nil {
		t.Fatal(err)
	}
	check("restored")
}
