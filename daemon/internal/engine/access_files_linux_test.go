// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/FuzeVPN/linux-app/daemon/internal/ipc"
)

// accessTestFiles points the account databases of the access control at
// temporary copies of files (names "login.defs", "passwd", "group"), and
// getent at a command that does not exist, until the end of the test.
func accessTestFiles(t *testing.T, files map[string]string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := []string{accessLoginDefsFile, accessPasswdFile, accessGroupFile, accessGetent}
	accessLoginDefsFile = filepath.Join(dir, "login.defs")
	accessPasswdFile = filepath.Join(dir, "passwd")
	accessGroupFile = filepath.Join(dir, "group")
	accessGetent = "fuzevpn-test-no-such-getent"
	t.Cleanup(func() {
		accessLoginDefsFile, accessPasswdFile, accessGroupFile, accessGetent = saved[0], saved[1], saved[2], saved[3]
	})
}

func TestLoginUIDRangeReadsLoginDefs(t *testing.T) {
	accessTestFiles(t, map[string]string{"login.defs": "# UID_MIN 1\n" +
		"MAIL_DIR /var/mail\n" +
		"UID_MIN\t\t\t 500\n" +
		"UID_MAX 59999\n" +
		"UID_MAX not-a-number\n" +
		"SYS_UID_MIN 100\n" +
		"GID_MIN 2000\n"})
	if uidMin, uidMax := loginUIDRange(); uidMin != 500 || uidMax != 59999 {
		t.Fatalf("loginUIDRange() = %d, %d, want 500, 59999", uidMin, uidMax)
	}
}

func TestLoginUIDRangeDefaultsWithoutLoginDefs(t *testing.T) {
	accessTestFiles(t, map[string]string{"login.defs": "UID_MAX 2000\n"})
	if uidMin, uidMax := loginUIDRange(); uidMin != 1000 || uidMax != 2000 {
		t.Fatalf("UID_MIN absent: %d, %d, want 1000, 2000", uidMin, uidMax)
	}
	accessTestFiles(t, nil)
	if uidMin, uidMax := loginUIDRange(); uidMin != 1000 || uidMax != 60000 {
		t.Fatalf("no login.defs: %d, %d, want 1000, 60000", uidMin, uidMax)
	}
}

// Without getent, the accounts and groups come from the passwd and group
// files: the primary group and the supplementary memberships both count.
func TestLookupsReadTheFilesWithoutGetent(t *testing.T) {
	accessTestFiles(t, map[string]string{
		"passwd": "root:x:0:0:root:/root:/bin/bash\n" +
			"alice:x:1000:1000::/home/alice:/bin/bash\n" +
			"bob:x:1001:1001::/home/bob:/bin/bash\n",
		"group": "root:x:0:\n" +
			"sudo:x:27:alice\n" +
			"fuzevpn:x:990:carol,alice\n" +
			"alice:x:1000:\n" +
			"bob:x:1001:\n",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	alice, err := nssAccount(ctx, 1000)
	if err != nil || alice.name != "alice" || alice.gid != 1000 || len(alice.groups) != 2 || alice.groups[0] != 27 || alice.groups[1] != 990 {
		t.Fatalf("nssAccount(1000) = %+v, %v", alice, err)
	}
	bob, err := nssAccount(ctx, 1001)
	if err != nil || bob.name != "bob" || len(bob.groups) != 0 {
		t.Fatalf("nssAccount(1001) = %+v, %v", bob, err)
	}
	if _, err := nssAccount(ctx, 1002); !errors.Is(err, errNoAccount) {
		t.Fatalf("nssAccount(absent) err = %v, want errNoAccount", err)
	}
	if gid, err := nssGroup(ctx, ControlGroup); err != nil || gid != 990 {
		t.Fatalf("nssGroup(%s) = %d, %v", ControlGroup, gid, err)
	}
	if _, err := nssGroup(ctx, "fuzevpn-admins"); !errors.Is(err, errNoGroup) {
		t.Fatalf("nssGroup(absent) err = %v, want errNoGroup", err)
	}

	// The group check of the access control: a member of the fuzevpn group
	// through the group file, and an account outside it.
	a := newAccessControlFor(1000, 60000, nobodyUID)
	a.lookupAccount = nssAccount
	a.lookupGroup = nssGroup
	for uid, want := range map[uint32]bool{1000: true, 1001: false} {
		caller := ipc.Caller{UID: uid, GID: uid}
		got, err := a.freshMembership(ctx, caller)
		if err != nil || got != want {
			t.Errorf("uid %d member of %s: %v, %v, want %v", uid, ControlGroup, got, err, want)
		}
	}
}

// An unreadable database is an error, never an empty one.
func TestLookupsFailWithoutTheFiles(t *testing.T) {
	accessTestFiles(t, nil)
	ctx := context.Background()
	if _, err := nssAccount(ctx, 1000); err == nil || errors.Is(err, errNoAccount) {
		t.Fatalf("nssAccount without passwd: %v", err)
	}
	if _, err := nssGroup(ctx, ControlGroup); err == nil || errors.Is(err, errNoGroup) {
		t.Fatalf("nssGroup without group: %v", err)
	}
}
