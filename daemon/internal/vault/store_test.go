// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func newTestStore(t *testing.T, root string, uids ...uint32) *Store {
	t.Helper()
	accounts := newFakeAccounts()
	for _, uid := range uids {
		accounts.set(uid, "user"+strconv.FormatUint(uint64(uid), 10), true)
	}
	return NewStore(newTestVault(t, root, accounts))
}

func TestStoreIsolatesAccounts(t *testing.T) {
	s := newTestStore(t, t.TempDir(), 1000, 1001)
	if err := s.Write(1000, "access_token", "secret-a"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Read(1001, "access_token"); err != nil || ok {
		t.Fatalf("another account must not see the value (ok=%v err=%v)", ok, err)
	}
	value, ok, err := s.Read(1000, "access_token")
	if err != nil || !ok || value != "secret-a" {
		t.Fatalf("got %q %v %v", value, ok, err)
	}
	if err := s.Delete(1000, "access_token"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Read(1000, "access_token"); ok {
		t.Fatal("value should be deleted")
	}
}

func TestAmneziaWGDeviceHintSurvivesSignOutWithinOneLocalAccount(t *testing.T) {
	s := newTestStore(t, t.TempDir(), 1000, 1001)
	const key = "amneziawg_device_id"
	for _, k := range []string{"current_device_id", key} {
		if err := s.Write(1000, k, "dev-example"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Delete(1000, "current_device_id"); err != nil {
		t.Fatal(err)
	}
	if id, ok, err := s.Read(1000, key); err != nil || !ok || id != "dev-example" {
		t.Fatalf("device hint missing after sign-out, ok=%v err=%v", ok, err)
	}
	if _, ok, err := s.Read(1001, key); err != nil || ok {
		t.Fatalf("unexpected device hint for another user, ok=%v err=%v", ok, err)
	}
}

func TestStoreRefusesUnknownKeysAndLargeValues(t *testing.T) {
	s := newTestStore(t, t.TempDir(), 1000)
	if err := s.Write(1000, "../../etc/passwd", "x"); !errors.Is(err, ErrKeyNotAllowed) {
		t.Fatalf("got %v", err)
	}
	if err := s.Write(1000, "theme_mode", strings.Repeat("x", MaxValueBytes+1)); !errors.Is(err, ErrValueTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestStoreCompareAndSetConcurrentWriters(t *testing.T) {
	s := newTestStore(t, t.TempDir(), 1000, 1001)
	const key = "split_tunnel_settings"
	if err := s.Write(1000, "theme_mode", "dark"); err != nil {
		t.Fatal(err)
	}
	type result struct {
		value string
		saved bool
		err   error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for _, value := range []string{"from-window", "from-terminal"} {
		go func() {
			<-start
			saved, err := s.CompareAndSet(1000, key, nil, &value)
			results <- result{value, saved, err}
		}()
	}
	close(start)
	a, b := <-results, <-results
	if a.err != nil || b.err != nil || a.saved == b.saved {
		t.Fatalf("want exactly one writer, got %+v and %+v", a, b)
	}
	if !a.saved {
		a, b = b, a
	}
	if current, ok, err := s.Read(1000, key); err != nil || !ok || current != a.value {
		t.Fatalf("winner was overwritten: %q, %v, %v", current, ok, err)
	}
	if saved, err := s.CompareAndSet(1000, key, &a.value, &b.value); err != nil || !saved {
		t.Fatalf("matching edit: %v, %v", saved, err)
	}
	if saved, err := s.CompareAndSet(1001, key, nil, &a.value); err != nil || !saved {
		t.Fatalf("separate account: %v, %v", saved, err)
	}
	if theme, ok, err := s.Read(1000, "theme_mode"); err != nil || !ok || theme != "dark" {
		t.Fatalf("unrelated field changed: %q, %v, %v", theme, ok, err)
	}
}

func TestStoreCompareAndSetRejectsInvalidInputs(t *testing.T) {
	s := newTestStore(t, t.TempDir(), 1000)
	large, invalid := strings.Repeat("x", MaxValueBytes+1), "\xff"
	for _, tc := range []struct {
		key             string
		expected, value *string
		want            error
	}{
		{"unknown", nil, nil, ErrKeyNotAllowed},
		{"current_device_id", &large, nil, ErrValueTooLarge},
		{"current_device_id", nil, &large, ErrValueTooLarge},
		{"current_device_id", nil, &invalid, ErrValueTooLarge},
	} {
		if saved, err := s.CompareAndSet(1000, tc.key, tc.expected, tc.value); saved || !errors.Is(err, tc.want) {
			t.Errorf("%s: saved=%v, error=%v, want %v", tc.key, saved, err, tc.want)
		}
	}
}

// The Stealth entries cached by the interface fit in one value, up to the
// limit of every value.
func TestStoreKeepsStealthCache(t *testing.T) {
	s := newTestStore(t, t.TempDir(), 1000)
	record := `{"version":1,"entries":{"entries":[]},"padding":"` + strings.Repeat("x", 2048) + `"}`
	if err := s.Write(1000, "stealth_cache", record); err != nil {
		t.Fatal(err)
	}
	if value, ok, err := s.Read(1000, "stealth_cache"); err != nil || !ok || value != record {
		t.Fatalf("got %q %v %v", value, ok, err)
	}
	if err := s.Write(1000, "stealth_cache", strings.Repeat("x", MaxValueBytes+1)); !errors.Is(err, ErrValueTooLarge) {
		t.Fatalf("oversized cache: %v", err)
	}
	if err := s.Delete(1000, "stealth_cache"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := s.Read(1000, "stealth_cache"); ok {
		t.Fatal("cache not deleted")
	}
}

func TestWireGuardProfileFollowsDeviceAndSession(t *testing.T) {
	const uid, key = 1000, "wireguard_profile"
	const record = `{"deviceId":"dev-1","version":1}`
	for _, change := range []string{"device replaced", "device removed", "session ended", "classic login"} {
		t.Run(change, func(t *testing.T) {
			s := newTestStore(t, t.TempDir(), uid, uid+1)
			write := func(k, value string) {
				t.Helper()
				if err := s.Write(uid, k, value); err != nil {
					t.Fatal(err)
				}
			}
			remove := func(k string) {
				t.Helper()
				if err := s.Delete(uid, k); err != nil {
					t.Fatal(err)
				}
			}
			write("current_device_id", "dev-1")
			if err := s.Write(uid, key, record); !errors.Is(err, ErrProfileBinding) {
				t.Fatalf("cached a signed-out device: %v", err)
			}
			write("access_token", "classic")
			write(key, record)
			write("renewable_session", "refreshed")
			write("current_device_id", "dev-1")
			expected := "stale"
			if changed, err := s.CompareAndSet(uid, "current_device_id", &expected, nil); err != nil || changed {
				t.Fatalf("unexpected binding change: %v, %v", changed, err)
			}
			if got, ok, err := s.Read(uid, key); err != nil || !ok || got != record {
				t.Fatalf("cache lost after same binding or renewal: %v, %v", ok, err)
			}
			if _, ok, err := s.Read(uid+1, key); err != nil || ok {
				t.Fatalf("profile visible to another Linux account: %v, %v", ok, err)
			}
			switch change {
			case "device replaced":
				previous, next := "dev-1", "dev-2"
				if saved, err := s.CompareAndSet(uid, "current_device_id", &previous, &next); err != nil || !saved {
					t.Fatalf("cannot replace binding: %v, %v", saved, err)
				}
			case "device removed":
				remove("current_device_id")
			case "session ended":
				remove("renewable_session")
				remove("access_token")
			case "classic login":
				remove("renewable_session")
				write("access_token", "replacement")
			}
			if _, ok, err := s.Read(uid, key); err != nil || ok {
				t.Fatalf("cache still available: %v, %v", ok, err)
			}
			if change != "classic login" {
				if err := s.Write(uid, key, record); !errors.Is(err, ErrProfileBinding) {
					t.Fatalf("accepted late reply: %v", err)
				}
			}
		})
	}
}

// TestStoreNullRecord: a record holding null decodes to a nil map; writing
// into it must not panic (that would stop the whole service).
func TestStoreNullRecord(t *testing.T) {
	root := t.TempDir()
	s := newTestStore(t, root, 1000)
	if err := s.Write(1000, "theme_mode", "light"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(userPath(root, 1000, storeRecord), []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Read(1000, "theme_mode"); err != nil || ok {
		t.Fatalf("got ok=%v err=%v", ok, err)
	}
	if err := s.Write(1000, "theme_mode", "dark"); err != nil {
		t.Fatal(err)
	}
	if value, ok, err := s.Read(1000, "theme_mode"); err != nil || !ok || value != "dark" {
		t.Fatalf("got %q %v %v", value, ok, err)
	}
	if err := os.WriteFile(userPath(root, 1000, storeRecord), []byte("null"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(1000, "theme_mode"); err != nil {
		t.Fatal(err)
	}
}

func damagedCopies(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(root, "1000"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), storeRecord+damagedSuffix) {
			names = append(names, entry.Name())
		}
	}
	return names
}

// TestStoreDamagedRecordIsSetAside: an undecodable record must not lock the
// account out of its session: it is set aside and the account starts again.
func TestStoreDamagedRecordIsSetAside(t *testing.T) {
	root := t.TempDir()
	s := newTestStore(t, root, 1000)
	if err := s.Write(1000, "theme_mode", "light"); err != nil {
		t.Fatal(err)
	}
	damaged := []byte(`{"access_token":"tok","theme_mode":1}`)
	if err := os.WriteFile(userPath(root, 1000, storeRecord), damaged, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(1000, "access_token"); err != nil {
		t.Fatalf("signing out must work on a damaged record: %v", err)
	}
	copies := damagedCopies(t, root)
	if len(copies) != 1 {
		t.Fatalf("expected one copy set aside, got %v", copies)
	}
	info, err := os.Stat(filepath.Join(root, "1000", copies[0]))
	if err != nil {
		t.Fatal(err)
	}
	// Windows has no POSIX modes; the set-aside itself is still checked.
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("copy set aside has mode %v", info.Mode().Perm())
	}
	if err := s.Write(1000, "access_token", "new"); err != nil {
		t.Fatal(err)
	}
	if value, ok, err := s.Read(1000, "access_token"); err != nil || !ok || value != "new" {
		t.Fatalf("got %q %v %v", value, ok, err)
	}

	// Read recovers too, and only the latest damaged copy is kept.
	if err := os.WriteFile(userPath(root, 1000, storeRecord), []byte("[1,2]"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(root, "1000", storeRecord+damagedSuffix+"20000101T000000Z")
	if err := os.Rename(filepath.Join(root, "1000", copies[0]), old); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.Read(1000, "access_token"); err != nil || ok {
		t.Fatalf("got ok=%v err=%v", ok, err)
	}
	copies = damagedCopies(t, root)
	if len(copies) != 1 || filepath.Join(root, "1000", copies[0]) == old {
		t.Fatalf("only the latest copy must be kept, got %v", copies)
	}
	data, err := os.ReadFile(filepath.Join(root, "1000", copies[0]))
	if err != nil || string(data) != "[1,2]" {
		t.Fatalf("got %q %v", data, err)
	}
}
