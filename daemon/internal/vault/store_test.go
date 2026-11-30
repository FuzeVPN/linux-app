// SPDX-License-Identifier: MPL-2.0

package vault

import (
	"errors"
	"strings"
	"testing"
)

func TestStoreIsolatesAccounts(t *testing.T) {
	v, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(v)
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

func TestStoreRefusesUnknownKeysAndLargeValues(t *testing.T) {
	v, _ := New(t.TempDir())
	s := NewStore(v)
	if err := s.Write(1000, "../../etc/passwd", "x"); !errors.Is(err, ErrKeyNotAllowed) {
		t.Fatalf("got %v", err)
	}
	if err := s.Write(1000, "theme_mode", strings.Repeat("x", MaxValueBytes+1)); !errors.Is(err, ErrValueTooLarge) {
		t.Fatalf("got %v", err)
	}
}
