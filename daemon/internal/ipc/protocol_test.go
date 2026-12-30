// SPDX-License-Identifier: MPL-2.0

package ipc

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadLineBoundaries(t *testing.T) {
	const block = 4 * 1024
	text := strings.Repeat("0123456789", MaxMessageBytes/10+1)
	for _, tc := range []struct {
		name        string
		size, limit int
		ending      string
	}{
		{"short", 128, 128, "\n"},
		{"short over limit", 129, 128, "\n"},
		{"split CRLF", block - 1, block - 1, "\r\n"},
		{"exact block", block, block, "\n"},
		{"fragment over limit", block + 1, block, "\n"},
		{"several growths", MaxMessageBytes, MaxMessageBytes, "\r\n"},
		{"over maximum", MaxMessageBytes + 1, MaxMessageBytes, "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := text[:tc.size]
			got, err := readLine(strings.NewReader(want+tc.ending+"ignored\n"), tc.limit)
			if tc.size > tc.limit {
				if err == nil || got != nil {
					t.Fatalf("oversized line returned %d bytes, error %v", len(got), err)
				}
				return
			}
			if err != nil || string(got) != want {
				t.Fatalf("got %d bytes, error %v, want %d matching bytes", len(got), err, tc.size)
			}
		})
	}
	if _, err := readLine(strings.NewReader(""), MaxMessageBytes); !errors.Is(err, io.EOF) {
		t.Fatalf("empty stream returned %v, want EOF", err)
	}
}

func BenchmarkReadLine(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{
		{"status", 128},
		{"profile", 64 * 1024},
		{"maximum", MaxMessageBytes},
	} {
		b.Run(tc.name, func(b *testing.B) {
			input := append(bytes.Repeat([]byte{'a'}, tc.size), '\n')
			b.ReportAllocs()
			b.SetBytes(int64(tc.size))
			for b.Loop() {
				line, err := readLine(bytes.NewReader(input), MaxMessageBytes)
				if err != nil || len(line) != tc.size {
					b.Fatalf("got %d bytes, error %v", len(line), err)
				}
			}
		})
	}
}
