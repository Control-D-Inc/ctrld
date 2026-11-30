// File permission bits are a Unix concept; Windows reports 0666 for any
// writable file. Firewalla only runs on Linux.

//go:build unix

package firewalla

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteDNSMasqConfigReadableByDnsmasqUser(t *testing.T) {
	tests := []struct {
		name     string
		existing os.FileMode // 0 means no file before the write
	}{
		{name: "new file"},
		{name: "file left at 0600 by an older version", existing: 0600},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ctrld")
			if tc.existing != 0 {
				if err := os.WriteFile(path, []byte("old\n"), tc.existing); err != nil {
					t.Fatal(err)
				}
			}
			want := "no-resolv\nserver=127.0.0.1#5354\n"
			if err := writeDNSMasqConfig(path, []byte(want)); err != nil {
				t.Fatalf("writeDNSMasqConfig: %v", err)
			}
			fi, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := fi.Mode().Perm(); got != 0644 {
				t.Errorf("mode = %#o, want 0644", got)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Errorf("content = %q, want %q", got, want)
			}
		})
	}
}
