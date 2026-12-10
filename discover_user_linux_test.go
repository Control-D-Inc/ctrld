package ctrld

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// fakeLoginctl makes PATH hold only a loginctl that runs script, which stands
// for `loginctl list-users --no-legend`.
func fakeLoginctl(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	body := "#!/bin/sh\n" + script + "\n"
	if err := os.WriteFile(filepath.Join(dir, "loginctl"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
}

// discoverSessionUser reports a user that loginctl lists, and nobody when it
// lists no regular user. It never falls back to /etc/passwd, which is what
// DiscoverMainUser does.
func TestDiscoverSessionUserLoginctl(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   string
	}{
		{"a user is logged in", "echo '1000 alice'", "alice"},
		{"linger and state columns", "echo '1000 alice no active'", "alice"},
		{"the lowest UID wins", "echo '1001 bob'; echo '1000 alice'", "alice"},
		{"nobody is logged in", "", ""},
		// A display manager's greeter has a session of its own.
		{"only a system account", "echo ' 120 gdm'", ""},
		{"loginctl fails", "echo '1000 alice'; exit 1", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeLoginctl(t, tt.script)
			if got := discoverSessionUser(context.Background()); got != tt.want {
				t.Errorf("discoverSessionUser() = %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("no loginctl on the host", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		if got := discoverSessionUser(context.Background()); got != "" {
			t.Errorf("discoverSessionUser() = %q, want no user", got)
		}
	})
}
