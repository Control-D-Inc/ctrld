package edgeos

import (
	"os"
	"path/filepath"
	"testing"
)

// The main.conf of UniFi OS 6.0.19 with DNS Shield on, from an EFG. ctrld
// adds its own server line in another folder, and all-servers makes dnsmasq
// query both.
const unifiOS6MainConf = `all-servers
server=127.0.0.1#5053
`

// useDNSShieldConfFiles puts files into a temporary UniFi OS 6 config
// folder, except dns.conf, which goes to the UniFi OS 3.2.7 to 5 path.
func useDNSShieldConfFiles(t *testing.T, files map[string]string) {
	t.Helper()
	legacyDir, dir := t.TempDir(), t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if name == "dns.conf" {
			p = filepath.Join(legacyDir, name)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldLegacy, oldDir := dnsShieldLegacyConf, dnsShieldConfDir
	dnsShieldLegacyConf = func() string { return filepath.Join(legacyDir, "dns.conf") }
	dnsShieldConfDir = dir
	t.Cleanup(func() { dnsShieldLegacyConf, dnsShieldConfDir = oldLegacy, oldDir })
}

func TestDnsShieldEnabled(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{"UniFi OS 3.2.7 to 5 dns.conf", map[string]string{"dns.conf": "server=127.0.0.1#5053\n"}, true},
		{"UniFi OS 6 main.conf", map[string]string{"main.conf": unifiOS6MainConf}, true},
		{"UniFi OS 6 main.conf, CRLF and spaces", map[string]string{"main.conf": "all-servers\r\n  server=127.0.0.1#5053  \r\n"}, true},
		{"DNS Shield off", map[string]string{"main.conf": "all-servers\n", "dns.conf": "server=127.0.0.1#5354\n"}, false},
		{"line in a file that is not .conf", map[string]string{"main.conf.bak": "server=127.0.0.1#5053\n"}, false},
		{"other port that starts with 5053", map[string]string{"main.conf": "server=127.0.0.1#50530\n"}, false},
		{"commented out", map[string]string{"main.conf": "#server=127.0.0.1#5053\n"}, false},
		{"no files", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			useDNSShieldConfFiles(t, tc.files)
			if got := DnsShieldEnabled(); got != tc.want {
				t.Fatalf("DnsShieldEnabled() = %v, want %v", got, tc.want)
			}
		})
	}
}
