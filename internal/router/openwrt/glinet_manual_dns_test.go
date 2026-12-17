package openwrt

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Control-D-Inc/ctrld"
)

// GL.iNet Manual DNS adds its dnsproxy as a second loopback dnsmasq server.
// ctrld must refuse that, and must not refuse anything else.
func TestGLiNetManualDNSConflict(t *testing.T) {
	tests := []struct {
		name     string
		dnsproxy bool
		server   string // dhcp.@dnsmasq[0].server, "" means unset
		want     error
	}{
		{name: "Manual DNS on, firmware 4.11.0", dnsproxy: true, server: "127.0.0.1#5453", want: ErrGLiNetManualDNSEnabled},
		{name: "IPv6 loopback", dnsproxy: true, server: "::1#5453", want: ErrGLiNetManualDNSEnabled},
		{name: "dnsproxy among other servers", dnsproxy: true, server: "1.1.1.1 127.0.0.1#5453", want: ErrGLiNetManualDNSEnabled},
		{name: "Manual DNS off", dnsproxy: true},
		{name: "ctrld own port", dnsproxy: true, server: "127.0.0.1#5354"},
		{name: "remote server only", dnsproxy: true, server: "1.1.1.1 9.9.9.9#53"},
		{name: "server without port", dnsproxy: true, server: "127.0.0.1"},
		{name: "not GL.iNet dnsproxy", server: "127.0.0.1#5453"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			old := glinetDNSProxyConfig
			t.Cleanup(func() { glinetDNSProxyConfig = old })
			glinetDNSProxyConfig = filepath.Join(t.TempDir(), "dnsproxy.yaml")
			if tc.dnsproxy {
				if err := os.WriteFile(glinetDNSProxyConfig, []byte("listen-ports:\n  - 5453\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			values := map[string]string{}
			if tc.server != "" {
				values["dhcp.@dnsmasq[0].server"] = tc.server
			}
			withFakeUCI(t, values)

			if err := glinetManualDNSConflict(5354); !errors.Is(err, tc.want) {
				t.Fatalf("glinetManualDNSConflict() = %v, want %v", err, tc.want)
			}
		})
	}
}

// Setup must stop before it changes UCI or writes the dnsmasq config.
func TestSetup_refusesWhenGLiNetManualDNSEnabled(t *testing.T) {
	old := glinetDNSProxyConfig
	t.Cleanup(func() { glinetDNSProxyConfig = old })
	glinetDNSProxyConfig = filepath.Join(t.TempDir(), "dnsproxy.yaml")
	if err := os.WriteFile(glinetDNSProxyConfig, []byte("listen-ports:\n  - 5453\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := withFakeUCI(t, map[string]string{
		"dhcp.@dnsmasq[0].server":    "127.0.0.1#5453",
		"dhcp.@dnsmasq[0].addsubnet": "32,128",
	})
	o := New(&ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{
		"0": {IP: "0.0.0.0", Port: 5354},
	}})

	if err := o.Setup(); !errors.Is(err, ErrGLiNetManualDNSEnabled) {
		t.Fatalf("Setup() = %v, want %v", err, ErrGLiNetManualDNSEnabled)
	}
	if len(f.calls) != 1 || f.calls[0] != "get dhcp.@dnsmasq[0].server" {
		t.Fatalf("uci calls = %q, want only the server lookup", f.calls)
	}
	if f.values["dhcp.@dnsmasq[0].addsubnet"] != "32,128" {
		t.Fatal("Setup changed UCI although Manual DNS is on")
	}
}
