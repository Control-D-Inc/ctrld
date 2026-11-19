package cli

import (
	"context"
	"slices"
	"testing"

	"github.com/Control-D-Inc/ctrld"
)

// The field shape (ctrld v1.5.11, macOS Intercept mode): Tailscale routes the
// company domain to its resolver, and the home router hands out the same
// domain, which macOS keeps as a scoped resolver for Wi-Fi only. scutil lists
// the scoped entry last.
func scopedHomeRouterConfigs() []ctrld.VPNDNSConfig {
	tailscale := []string{"100.100.100.100", "fd7a:115c:a1e0::53"}
	return []ctrld.VPNDNSConfig{
		{InterfaceName: "utun4", Servers: tailscale, Domains: []string{"tail0000.ts.net", "local.corp.example"}},
		{InterfaceName: "utun4", Servers: tailscale, Domains: []string{"local.corp.example."}},
		{InterfaceName: "en0", Servers: []string{"192.168.50.2"}, Domains: []string{"local.corp.example"}, Scoped: true},
	}
}

func newScopedTestManager(configs []ctrld.VPNDNSConfig) *vpnDNSManager {
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig { return configs }
	m.discoverTailscaleRoutes = nil
	return m
}

func TestVPNDNSScopedResolverDoesNotTakeVPNDomain(t *testing.T) {
	want := []string{"100.100.100.100", "fd7a:115c:a1e0::53"}
	for _, tc := range []struct {
		name    string
		refresh func(*vpnDNSManager)
	}{
		{"Refresh", func(m *vpnDNSManager) { m.Refresh(true) }},
		{"RefreshRoutesOnly", func(m *vpnDNSManager) { m.RefreshRoutesOnly() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newScopedTestManager(scopedHomeRouterConfigs())
			tc.refresh(m)
			if got := m.UpstreamForDomain("yyz2-dc-2.local.corp.example."); !slices.Equal(got, want) {
				t.Fatalf("local.corp.example routed to %v, want the VPN resolver %v", got, want)
			}
		})
	}
}

func TestBuildVPNDNSRoutesScopedPrecedence(t *testing.T) {
	vpn := ctrld.VPNDNSConfig{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"corp.example"}}
	vpn2 := ctrld.VPNDNSConfig{InterfaceName: "utun5", Servers: []string{"10.8.0.1"}, Domains: []string{"corp.example"}}
	home := ctrld.VPNDNSConfig{InterfaceName: "en0", Servers: []string{"192.168.50.2"}, Domains: []string{"corp.example"}, Scoped: true}
	home2 := ctrld.VPNDNSConfig{InterfaceName: "en7", Servers: []string{"192.168.60.2"}, Domains: []string{"corp.example"}, Scoped: true}
	onlyHome := ctrld.VPNDNSConfig{InterfaceName: "en0", Servers: []string{"192.168.50.2"}, Domains: []string{"lan.example"}, Scoped: true}

	for _, tc := range []struct {
		name         string
		configs      []ctrld.VPNDNSConfig
		domain       string
		want         []string
		wantShadowed int
	}{
		{"scoped after VPN keeps VPN", []ctrld.VPNDNSConfig{vpn, home}, "corp.example", vpn.Servers, 1},
		{"VPN after scoped replaces scoped", []ctrld.VPNDNSConfig{home, vpn}, "corp.example", vpn.Servers, 0},
		{"scoped-only domain still routes", []ctrld.VPNDNSConfig{vpn, onlyHome}, "lan.example", onlyHome.Servers, 0},
		{"two VPNs: last wins as before", []ctrld.VPNDNSConfig{vpn, vpn2}, "corp.example", vpn2.Servers, 0},
		{"two scoped: last wins as before", []ctrld.VPNDNSConfig{home, home2}, "corp.example", home2.Servers, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes, shadowed := buildVPNDNSRoutes(tc.configs)
			if got := routes[tc.domain]; !slices.Equal(got, tc.want) {
				t.Errorf("routes[%q] = %v, want %v", tc.domain, got, tc.want)
			}
			if len(shadowed) != tc.wantShadowed {
				t.Errorf("shadowed = %v, want %d", shadowed, tc.wantShadowed)
			}
		})
	}
}
