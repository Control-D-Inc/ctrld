//go:build darwin

package ctrld

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// Shape of the field `scutil --dns` (ctrld v1.5.11) on a phone hotspot with
// GlobalProtect connected: the VPN's two DNS servers are the main resolver,
// with no domains and no if_index, and the hotspot's DNS server is listed
// after them. The scoped section has the hotspot's resolver on en0.
const scutilDomainlessVPNFixture = `DNS configuration

resolver #1
  nameserver[0] : 10.20.0.53
  nameserver[1] : 10.20.0.54
  flags    : Request A records
  reach    : 0x00000002 (Reachable)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 172.20.10.1
  if_index : 11 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
`

// The same Mac with the VPN down: the hotspot's resolver is the main one.
const scutilNoVPNFixture = `DNS configuration

resolver #1
  nameserver[0] : 172.20.10.1
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 172.20.10.1
  if_index : 11 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
`

func useRouteInterfaces(t *testing.T, routes map[string]string) {
	t.Helper()
	prev := routeInterfaceForIP
	routeInterfaceForIP = func(_ context.Context, ip string) string { return routes[ip] }
	t.Cleanup(func() { routeInterfaceForIP = prev })
}

func TestParseScutilOutputKeepsDomainlessVPNResolver(t *testing.T) {
	useRouteInterfaces(t, map[string]string{"10.20.0.53": "utun4", "172.20.10.1": "en0"})

	configs := parseScutilOutput(context.Background(), scutilDomainlessVPNFixture)
	if len(configs) != 1 {
		t.Fatalf("got %d configs, want only the VPN's: %+v", len(configs), configs)
	}
	c := configs[0]
	if c.InterfaceName != "utun4" || !slices.Equal(c.Servers, []string{"10.20.0.53", "10.20.0.54"}) || len(c.Domains) != 0 {
		t.Errorf("config = %+v, want utun4 [10.20.0.53 10.20.0.54] with no domains", c)
	}
	// The VPN's servers are the system default resolver, so the VPN interface
	// stays intercepted.
	if !c.IsExitMode {
		t.Errorf("IsExitMode = false, want true for the system default resolver")
	}
}

// A resolver with an if_index on a tunnel does not need the routing table.
func TestParseScutilOutputKeepsDomainlessVPNResolverWithInterface(t *testing.T) {
	useRouteInterfaces(t, nil)
	out := `DNS configuration

resolver #1
  nameserver[0] : 10.20.0.53
  if_index : 24 (utun4)
  flags    : Request A records
`
	configs := parseScutilOutput(context.Background(), out)
	if len(configs) != 1 || configs[0].InterfaceName != "utun4" {
		t.Fatalf("configs = %+v, want one domain-less config on utun4", configs)
	}
}

// The local network's own resolver also has no domains. It routes over a
// physical interface, so it is not VPN DNS.
func TestParseScutilOutputSkipsDomainlessLocalResolver(t *testing.T) {
	for _, tc := range []struct {
		name   string
		routes map[string]string
	}{
		{name: "routed over en0", routes: map[string]string{"172.20.10.1": "en0"}},
		{name: "no route", routes: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useRouteInterfaces(t, tc.routes)
			if configs := parseScutilOutput(context.Background(), scutilNoVPNFixture); len(configs) != 0 {
				t.Errorf("got %+v, want no VPN DNS configs", configs)
			}
		})
	}
}

// Scoped entries, and domain-less entries after the first one, are not the
// system's default resolver, so they are never treated as domain-less VPN DNS.
func TestParseScutilOutputSkipsScopedAndLaterDomainless(t *testing.T) {
	useRouteInterfaces(t, map[string]string{"10.20.0.53": "utun4", "172.20.10.1": "en0"})
	out := `DNS configuration

resolver #1
  nameserver[0] : 172.20.10.1
  flags    : Request A records

resolver #2
  nameserver[0] : 10.20.0.53
  flags    : Supplemental, Request A records

DNS configuration (for scoped queries)

resolver #1
  nameserver[0] : 10.20.0.53
  if_index : 24 (utun4)
  flags    : Scoped, Request A records
`
	if configs := parseScutilOutput(context.Background(), out); len(configs) != 0 {
		t.Errorf("got %+v, want no VPN DNS configs", configs)
	}
}

// Shape of the macOS lab (ctrld-qa macos-vpn-domainless-dns-split-horizon) on
// home Wi-Fi: the VPN's DNS servers are the default resolver, registered with
// an empty match domain (flag Supplemental), and macOS keeps the home router's
// DHCP search domain "lan" on it. The home router's resolver is scoped to en0
// with the same search domain.
const scutilDomainlessVPNHomeSearchDomainFixture = `DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 10.67.0.1
  nameserver[1] : 10.67.0.9
  flags    : Supplemental, Request A records
  reach    : 0x00000002 (Reachable)
  order    : 101400

resolver #2
  nameserver[0] : 192.168.77.1
  if_index : 6 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
  order    : 200000

resolver #3
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.77.1
  if_index : 6 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  nameserver[0] : 10.67.0.1
  nameserver[1] : 10.67.0.9
  if_index : 11 (utun4)
  flags    : Scoped, Request A records
  reach    : 0x00000002 (Reachable)
`

// The search domain the home network handed out does not make the VPN's
// default resolver a split-DNS resolver for "lan": it is domain-less VPN DNS.
func TestParseScutilOutputDomainlessVPNKeepsHomeSearchDomainOut(t *testing.T) {
	useRouteInterfaces(t, map[string]string{"10.67.0.1": "utun4", "192.168.77.1": "en0"})

	configs := parseScutilOutput(context.Background(), scutilDomainlessVPNHomeSearchDomainFixture)
	var vpn []VPNDNSConfig
	for _, c := range configs {
		if c.InterfaceName == "utun4" && !c.Scoped {
			vpn = append(vpn, c)
		}
	}
	if len(vpn) != 1 {
		t.Fatalf("got %d non-scoped utun4 configs, want 1: %+v", len(vpn), configs)
	}
	c := vpn[0]
	if !slices.Equal(c.Servers, []string{"10.67.0.1", "10.67.0.9"}) || len(c.Domains) != 0 || !c.IsExitMode {
		t.Errorf("config = %+v, want [10.67.0.1 10.67.0.9] with no domains, exit mode", c)
	}
	// "lan" stays with the home router's scoped resolver.
	for _, c := range configs {
		if slices.Contains(c.Domains, "lan") && c.InterfaceName != "en0" {
			t.Errorf("lan routed to %s %v, want only the home router on en0", c.InterfaceName, c.Servers)
		}
	}
}

// A search domain the VPN pushed itself (not one the local network handed
// out) keeps the entry an ordinary split-DNS resolver for that domain.
func TestParseScutilOutputVPNSearchDomainStaysSplit(t *testing.T) {
	useRouteInterfaces(t, map[string]string{"10.67.0.1": "utun4", "192.168.77.1": "en0"})
	out := strings.Replace(scutilDomainlessVPNHomeSearchDomainFixture,
		"  search domain[0] : lan\n  nameserver[0] : 10.67.0.1",
		"  search domain[0] : corp.example\n  search domain[1] : lan\n  nameserver[0] : 10.67.0.1", 1)

	for _, c := range parseScutilOutput(context.Background(), out) {
		if c.InterfaceName == "utun4" && !c.Scoped {
			if !slices.Equal(c.Domains, []string{"corp.example", "lan"}) {
				t.Errorf("utun4 domains = %v, want the split-DNS domains [corp.example lan]", c.Domains)
			}
			return
		}
	}
	t.Fatalf("no utun4 config")
}

// The home router's search domain on its own default resolver (no VPN) is not
// VPN DNS.
func TestParseScutilOutputSkipsLocalResolverWithSearchDomain(t *testing.T) {
	useRouteInterfaces(t, map[string]string{"192.168.77.1": "en0"})
	out := `DNS configuration

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.77.1
  if_index : 6 (en0)
  flags    : Request A records

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : lan
  nameserver[0] : 192.168.77.1
  if_index : 6 (en0)
  flags    : Scoped, Request A records
`
	for _, c := range parseScutilOutput(context.Background(), out) {
		if c.InterfaceName != "en0" || len(c.Domains) == 0 {
			t.Errorf("got %+v, want only en0 split-DNS entries for lan", c)
		}
	}
}

func TestIsTunnelInterfaceName(t *testing.T) {
	for name, want := range map[string]bool{
		"utun4": true, "ipsec0": true, "ppp0": true,
		"en0": false, "bridge100": false, "": false, "awdl0": false,
	} {
		if got := isTunnelInterfaceName(name); got != want {
			t.Errorf("isTunnelInterfaceName(%q) = %v, want %v", name, got, want)
		}
	}
}
