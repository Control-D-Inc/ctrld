//go:build darwin

package ctrld

import (
	"context"
	"slices"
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

// Scoped and Supplemental entries without domains are not the system's main
// resolver, so they are never treated as domain-less VPN DNS.
func TestParseScutilOutputSkipsScopedAndSupplementalDomainless(t *testing.T) {
	useRouteInterfaces(t, map[string]string{"10.20.0.53": "utun4"})
	out := `DNS configuration

resolver #1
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
