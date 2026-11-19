//go:build darwin

package ctrld

import (
	"context"
	"testing"
)

// Shape of the field `scutil --dns` (ctrld v1.5.11): Tailscale's resolvers in
// the main section, the home router's company domain only in the scoped
// section.
const scutilScopedHomeRouterFixture = `DNS configuration

resolver #1
  search domain[0] : tail0000.ts.net
  search domain[1] : local.corp.example
  nameserver[0] : 100.100.100.100
  nameserver[1] : fd7a:115c:a1e0::53
  if_index : 24 (utun4)
  flags    : Request A records, Request AAAA records
  reach    : 0x00000003 (Reachable,Transient Connection)

resolver #2
  domain   : local.corp.example.
  nameserver[0] : 100.100.100.100
  nameserver[1] : fd7a:115c:a1e0::53
  if_index : 24 (utun4)
  flags    : Supplemental, Request A records, Request AAAA records
  order    : 109900

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : local.corp.example
  nameserver[0] : 192.168.50.2
  if_index : 14 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
`

func TestParseScutilOutputMarksScopedResolvers(t *testing.T) {
	configs := parseScutilOutput(context.Background(), scutilScopedHomeRouterFixture)
	if len(configs) != 3 {
		t.Fatalf("got %d configs, want 3: %+v", len(configs), configs)
	}
	for _, c := range configs {
		wantScoped := c.InterfaceName == "en0"
		if c.Scoped != wantScoped {
			t.Errorf("%s %v: Scoped = %v, want %v", c.InterfaceName, c.Servers, c.Scoped, wantScoped)
		}
	}
}
