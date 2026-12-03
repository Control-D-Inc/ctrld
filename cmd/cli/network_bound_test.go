package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Control-D-Inc/ctrld/internal/controld"
	"github.com/Control-D-Inc/ctrld/testhelper"
)

func stubInterfaceDNSSuffixes(t *testing.T, suffixes *[]interfaceDNSSuffix, err *error) {
	t.Helper()
	old := interfaceDNSSuffixesFn
	interfaceDNSSuffixesFn = func() ([]interfaceDNSSuffix, error) { return *suffixes, *err }
	t.Cleanup(func() { interfaceDNSSuffixesFn = old })
}

func networkBoundRC(enabled int, domains ...string) *controld.ResolverConfig {
	rc := &controld.ResolverConfig{NetworkBound: enabled}
	for _, d := range domains {
		rc.SplitDNS = append(rc.SplitDNS, controld.SplitDNS{Domain: d, Mode: controld.SplitDNSModeOS})
	}
	return rc
}

func TestMatchNetworkBoundSuffix(t *testing.T) {
	domains := []string{"corp.example.com"}
	tests := []struct {
		name   string
		suffix string
		want   bool
	}{
		{"exact", "corp.example.com", true},
		{"subdomain", "office.corp.example.com", true},
		{"case and root dot", "Office.CORP.example.com.", true},
		{"parent is not a match", "example.com", false},
		{"label boundary", "notcorp.example.com", false},
		{"unrelated", "home.arpa", false},
		{"empty", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, got := matchNetworkBoundSuffix([]interfaceDNSSuffix{{Interface: "en0", Suffix: tc.suffix}}, domains)
			if got != tc.want {
				t.Fatalf("match(%q) = %v, want %v", tc.suffix, got, tc.want)
			}
		})
	}
}

func stubNetworkBoundClock(t *testing.T) *time.Time {
	t.Helper()
	now := time.Date(2026, 11, 25, 9, 0, 0, 0, time.UTC)
	old := networkBoundNow
	networkBoundNow = func() time.Time { return now }
	t.Cleanup(func() { networkBoundNow = old })
	return &now
}

func TestNetworkBoundState(t *testing.T) {
	var suffixes []interfaceDNSSuffix
	var readErr error
	stubInterfaceDNSSuffixes(t, &suffixes, &readErr)
	now := stubNetworkBoundClock(t)
	office := []interfaceDNSSuffix{{Interface: "en0", Suffix: "office.corp.example.com"}}
	home := []interfaceDNSSuffix{{Interface: "en0", Suffix: "home.arpa"}}

	var s networkBoundState
	// Off: never bypasses, whatever the network.
	s.configure(networkBoundRC(0, "corp.example.com"))
	if s.evaluate() || s.bypass() {
		t.Fatal("Network Bound off must not bypass")
	}

	// Startup at home: not enforcing.
	s.configure(networkBoundRC(1, "*.corp.example.com"))
	suffixes = home
	if !s.evaluate() || !s.bypass() {
		t.Fatal("startup at home must not enforce")
	}

	// Not enforcing switches as soon as any check sees a match.
	suffixes = append(home, interfaceDNSSuffix{Interface: "utun4", Suffix: "vpn.corp.example.com"})
	if !s.evaluate() || s.bypass() {
		t.Fatal("a VPN suffix must start enforcing")
	}
	if st := s.status(); !st.Enabled || !st.Enforcing || st.Interface != "utun4" {
		t.Fatalf("status = %+v", st)
	}

	// Enforcing: the suffix dropping out on the same network changes nothing.
	suffixes = home
	*now = now.Add(time.Hour)
	if s.evaluate() || s.bypass() {
		t.Fatal("no network change: must keep enforcing")
	}

	// A network change whose new network shows the suffix within the settle
	// time keeps enforcing (DHCP published the domain late).
	s.noteNetworkChange()
	suffixes = nil
	if s.evaluate() || s.bypass() {
		t.Fatal("within the settle time: must keep enforcing")
	}
	*now = now.Add(networkBoundSettle / 2)
	suffixes = office
	if s.evaluate() || s.bypass() {
		t.Fatal("late suffix on the new network: must keep enforcing")
	}
	// The settle-time evaluation still sees it and confirms the change.
	*now = now.Add(networkBoundSettle)
	if s.evaluate() || s.bypass() {
		t.Fatal("suffix at the settle time: must keep enforcing")
	}
	*now = now.Add(time.Hour)
	suffixes = home
	if s.evaluate() || s.bypass() {
		t.Fatal("the confirmed change is over: must keep enforcing")
	}

	// The old network's suffix can still be in the table right after the
	// change (macOS, wake from sleep). That early match must not confirm
	// the change: the settle-time evaluation decides.
	s.noteNetworkChange()
	suffixes = office
	if s.evaluate() || s.bypass() {
		t.Fatal("old suffix on the immediate re-check: must keep enforcing")
	}
	*now = now.Add(networkBoundSettle)
	suffixes = home
	if !s.evaluate() || !s.bypass() {
		t.Fatal("old suffix gone at the settle time: must stop enforcing")
	}
	suffixes = office
	if !s.evaluate() || s.bypass() {
		t.Fatal("back at the office: must enforce again")
	}

	// A failed read after a change is no evidence.
	s.noteNetworkChange()
	*now = now.Add(networkBoundSettle)
	suffixes, readErr = nil, errors.New("boom")
	if s.evaluate() || s.bypass() {
		t.Fatal("a failed read must not stop enforcing")
	}

	// A network change with no match after the settle time stops enforcing.
	readErr = nil
	suffixes = home
	if !s.evaluate() || !s.bypass() {
		t.Fatal("new network without the suffix: must stop enforcing")
	}

	// Not enforcing stays so across changes until a match.
	s.noteNetworkChange()
	*now = now.Add(time.Hour)
	if s.evaluate() || !s.bypass() {
		t.Fatal("not enforcing must stay so without a match")
	}

	// Startup at the office: enforcing at once.
	var s2 networkBoundState
	s2.configure(networkBoundRC(1, "corp.example.com"))
	suffixes = office
	if !s2.evaluate() || s2.bypass() {
		t.Fatal("startup at the office must enforce")
	}

	// On with no Internal Domains: enforce everywhere.
	s.configure(networkBoundRC(1))
	s.evaluate()
	if s.bypass() || s.status().Enabled {
		t.Fatal("no Internal Domains must enforce everywhere")
	}
}

func TestUpstreamForNetworkBound(t *testing.T) {
	var suffixes []interfaceDNSSuffix
	var readErr error
	stubInterfaceDNSSuffixes(t, &suffixes, &readErr)

	cfg := testhelper.SampleConfig(t)
	p := &prog{cfg: cfg}
	for _, nc := range p.cfg.Network {
		for _, cidr := range nc.Cidrs {
			_, ipNet, err := net.ParseCIDR(cidr)
			if err != nil {
				t.Fatal(err)
			}
			nc.IPNets = append(nc.IPNets, ipNet)
		}
	}
	addr, _ := net.ResolveUDPAddr("udp", "192.168.0.1:0")
	lc := p.cfg.Listener["0"]

	p.networkBound.configure(networkBoundRC(1, "corp.example.com"))
	suffixes = []interfaceDNSSuffix{{Interface: "en0", Suffix: "home.arpa"}}
	p.networkBound.evaluate()
	ufr := p.upstreamFor(context.Background(), "0", lc, addr, "", "abc.xyz")
	if !ufr.networkBound || len(ufr.upstreams) != 0 {
		t.Fatalf("off network: %+v, want OS resolver", ufr)
	}
	if !ufr.matched {
		t.Fatal("off network must keep the policy match, which authorizes Restricted listeners")
	}
	if ufr.matchedPolicy != networkBoundPolicyName {
		t.Fatalf("policy = %q", ufr.matchedPolicy)
	}
	if got := p.upstreamConfigsFromUpstreamNumbers(ufr.upstreams); len(got) != 0 {
		t.Fatalf("upstream configs = %v, want none (proxy uses upstream.os)", got)
	}

	// The start self-check and the forced refresh resolve Control D's verify
	// domain through the listener; the OS resolver has no address for it.
	for _, d := range []string{"verify.controld.com", "verify.controld.dev", "abcdef.verify.controld.com"} {
		ufr = p.upstreamFor(context.Background(), "0", lc, addr, "", d)
		if ufr.networkBound || len(ufr.upstreams) == 0 {
			t.Fatalf("off network, %s: %+v, want the profile upstream", d, ufr)
		}
	}

	suffixes = []interfaceDNSSuffix{{Interface: "en0", Suffix: "corp.example.com"}}
	p.networkBound.evaluate()
	ufr = p.upstreamFor(context.Background(), "0", lc, addr, "", "abc.xyz")
	if ufr.networkBound || len(ufr.upstreams) == 0 {
		t.Fatalf("on network: %+v, want profile upstreams", ufr)
	}
}

func TestResolverConfigNetworkBoundJSON(t *testing.T) {
	tests := []struct {
		body string
		want bool
	}{
		{`{"split_dns":[{"domain":"corp.example.com","mode":"os"}]}`, false},
		{`{"network_bound":0,"split_dns":[{"domain":"corp.example.com","mode":"os"}]}`, false},
		{`{"network_bound":1,"split_dns":[{"domain":"corp.example.com","mode":"os"}]}`, true},
		{`{"network_bound":1,"split_dns":[]}`, false},
	}
	for _, tc := range tests {
		var rc controld.ResolverConfig
		if err := json.Unmarshal([]byte(tc.body), &rc); err != nil {
			t.Fatal(err)
		}
		var s networkBoundState
		if got := s.configure(&rc); got != tc.want {
			t.Errorf("%s: enabled = %v, want %v", tc.body, got, tc.want)
		}
	}
}

func TestNetworkBoundStatusMessage(t *testing.T) {
	if networkBoundStatusMessage(nil) != "" || networkBoundStatusMessage(&networkBoundStatus{}) != "" {
		t.Fatal("no message when off or unknown")
	}
	if got := networkBoundStatusMessage(&networkBoundStatus{Enabled: true}); got == "" {
		t.Fatal("off-network message missing")
	}
	if got := networkBoundStatusMessage(&networkBoundStatus{Enabled: true, Enforcing: true, Interface: "en0"}); got == "" {
		t.Fatal("on-network message missing")
	}
}

// Tailscale MagicDNS and other split-DNS VPNs publish their domains on macOS
// as per-domain resolvers ("domain : x"), not as search domains.
func TestSCUtilDNSSuffixesIncludePerDomainResolvers(t *testing.T) {
	const out = `DNS configuration

resolver #1
  search domain[0] : home.arpa
  nameserver[0] : 192.168.1.1
  if_index : 14 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : corp.example.com
  nameserver[0] : 100.100.100.100
  if_index : 23 (utun4)
  flags    : Supplemental, Request A records, Request AAAA records
  reach    : 0x00000003 (Reachable,Transient Connection)
  order    : 102400

resolver #3
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records, Request AAAA records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : home.arpa
  nameserver[0] : 192.168.1.1
  if_index : 14 (en0)
  flags    : Scoped, Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)
`
	entries, err := parseSCUtilDNS(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	suffixes := scutilDNSSuffixes(entries)
	got, ok := matchNetworkBoundSuffix(suffixes, []string{"corp.example.com"})
	if !ok || got.Interface != "utun4" {
		t.Fatalf("match = %+v, %v; want the utun4 per-domain resolver (suffixes %+v)", got, ok, suffixes)
	}
	if _, ok := matchNetworkBoundSuffix(suffixes, []string{"other.example"}); ok {
		t.Fatal("an unrelated domain must not match")
	}
	if _, ok := matchNetworkBoundSuffix(suffixes, []string{"local"}); ok {
		t.Fatal("the built-in mDNS resolver must not count as a network suffix")
	}
}

// A state change flushes ctrld's response cache and the OS DNS cache; an
// evaluation that changes nothing flushes neither.
func TestReevaluateNetworkBoundFlushesOSCache(t *testing.T) {
	var suffixes []interfaceDNSSuffix
	var readErr error
	stubInterfaceDNSSuffixes(t, &suffixes, &readErr)
	flushes := 0
	old := networkBoundFlushOSCacheFn
	networkBoundFlushOSCacheFn = func() { flushes++ }
	t.Cleanup(func() { networkBoundFlushOSCacheFn = old })

	p := &prog{cfg: testhelper.SampleConfig(t)}
	p.networkBound.configure(networkBoundRC(1, "corp.example.com"))
	suffixes = []interfaceDNSSuffix{{Interface: "en0", Suffix: "home.arpa"}}
	p.reevaluateNetworkBound()
	if flushes != 1 {
		t.Fatalf("first evaluation: %d flushes, want 1", flushes)
	}
	p.reevaluateNetworkBound()
	if flushes != 1 {
		t.Fatalf("no change: %d flushes, want 1", flushes)
	}
	suffixes = []interfaceDNSSuffix{{Interface: "en0", Suffix: "corp.example.com"}}
	p.reevaluateNetworkBound()
	if flushes != 2 {
		t.Fatalf("state change: %d flushes, want 2", flushes)
	}
}
