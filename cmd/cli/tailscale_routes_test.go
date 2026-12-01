package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Control-D-Inc/ctrld"
)

// tailscaleDNSConfigFixture is a reduced LocalAPI dns-config response with
// Split DNS zones, App Connector routes, a connector IP literal and the root.
// tail.example is a Split DNS zone on a tailnet resolver, which pf passes only
// in non-exit mode. vpc.example, lan.example and pub.example use plain IPv4
// resolvers outside the Tailscale range: pf passes them only when the host
// routes them to the Tailscale interface (a subnet route). mixed.example has
// one of each. v6.example uses an IPv6 resolver, which pf never passes.
const tailscaleDNSConfigFixture = `{
	"Resolvers": [],
	"Routes": {
		"corp.example.":                [],
		"tail.example":                 [{"Addr": "100.64.0.2"}],
		"vpc.example":                  [{"Addr": "10.0.0.2"}],
		"lan.example":                  [{"Addr": "192.168.1.2"}],
		"pub.example":                  [{"Addr": "8.8.8.8"}],
		"v6.example":                   [{"Addr": "fd7a:115c:a1e0::2"}],
		"mixed.example":                [{"Addr": "100.64.0.2"}, {"Addr": "10.0.0.2"}],
		"doh.example":                  [{"Addr": "https://dns.example/dns-query"}],
		"backend.example.de":           [{"Addr": "http://100.95.61.111:34024/dns-query"}],
		"cd.backend.example.co.jp":     [{"Addr": "http://100.94.53.33:34880/dns-query"}],
		"Queue.RMQ4.Example.com":       [{"Addr": "http://100.94.53.33:34880/dns-query"}],
		"*.wild.example":               [{"Addr": "http://100.1.2.3:1/dns-query"}],
		"46.30.138.82":                 [{"Addr": "http://100.123.219.98:49667/dns-query"}],
		"2001:db8::1":                  [{"Addr": "http://100.123.219.98:49667/dns-query"}],
		".":                            [{"Addr": "1.1.1.1"}],
		"":                             []
	},
	"Domains": ["tailnet.ts.net"]
}`

func TestParseTailscaleRoutes(t *testing.T) {
	got, err := parseTailscaleRoutes([]byte(tailscaleDNSConfigFixture))
	if err != nil {
		t.Fatal(err)
	}
	want := []tailscaleRoute{
		{Domain: "backend.example.de"},
		{Domain: "cd.backend.example.co.jp"},
		{Domain: "corp.example"},
		{Domain: "doh.example"},
		{Domain: "lan.example", NeedsPassthrough: true, TunnelResolvers: []netip.Addr{netip.MustParseAddr("192.168.1.2")}},
		{Domain: "mixed.example", NeedsPassthrough: true, TunnelResolvers: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		{Domain: "pub.example", NeedsPassthrough: true, TunnelResolvers: []netip.Addr{netip.MustParseAddr("8.8.8.8")}},
		{Domain: "queue.rmq4.example.com"},
		{Domain: "tail.example", NeedsPassthrough: true},
		{Domain: "vpc.example", NeedsPassthrough: true, TunnelResolvers: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		{Domain: "wild.example"},
	}
	if !slices.EqualFunc(got, want, tailscaleRouteEqual) {
		t.Fatalf("parseTailscaleRoutes() = %v, want %v", got, want)
	}

	if _, err := parseTailscaleRoutes([]byte("not json")); err == nil {
		t.Fatal("expected an error for an undecodable body")
	}
}

func tailscaleRouteEqual(a, b tailscaleRoute) bool {
	return a.Domain == b.Domain && a.NeedsPassthrough == b.NeedsPassthrough && slices.Equal(a.TunnelResolvers, b.TunnelResolvers)
}

func TestClassifyTailscaleResolver(t *testing.T) {
	for addr, want := range map[string]tailscaleResolverPath{
		"http://100.95.61.111:34024/dns-query": tailscaleResolverLoopFree,
		"https://dns.example/dns-query":        tailscaleResolverLoopFree,
		"100.64.0.2:5353":                      tailscaleResolverLoopFree,
		"10.0.0.2:5353":                        tailscaleResolverLoopFree,
		"100.64.0.2":                           tailscaleResolverViaPassthrough,
		"100.64.0.2:53":                        tailscaleResolverViaPassthrough,
		"http://100.64.0.2:53/dns-query":       tailscaleResolverViaPassthrough,
		"10.0.0.2":                             tailscaleResolverViaTunnelRoute,
		"10.0.0.2:53":                          tailscaleResolverViaTunnelRoute,
		"::ffff:10.0.0.2":                      tailscaleResolverViaTunnelRoute,
		"8.8.8.8":                              tailscaleResolverViaTunnelRoute,
		"0.0.0.0":                              tailscaleResolverLoops,
		"127.0.0.1":                            tailscaleResolverLoops,
		"fd7a:115c:a1e0::2":                    tailscaleResolverLoops,
		"[2001:db8::1]:53":                     tailscaleResolverLoops,
		"http://dns.example:53/":               tailscaleResolverLoops,
		"tls://dns.example":                    tailscaleResolverLoops,
		"":                                     tailscaleResolverLoops,
	} {
		if got, _ := classifyTailscaleResolver(addr); got != want {
			t.Errorf("classifyTailscaleResolver(%q) = %d, want %d", addr, got, want)
		}
	}
}

func TestParseTailscaleRoutesLogsSkippedDomains(t *testing.T) {
	logs := captureMainLog(t)
	if _, err := parseTailscaleRoutes([]byte(tailscaleDNSConfigFixture)); err != nil {
		t.Fatal(err)
	}
	if want := "skipped 1 routes whose port-53 resolvers pf would redirect back to ctrld: v6.example"; !strings.Contains(logs.String(), want) {
		t.Fatalf("log does not name the skipped route %q: %s", want, logs.String())
	}
}

func TestParseTailscaleRoutesCapsAndLogsTruncation(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"Routes":{`)
	for i := 0; i < maxTailscaleRoutes+5; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `"r%05d.example":[]`, i)
	}
	b.WriteString(`}}`)
	logs := captureMainLog(t)

	got, err := parseTailscaleRoutes([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != maxTailscaleRoutes {
		t.Fatalf("kept %d routes, want %d", len(got), maxTailscaleRoutes)
	}
	if want := fmt.Sprintf("has %d routes; keeping the first %d", maxTailscaleRoutes+5, maxTailscaleRoutes); !strings.Contains(logs.String(), want) {
		t.Fatalf("log does not report the truncation %q: %s", want, logs.String())
	}
}

func TestWithTailscaleRouteDomainsOnlyExtendsTailscaleResolver(t *testing.T) {
	configs := []ctrld.VPNDNSConfig{
		{InterfaceName: "utun4", Servers: []string{"100.100.100.100", "fd7a:115c:a1e0::53"}, Domains: []string{"tailnet.ts.net", "corp.example"}},
		{InterfaceName: "en0", Servers: []string{"192.168.1.1"}, Domains: []string{"lan"}},
	}
	got, added, _ := withTailscaleRouteDomains(configs, []tailscaleRoute{{Domain: "corp.example"}, {Domain: "backend.example.de"}}, nil)

	if !added["backend.example.de"] || added["corp.example"] {
		t.Fatalf("added = %v, want only backend.example.de", added)
	}
	if want := []string{"tailnet.ts.net", "corp.example", "backend.example.de"}; !slices.Equal(got[0].Domains, want) {
		t.Fatalf("tailscale domains = %v, want %v", got[0].Domains, want)
	}
	if want := []string{"lan"}; !slices.Equal(got[1].Domains, want) {
		t.Fatalf("non-tailscale domains changed: %v", got[1].Domains)
	}
	if want := []string{"tailnet.ts.net", "corp.example"}; !slices.Equal(configs[0].Domains, want) {
		t.Fatalf("input configs were mutated: %v", configs[0].Domains)
	}
}

// stubResolverInterfaces makes the route table send each resolver to the
// interface named in ifaces, and records the addresses looked up.
func stubResolverInterfaces(m *vpnDNSManager, ifaces map[string]string) *[][]netip.Addr {
	var calls [][]netip.Addr
	m.tailscaleResolverInterfaces = func(addrs []netip.Addr) map[netip.Addr]string {
		calls = append(calls, slices.Clone(addrs))
		out := make(map[netip.Addr]string)
		for _, addr := range addrs {
			if iface, ok := ifaces[addr.String()]; ok {
				out[addr] = iface
			}
		}
		return out
	}
	return &calls
}

func TestVPNDNSRefreshRoutesTailscaleRoutesToQuad100(t *testing.T) {
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{
			{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net", "lan"}},
			{InterfaceName: "en0", Servers: []string{"192.168.1.248"}, Domains: []string{"lan"}},
		}
	}
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		return parseTailscaleRoutes([]byte(tailscaleDNSConfigFixture))
	}
	// 10.0.0.2 sits behind a subnet router, the LAN resolver and the public
	// resolver leave on the Wi-Fi interface.
	stubResolverInterfaces(m, map[string]string{"10.0.0.2": "utun4", "192.168.1.2": "en0", "8.8.8.8": "en0"})

	m.Refresh(true)

	for _, name := range []string{"host.corp.example.", "backend.example.de.", "x.cd.backend.example.co.jp.", "host.tail.example.", "host.vpc.example.", "host.mixed.example."} {
		if got := m.UpstreamForDomain(name); !slices.Equal(got, []string{"100.100.100.100"}) {
			t.Errorf("UpstreamForDomain(%q) = %v, want quad-100", name, got)
		}
	}
	for _, name := range []string{"example.de.", "other.example.com.", "46.30.138.82.", "host.lan.example.", "host.pub.example.", "host.v6.example."} {
		if got := m.UpstreamForDomain(name); got != nil {
			t.Errorf("UpstreamForDomain(%q) = %v, want no route", name, got)
		}
	}
	for _, ex := range m.CurrentExemptions() {
		if ex.Server != "100.100.100.100" && ex.Server != "192.168.1.248" {
			t.Errorf("unexpected exemption %+v", ex)
		}
	}
}

func TestVPNDNSRefreshSkipsTailscaleLookupWithoutQuad100(t *testing.T) {
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun5", Servers: []string{"10.8.0.1"}, Domains: []string{"corp.example"}}}
	}
	var calls atomic.Int32
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		calls.Add(1)
		return []tailscaleRoute{{Domain: "should.not.appear"}}, nil
	}

	m.Refresh(true)

	if calls.Load() != 0 {
		t.Fatalf("Tailscale LocalAPI queried %d times without a Tailscale resolver", calls.Load())
	}
	if got := m.UpstreamForDomain("x.should.not.appear."); got != nil {
		t.Fatalf("unexpected route %v", got)
	}
}

func TestVPNDNSRefreshKeepsOSRoutesWhenTailscaleUnavailable(t *testing.T) {
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}}}
	}
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		return nil, errTailscaleLocalAPIUnavailable
	}
	stubTailscaleRetryDelays(t, time.Hour)
	defer m.Close()

	m.Refresh(true)

	if got := m.Routes(); len(got) != 1 || !slices.Equal(got["tailnet.ts.net"], []string{"100.100.100.100"}) {
		t.Fatalf("routes = %v, want only the OS-discovered tailnet route", got)
	}
}

func TestVPNDNSRefreshPicksUpTailscaleRouteEdits(t *testing.T) {
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}}}
	}
	routes := []tailscaleRoute{{Domain: "corp.example"}}
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		return slices.Clone(routes), nil
	}

	m.Refresh(true)
	// A Tailscale reconnect is a tunnel change, which runs a refresh.
	routes = []tailscaleRoute{{Domain: "new.connector.example"}}
	m.Refresh(true)

	if got := m.UpstreamForDomain("api.new.connector.example."); !slices.Equal(got, []string{"100.100.100.100"}) {
		t.Fatalf("new connector route = %v, want quad-100", got)
	}
	if got := m.UpstreamForDomain("host.corp.example."); got != nil {
		t.Fatalf("removed route still present: %v", got)
	}
}

func TestParseMacOSSameUserProofs(t *testing.T) {
	const good = "/Users/u/Library/Group Containers/W5364U7YZB.io.tailscale.ipn.macos/sameuserproof-49152-abcdef0123"
	out := []byte("p123\ncIPNExtension\nn/private/var/folders/x\nn" + good + "\n" +
		// A process whose name only starts with IPNExtension: lsof -c matches it.
		"p200\ncIPNExtensionEvil\nn" + good + "\n" +
		// The right name, but the proof file is outside a group container.
		"p300\ncIPNExtension\nn/tmp/x.tailscale.ipn.macos/sameuserproof-8080-spoof\n" +
		"n/Users/u/Library/Group Containers/io.tailscale.ipn.macos/sameuserproof-notaport-tok\n" +
		"n/Users/u/Library/Group Containers/io.tailscale.ipn.macos/sameuserproof-49152-\n" +
		"n/Users/u/Library/Group Containers/io.tailscale.ipn.macos/nested/sameuserproof-1-tok\n")
	got := parseMacOSSameUserProofs(out)
	want := []macOSSameUserProof{{pid: 123, port: 49152, token: "abcdef0123"}}
	if !slices.Equal(got, want) {
		t.Fatalf("parseMacOSSameUserProofs() = %+v, want %+v", got, want)
	}
}

func TestVPNDNSRefreshSkipsPassthroughRoutesInExitMode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		exitMode bool
		wantTail bool
	}{
		{name: "split", exitMode: false, wantTail: true},
		{name: "exit node", exitMode: true, wantTail: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newVPNDNSManager(nil)
			m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
				return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}, IsExitMode: tc.exitMode}}
			}
			m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
				return parseTailscaleRoutes([]byte(tailscaleDNSConfigFixture))
			}
			stubResolverInterfaces(m, map[string]string{"10.0.0.2": "utun4"})

			m.Refresh(true)

			if got := m.UpstreamForDomain("host.vpc.example."); tc.wantTail != (got != nil) {
				t.Fatalf("subnet-routed Split DNS route = %v (exit mode %v)", got, tc.exitMode)
			}
			// A peerAPI DoH connector never crosses pf's port-53 redirect.
			if got := m.UpstreamForDomain("api.backend.example.de."); !slices.Equal(got, []string{"100.100.100.100"}) {
				t.Fatalf("connector route = %v, want quad-100", got)
			}
			got := m.UpstreamForDomain("host.tail.example.")
			if tc.wantTail && !slices.Equal(got, []string{"100.100.100.100"}) {
				t.Fatalf("tailnet Split DNS route = %v, want quad-100", got)
			}
			if !tc.wantTail && got != nil {
				t.Fatalf("tailnet Split DNS route = %v in exit mode, want none (pf has no passthrough)", got)
			}
		})
	}
}

func TestVPNDNSRefreshKeepsLastTailscaleRoutesAndRetries(t *testing.T) {
	stubTailscaleRetryDelays(t, 10*time.Millisecond, 10*time.Millisecond)
	m := newVPNDNSManager(nil)
	defer m.Close()
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}}}
	}
	var mu sync.Mutex
	results := []error{nil, errors.New("503 no netmap"), nil}
	served := []tailscaleRoute{{Domain: "old.example"}}
	var calls atomic.Int32
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		mu.Lock()
		defer mu.Unlock()
		i := int(calls.Add(1)) - 1
		if i < len(results) && results[i] != nil {
			return nil, results[i]
		}
		return slices.Clone(served), nil
	}

	// Hold the retry until the failed read is checked. With a short delay and
	// coarse timers (Windows), it can otherwise run before the check, or be
	// coalesced into the failing Refresh, and replace the routes first.
	release := make(chan struct{})
	m.retryRefresh = func() {
		<-release
		m.Refresh(true)
	}

	m.Refresh(true)
	mu.Lock()
	served = []tailscaleRoute{{Domain: "new.example"}}
	mu.Unlock()
	// This refresh fails: the last good routes stay.
	m.Refresh(true)
	if got := m.UpstreamForDomain("host.old.example."); !slices.Equal(got, []string{"100.100.100.100"}) {
		close(release)
		t.Fatalf("last good route = %v after a failed read, want quad-100", got)
	}
	close(release)

	// The retry reads again and replaces the set.
	deadline := time.Now().Add(5 * time.Second)
	for m.UpstreamForDomain("host.new.example.") == nil {
		if time.Now().After(deadline) {
			t.Fatalf("retry did not refresh the routes; %d LocalAPI calls", calls.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := m.UpstreamForDomain("host.old.example."); got != nil {
		t.Fatalf("replaced route still present: %v", got)
	}
	// A successful read stops the retries.
	time.Sleep(50 * time.Millisecond)
	if got := calls.Load(); got != 3 {
		t.Fatalf("LocalAPI calls = %d, want 3 (no retry after success)", got)
	}
}

func TestVPNDNSTailscaleRetriesAreBounded(t *testing.T) {
	stubTailscaleRetryDelays(t, time.Millisecond, time.Millisecond, time.Millisecond)
	m := newVPNDNSManager(nil)
	defer m.Close()
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}}}
	}
	var calls atomic.Int32
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		calls.Add(1)
		return nil, errTailscaleLocalAPIUnavailable
	}

	m.Refresh(true)
	time.Sleep(200 * time.Millisecond)

	// One read on the refresh, then one per retry delay, then nothing.
	if got := calls.Load(); got != 4 {
		t.Fatalf("LocalAPI calls = %d, want 4", got)
	}
}

func TestVPNDNSTailscaleRoutesDroppedWithoutQuad100(t *testing.T) {
	m := newVPNDNSManager(nil)
	withTS := true
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		if withTS {
			return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}}}
		}
		return nil
	}
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		return []tailscaleRoute{{Domain: "old.example"}}, nil
	}
	m.Refresh(true)
	withTS = false
	m.Refresh(false)
	if m.tailscale.last != nil {
		t.Fatalf("last Tailscale routes kept without quad-100: %v", m.tailscale.last)
	}
}

func TestRetryVPNDNSRefreshUsesNetworkActivityGate(t *testing.T) {
	m := newVPNDNSManager(nil)
	var calls atomic.Int32
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		calls.Add(1)
		return nil
	}
	p := &prog{vpnDNS: m}
	retry := p.retryVPNDNSRefresh(m)

	retry()
	if got := calls.Load(); got != 1 {
		t.Fatalf("refreshes = %d for the live manager, want 1", got)
	}

	p.vpnDNS = newVPNDNSManager(nil)
	retry()
	if got := calls.Load(); got != 1 {
		t.Fatalf("retry of a replaced manager refreshed it (%d refreshes)", got)
	}

	p.vpnDNS = m
	p.closeNetMonitor()
	retry()
	if got := calls.Load(); got != 1 {
		t.Fatalf("retry refreshed after shutdown (%d refreshes)", got)
	}
}

func stubTailscaleRetryDelays(t *testing.T, delays ...time.Duration) {
	t.Helper()
	old := tailscaleRouteRetryDelays
	tailscaleRouteRetryDelays = delays
	t.Cleanup(func() { tailscaleRouteRetryDelays = old })
}

func TestDiscoverTailscaleRoutesFromLocalAPI(t *testing.T) {
	const token = "s3cret-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != tailscaleDNSConfigPath || r.Host != tailscaleLocalAPIHost {
			http.NotFound(w, r)
			return
		}
		if _, pass, ok := r.BasicAuth(); !ok || pass != token {
			http.Error(w, "auth required", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(tailscaleDNSConfigFixture))
	}))
	defer srv.Close()
	dial := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}

	got, err := discoverTailscaleRoutesFrom(context.Background(), []tailscaleLocalAPIEndpoint{
		{name: "stale", dial: func(context.Context) (net.Conn, error) { return nil, errors.New("connection refused") }},
		{name: "wrong-token", dial: dial, token: "nope"},
		{name: "good", dial: dial, token: token},
	})
	if err != nil {
		t.Fatal(err)
	}
	hasRoute := func(domain string) bool {
		return slices.ContainsFunc(got, func(r tailscaleRoute) bool { return tailscaleRouteEqual(r, tailscaleRoute{Domain: domain}) })
	}
	if !hasRoute("corp.example") || !hasRoute("backend.example.de") {
		t.Fatalf("routes = %v", got)
	}

	_, err = discoverTailscaleRoutesFrom(context.Background(), []tailscaleLocalAPIEndpoint{{name: "wrong-token", dial: dial, token: "nope"}})
	if err == nil {
		t.Fatal("expected an error for a rejected token")
	}
	if strings.Contains(err.Error(), "nope") || strings.Contains(err.Error(), token) {
		t.Fatalf("error leaks the token: %v", err)
	}

	if _, err := discoverTailscaleRoutesFrom(context.Background(), nil); !errors.Is(err, errTailscaleLocalAPIUnavailable) {
		t.Fatalf("err = %v, want errTailscaleLocalAPIUnavailable", err)
	}
}

// A Split DNS route to a resolver behind a subnet router (a cloud VPC
// resolver such as 10.0.0.2) is taken only while the route table sends that
// resolver to the Tailscale interface. On the LAN, with no route, or in
// exit-node mode it keeps going to Control D, because quad-100's forward
// would leave where pf redirects it back to ctrld.
func TestVPNDNSRefreshSubnetRoutedResolver(t *testing.T) {
	const body = `{"Routes": {"int.corp.example": [{"Addr": "10.0.0.2"}], "connector.example": [{"Addr": "http://100.95.61.111:34024/dns-query"}]}}`
	for _, tc := range []struct {
		name      string
		ifaces    map[string]string
		exitMode  bool
		wantRoute bool
		wantLog   string
	}{
		{name: "subnet route on the tunnel", ifaces: map[string]string{"10.0.0.2": "utun4"}, wantRoute: true},
		{name: "resolver on the LAN", ifaces: map[string]string{"10.0.0.2": "en0"}, wantLog: "not routed through Tailscale: int.corp.example"},
		{name: "resolver on another tunnel", ifaces: map[string]string{"10.0.0.2": "utun7"}, wantLog: "not routed through Tailscale: int.corp.example"},
		{name: "no route", ifaces: map[string]string{}, wantLog: "not routed through Tailscale: int.corp.example"},
		{name: "exit node", ifaces: map[string]string{"10.0.0.2": "utun4"}, exitMode: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureMainLog(t)
			m := newVPNDNSManager(nil)
			m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
				return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}, IsExitMode: tc.exitMode}}
			}
			m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
				return parseTailscaleRoutes([]byte(body))
			}
			calls := stubResolverInterfaces(m, tc.ifaces)

			m.Refresh(true)

			got := m.UpstreamForDomain("cloudm.int.corp.example.")
			if tc.wantRoute && !slices.Equal(got, []string{"100.100.100.100"}) {
				t.Fatalf("subnet-routed Split DNS route = %v, want quad-100", got)
			}
			if !tc.wantRoute && got != nil {
				t.Fatalf("subnet-routed Split DNS route = %v, want none", got)
			}
			if got := m.UpstreamForDomain("api.connector.example."); !slices.Equal(got, []string{"100.100.100.100"}) {
				t.Fatalf("connector route = %v, want quad-100", got)
			}
			if want := [][]netip.Addr{{netip.MustParseAddr("10.0.0.2")}}; !slices.EqualFunc(*calls, want, slices.Equal) {
				t.Fatalf("route lookups = %v, want one lookup of the resolver per refresh", *calls)
			}
			if tc.wantLog != "" && !strings.Contains(logs.String(), tc.wantLog) {
				t.Fatalf("log does not name the skipped route %q: %s", tc.wantLog, logs.String())
			}
		})
	}
}

// Without a route table lookup a subnet-routed resolver is never trusted.
func TestVPNDNSRefreshSubnetRoutedResolverWithoutLookup(t *testing.T) {
	m := newVPNDNSManager(nil)
	m.tailscaleResolverInterfaces = nil
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}}}
	}
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		return parseTailscaleRoutes([]byte(`{"Routes": {"int.corp.example": [{"Addr": "10.0.0.2"}]}}`))
	}

	m.Refresh(true)

	if got := m.UpstreamForDomain("cloudm.int.corp.example."); got != nil {
		t.Fatalf("route = %v without a route lookup, want none", got)
	}
}

// RefreshRoutesOnly, the post-settle path, applies the same check.
func TestVPNDNSRefreshRoutesOnlySubnetRoutedResolver(t *testing.T) {
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}}}
	}
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		return parseTailscaleRoutes([]byte(`{"Routes": {"int.corp.example": [{"Addr": "10.0.0.2"}], "home.example": [{"Addr": "192.168.1.2"}]}}`))
	}
	stubResolverInterfaces(m, map[string]string{"10.0.0.2": "utun4", "192.168.1.2": "en0"})

	m.RefreshRoutesOnly()

	if got := m.UpstreamForDomain("cloudm.int.corp.example."); !slices.Equal(got, []string{"100.100.100.100"}) {
		t.Fatalf("subnet-routed route = %v, want quad-100", got)
	}
	if got := m.UpstreamForDomain("nas.home.example."); got != nil {
		t.Fatalf("LAN-routed route = %v, want none", got)
	}
}

// A subnet route withdrawn while the tunnel stays up produces no network
// change event. The recheck looks the resolver up again, sees that it left the
// tunnel and refreshes, so the domain stops going to quad-100 (whose forward
// would now loop back through pf). A route that appears later is picked up
// the same way.
func TestTunnelResolverRecheckFollowsRouteChanges(t *testing.T) {
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}}}
	}
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		return parseTailscaleRoutes([]byte(`{"Routes": {"int.corp.example": [{"Addr": "10.0.0.2"}]}}`))
	}
	var mu sync.Mutex
	via := "utun4"
	lookups := 0
	m.tailscaleResolverInterfaces = func(addrs []netip.Addr) map[netip.Addr]string {
		mu.Lock()
		defer mu.Unlock()
		lookups++
		if via == "" {
			return map[netip.Addr]string{}
		}
		return map[netip.Addr]string{addrs[0]: via}
	}
	setVia := func(iface string) {
		mu.Lock()
		via = iface
		mu.Unlock()
	}
	p := &prog{vpnDNS: m}
	const domain = "cloudm.int.corp.example."

	m.Refresh(true)
	if got := m.UpstreamForDomain(domain); !slices.Equal(got, []string{"100.100.100.100"}) {
		t.Fatalf("route with the resolver on the tunnel = %v, want quad-100", got)
	}

	p.recheckTunnelResolverRoutes()
	if got := m.UpstreamForDomain(domain); !slices.Equal(got, []string{"100.100.100.100"}) {
		t.Fatalf("route after an unchanged recheck = %v, want quad-100", got)
	}

	setVia("en0") // --accept-routes=false: the resolver is now off the tunnel
	p.recheckTunnelResolverRoutes()
	if got := m.UpstreamForDomain(domain); got != nil {
		t.Fatalf("route after the subnet route left the tunnel = %v, want none", got)
	}

	setVia("") // no route at all
	p.recheckTunnelResolverRoutes()
	if got := m.UpstreamForDomain(domain); got != nil {
		t.Fatalf("route without a route to the resolver = %v, want none", got)
	}

	setVia("utun4") // the subnet route is accepted again
	p.recheckTunnelResolverRoutes()
	if got := m.UpstreamForDomain(domain); !slices.Equal(got, []string{"100.100.100.100"}) {
		t.Fatalf("route after the subnet route came back = %v, want quad-100", got)
	}
}

// The recheck looks nothing up when no applied route has a subnet-routed
// resolver, so the pf watchdog tick costs nothing for everyone else.
func TestTunnelResolverRecheckIdleWithoutSubnetResolvers(t *testing.T) {
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		return []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"100.100.100.100"}, Domains: []string{"tailnet.ts.net"}}}
	}
	m.discoverTailscaleRoutes = func(context.Context) ([]tailscaleRoute, error) {
		return parseTailscaleRoutes([]byte(`{"Routes": {"tail.example": [{"Addr": "100.64.0.2"}]}}`))
	}
	calls := stubResolverInterfaces(m, nil)
	m.Refresh(true)
	if m.tunnelResolverRoutesChanged() {
		t.Fatal("recheck reported a change without subnet-routed resolvers")
	}
	if len(*calls) != 0 {
		t.Fatalf("route lookups = %v, want none", *calls)
	}
	var nilManager *vpnDNSManager
	if nilManager.tunnelResolverRoutesChanged() {
		t.Fatal("nil manager reported a change")
	}
}

// The recheck is a background refresh: it never runs after shutdown, and it
// leaves pf alone while a VPN's ruleset is settling.
func TestTunnelResolverRecheckGates(t *testing.T) {
	m := newVPNDNSManager(nil)
	refreshes := 0
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig {
		refreshes++
		return nil
	}
	m.tunnelResolverIfaces = map[netip.Addr]string{netip.MustParseAddr("10.0.0.2"): "utun4"}
	stubResolverInterfaces(m, map[string]string{"10.0.0.2": "en0"})
	p := &prog{vpnDNS: m}

	p.pfStabilizing.Store(true)
	p.recheckTunnelResolverRoutes()
	if refreshes != 0 {
		t.Fatalf("refreshed while pf is stabilizing (%d refreshes)", refreshes)
	}
	p.pfStabilizing.Store(false)

	p.closeNetMonitor()
	p.recheckTunnelResolverRoutes()
	if refreshes != 0 {
		t.Fatalf("refreshed after shutdown (%d refreshes)", refreshes)
	}
}

// A burst of route socket messages from one route change runs one recheck.
func TestScheduleTunnelResolverRecheckCoalesces(t *testing.T) {
	m := newVPNDNSManager(nil)
	var lookups atomic.Int32
	done := make(chan struct{}, 4)
	m.tunnelResolverIfaces = map[netip.Addr]string{netip.MustParseAddr("10.0.0.2"): "utun4"}
	m.tailscaleResolverInterfaces = func(addrs []netip.Addr) map[netip.Addr]string {
		lookups.Add(1)
		done <- struct{}{}
		return map[netip.Addr]string{addrs[0]: "utun4"}
	}
	p := &prog{vpnDNS: m}
	for range 5 {
		p.scheduleTunnelResolverRecheck()
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("scheduled recheck never ran")
	}
	time.Sleep(tunnelResolverRecheckDelay + 200*time.Millisecond)
	if got := lookups.Load(); got != 1 {
		t.Fatalf("rechecks = %d for one burst, want 1", got)
	}
}
