package ctrld

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// setVPNDNSSourcesForTest publishes configs for the test and restores the
// previous record afterwards.
func setVPNDNSSourcesForTest(t *testing.T, configs []VPNDNSConfig) {
	t.Helper()
	prev := vpnDNSSources.Load()
	t.Cleanup(func() { vpnDNSSources.Store(prev) })
	SetVPNDNSSources(configs)
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// The layout from the FortiClient report: an IPsec adapter and an SSL VPN
// adapter list the same corporate resolvers, and the LAN DNS sits on the
// physical adapter, which VPN DNS discovery skips.
func fortiClientVPNDNSConfigs() []VPNDNSConfig {
	return []VPNDNSConfig{
		{
			InterfaceName: "Ethernet 3",
			Servers:       []string{"172.16.0.200", "172.16.70.20", "2001:db8:53::1"},
			Addresses:     addrs("10.99.101.11", "2001:db8:99::11"),
		},
		{
			InterfaceName: "Ethernet 4",
			Servers:       []string{"172.16.0.200", "fd00::53"},
			Addresses:     addrs("10.212.134.200"),
		},
	}
}

func Test_vpnDNSSourceFor(t *testing.T) {
	setVPNDNSSourcesForTest(t, fortiClientVPNDNSConfigs())

	const physical = "192.168.3.171"
	tests := []struct {
		name      string
		server    string
		routed    string // source the route lookup picks; "" for none
		wantIP    string // "" for no binding
		wantIface string
	}{
		{"route leaves from physical address", "172.16.0.200:53", physical, "10.99.101.11", "Ethernet 3"},
		{"second server on the adapter", "172.16.70.20:53", physical, "10.99.101.11", "Ethernet 3"},
		{"no route found", "172.16.70.20:53", "", "10.99.101.11", "Ethernet 3"},
		{"route already leaves from the adapter", "172.16.0.200:53", "10.99.101.11", "", ""},
		{"route leaves from another adapter listing the server", "172.16.0.200:53", "10.212.134.200", "", ""},
		{"IPv4-mapped server", "[::ffff:172.16.0.200]:53", physical, "10.99.101.11", "Ethernet 3"},
		{"IPv6 server uses the adapter's IPv6 address", "[2001:db8:53::1]:53", "2001:db8:1::171", "2001:db8:99::11", "Ethernet 3"},
		{"adapter has no address of the server's family", "[fd00::53]:53", "2001:db8:1::171", "", ""},
		{"LAN DNS is not a VPN DNS server", "192.168.10.5:53", physical, "", ""},
		{"public DNS is not a VPN DNS server", "76.76.2.0:53", physical, "", ""},
		{"host name endpoint", "dns.corp.example:53", physical, "", ""},
		{"zoned server picks its interface by zone", "[fe80::53%eth0]:53", physical, "", ""},
		{"no port", "172.16.0.200", physical, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var routeCalls []string
			routeSource := func(server string) net.IP {
				routeCalls = append(routeCalls, server)
				return net.ParseIP(tt.routed)
			}
			ip, iface := vpnDNSSourceFor(tt.server, routeSource)
			if tt.wantIP == "" {
				if ip != nil || iface != "" {
					t.Fatalf("got source %v on %q, want none", ip, iface)
				}
				return
			}
			if !ip.Equal(net.ParseIP(tt.wantIP)) || iface != tt.wantIface {
				t.Fatalf("got source %v on %q, want %s on %q", ip, iface, tt.wantIP, tt.wantIface)
			}
			if len(routeCalls) != 1 || routeCalls[0] != tt.server {
				t.Fatalf("route lookups: got %v, want one for %s", routeCalls, tt.server)
			}
		})
	}
}

func Test_vpnDNSSourceFor_NoRecord(t *testing.T) {
	setVPNDNSSourcesForTest(t, nil)
	routeSource := func(string) net.IP {
		t.Fatal("route lookup for a server with no VPN DNS record")
		return nil
	}
	if ip, _ := vpnDNSSourceFor("172.16.0.200:53", routeSource); ip != nil {
		t.Fatalf("got source %v with no VPN DNS record", ip)
	}
}

// macOS and Linux discovery reports no adapter addresses, so nothing is bound
// there.
func Test_SetVPNDNSSources_SkipsConfigsWithoutAddresses(t *testing.T) {
	setVPNDNSSourcesForTest(t, []VPNDNSConfig{{InterfaceName: "utun4", Servers: []string{"10.0.0.53"}}})
	if ip, _ := vpnDNSSourceFor("10.0.0.53:53", nil); ip != nil {
		t.Fatalf("got source %v for a config without addresses", ip)
	}
}

func Test_SetVPNDNSSources_ReplacesPreviousRecord(t *testing.T) {
	setVPNDNSSourcesForTest(t, fortiClientVPNDNSConfigs())
	if ip, _ := vpnDNSSourceFor("172.16.0.200:53", nil); ip == nil {
		t.Fatal("expected a source while the VPN is up")
	}
	SetVPNDNSSources(nil)
	if ip, _ := vpnDNSSourceFor("172.16.0.200:53", nil); ip != nil {
		t.Fatalf("got source %v after the VPN went down", ip)
	}
}

func Test_vpnDNSSourceAddrs(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("10.99.101.11"),
		net.ParseIP("::ffff:10.99.101.12"),
		net.ParseIP("10.99.101.11"), // duplicate
		net.ParseIP("169.254.10.1"),
		net.ParseIP("fe80::1"),
		net.ParseIP("127.0.0.1"),
		net.ParseIP("::"),
		net.ParseIP("2001:db8:99::11"),
		nil,
	}
	got := vpnDNSSourceAddrs(ips)
	want := addrs("10.99.101.11", "10.99.101.12", "2001:db8:99::11")
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The legacy resolver tests below script the replies to bound (adapter
// source) and route-selected sends, and record each send's source and time.

var testTunnelIP = net.ParseIP("10.99.101.11")

type legacySend struct {
	source net.IP
	budget time.Duration // zero without a deadline
}

type scriptedLegacyExchange struct {
	sends   []legacySend
	bound   func(*dns.Msg) (*dns.Msg, error)
	unbound func(*dns.Msg) (*dns.Msg, error)
}

func (s *scriptedLegacyExchange) exchange(ctx context.Context, msg *dns.Msg, _ string, localIP net.IP) (*dns.Msg, time.Duration, error) {
	var budget time.Duration
	if deadline, ok := ctx.Deadline(); ok {
		budget = time.Until(deadline)
	}
	s.sends = append(s.sends, legacySend{source: append(net.IP(nil), localIP...), budget: budget})
	reply := s.unbound
	if localIP != nil {
		reply = s.bound
	}
	answer, err := reply(msg)
	return answer, time.Millisecond, err
}

func (s *scriptedLegacyExchange) sources() []net.IP {
	out := make([]net.IP, 0, len(s.sends))
	for _, send := range s.sends {
		out = append(out, send.source)
	}
	return out
}

func replyRcode(rcode int) func(*dns.Msg) (*dns.Msg, error) {
	return func(msg *dns.Msg) (*dns.Msg, error) {
		answer := new(dns.Msg)
		answer.SetRcode(msg, rcode)
		return answer, nil
	}
}

func replyErr(err error) func(*dns.Msg) (*dns.Msg, error) {
	return func(*dns.Msg) (*dns.Msg, error) { return nil, err }
}

// newLegacyTestResolver sends to endpoint from testTunnelIP.
func newLegacyTestResolver(endpoint string, s *scriptedLegacyExchange) *legacyResolver {
	return &legacyResolver{
		uc:        &UpstreamConfig{Name: "VPN DNS", Type: ResolverTypeLegacy, Endpoint: endpoint},
		exchange:  s.exchange,
		sourceFor: func(string) (net.IP, string) { return testTunnelIP, "Ethernet 3" },
	}
}

func legacyTestMsg() *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion("host.corp.example.", dns.TypeA)
	return msg
}

func assertSources(t *testing.T, got []net.IP, want ...net.IP) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("sources: got %v, want %v", got, want)
	}
	for i := range want {
		if (want[i] == nil) != (got[i] == nil) || !got[i].Equal(want[i]) {
			t.Fatalf("sources: got %v, want %v", got, want)
		}
	}
}

// The query leaves from the VPN adapter's address with all of the caller's
// time.
func Test_legacyResolver_SendsFromVPNAdapterSource(t *testing.T) {
	const budget = 2 * time.Second
	s := &scriptedLegacyExchange{bound: replyRcode(dns.RcodeSuccess)}
	r := newLegacyTestResolver("172.16.0.200:53", s)
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	answer, err := r.Resolve(ctx, legacyTestMsg())
	if err != nil || answer == nil || answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("Resolve: answer %v, err %v", answer, err)
	}
	assertSources(t, s.sources(), testTunnelIP)
	if s.sends[0].budget <= budget*3/4 {
		t.Fatalf("bound send budget: got %v, want about %v", s.sends[0].budget, budget)
	}
}

func Test_legacyResolver_KeepsRouteSelectedSourceWithoutVPNAdapter(t *testing.T) {
	s := &scriptedLegacyExchange{unbound: replyRcode(dns.RcodeSuccess)}
	r := newLegacyTestResolver("192.168.10.5:53", s)
	r.sourceFor = func(string) (net.IP, string) { return nil, "" }
	if _, err := r.Resolve(context.Background(), legacyTestMsg()); err != nil {
		t.Fatal(err)
	}
	assertSources(t, s.sources(), nil)
}

// #671 acceptance criterion: when the send cannot leave from the adapter's
// address (the address is gone, or no route leaves from it), the query is sent
// from the route-selected source, and that answer is returned as is.
func Test_legacyResolver_CannotSendFromAdapterRetriesRouteSelected(t *testing.T) {
	goneWin := &net.OpError{Op: "dial", Net: "udp", Err: &os.SyscallError{Syscall: "bind", Err: syscall.Errno(10049)}}
	goneUnix := &net.OpError{Op: "dial", Net: "udp", Err: &os.SyscallError{Syscall: "bind", Err: syscall.EADDRNOTAVAIL}}
	noRoute := &net.OpError{Op: "write", Net: "udp", Err: &os.SyscallError{Syscall: "write", Err: syscall.ENETUNREACH}}
	tests := []struct {
		name    string
		failure error
		rcode   int
	}{
		{"address gone", goneWin, dns.RcodeSuccess},
		{"address gone (unix)", goneUnix, dns.RcodeSuccess},
		{"no route from source", noRoute, dns.RcodeSuccess},
		{"no route, route-selected REFUSED", noRoute, dns.RcodeRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &scriptedLegacyExchange{bound: replyErr(tt.failure), unbound: replyRcode(tt.rcode)}
			r := newLegacyTestResolver("172.16.0.200:53", s)
			answer, err := r.Resolve(context.Background(), legacyTestMsg())
			if err != nil || answer == nil || answer.Rcode != tt.rcode {
				t.Fatalf("Resolve: answer %v, err %v; want %s", answer, err, dns.RcodeToString[tt.rcode])
			}
			assertSources(t, s.sources(), testTunnelIP, nil)
		})
	}
}

// Like the Windows DNS Client, nothing is sent from another path when the
// server does not reply, or when it answers: behind an IPsec tunnel the
// physical path only refuses.
func Test_legacyResolver_NoFallbackAfterTheSendLeft(t *testing.T) {
	tests := []struct {
		name  string
		bound func(*dns.Msg) (*dns.Msg, error)
	}{
		{"no reply", replyErr(readTimeoutErr())},
		{"REFUSED", replyRcode(dns.RcodeRefused)},
		{"SERVFAIL", replyRcode(dns.RcodeServerFailure)},
		{"self loop", replyErr(ErrSelfLoop)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &scriptedLegacyExchange{bound: tt.bound, unbound: replyRcode(dns.RcodeSuccess)}
			r := newLegacyTestResolver("172.16.0.200:53", s)
			wantAnswer, wantErr := tt.bound(legacyTestMsg())
			answer, err := r.Resolve(context.Background(), legacyTestMsg())
			if (answer == nil) != (wantAnswer == nil) || (answer != nil && answer.Rcode != wantAnswer.Rcode) || (err == nil) != (wantErr == nil) {
				t.Fatalf("Resolve: answer %v, err %v; want the bound send's result", answer, err)
			}
			assertSources(t, s.sources(), testTunnelIP)
		})
	}
}

// The real exchange path. A bind to an address the host does not have
// (TEST-NET-1) fails before sending, so the query goes out route-selected and
// is answered.
func Test_legacyResolver_RealBindToMissingAddressFallsBack(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		answer := new(dns.Msg)
		answer.SetReply(m)
		_ = w.WriteMsg(answer)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	uc := &UpstreamConfig{Name: "VPN DNS", Type: ResolverTypeLegacy, Endpoint: pc.LocalAddr().String(), Timeout: 2000}
	r := &legacyResolver{uc: uc, sourceFor: func(string) (net.IP, string) { return net.ParseIP("192.0.2.1"), "Ethernet 3" }}
	ctx, cancel := uc.Context(context.Background())
	defer cancel()
	answer, err := r.Resolve(ctx, legacyTestMsg())
	if err != nil || answer == nil || answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("Resolve: answer %v, err %v; want the route-selected answer", answer, err)
	}
}

// The real exchange path against a server that never answers, under an
// upstream timeout: the query reports the no-reply after one send.
func Test_legacyResolver_RealNoReplySendsOnce(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var received atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			received.Add(1)
		}
	}()

	uc := &UpstreamConfig{Name: "VPN DNS", Type: ResolverTypeLegacy, Endpoint: pc.LocalAddr().String(), Timeout: 300}
	r := &legacyResolver{uc: uc, sourceFor: func(string) (net.IP, string) { return net.ParseIP("127.0.0.1"), "Ethernet 3" }}
	ctx, cancel := uc.Context(context.Background())
	defer cancel()
	if answer, err := r.Resolve(ctx, legacyTestMsg()); answer != nil || err == nil {
		t.Fatalf("Resolve: answer %v, err %v; want the no-reply", answer, err)
	}
	time.Sleep(50 * time.Millisecond)
	if got := received.Load(); got != 1 {
		t.Fatalf("queries received: got %d, want 1", got)
	}
}
