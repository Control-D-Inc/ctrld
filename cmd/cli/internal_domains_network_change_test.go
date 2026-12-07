package cli

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/net/netmon"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/controld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// startPublicZoneFixture answers like public DNS for a name below a public
// zone that has no such record: NOERROR, no answer, and the public zone's SOA
// in the authority section, TTL 900 and MINIMUM 86400. It also answers
// public.corp.example with a public address, TTL 300, the way a split-horizon
// name looks from outside the organization.
func startPublicZoneFixture(t *testing.T) *dnsFixture {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &dnsFixture{addr: pc.LocalAddr().String()}
	started := make(chan struct{})
	server := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, msg *dns.Msg) {
			f.mu.Lock()
			if len(msg.Question) > 0 {
				f.qs = append(f.qs, msg.Question[0].Name)
			}
			f.mu.Unlock()
			reply := new(dns.Msg)
			reply.SetReply(msg)
			if len(msg.Question) > 0 && msg.Question[0].Name == "public.corp.example." {
				rr, _ := dns.NewRR("public.corp.example. 300 IN A 203.0.113.10")
				reply.Answer = append(reply.Answer, rr)
			} else {
				soa, _ := dns.NewRR("corp.example. 900 IN SOA ns.corp.example. hostmaster.corp.example. 1 7200 900 1209600 86400")
				reply.Ns = append(reply.Ns, soa)
			}
			_ = w.WriteMsg(reply)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("DNS fixture did not start")
	}
	t.Cleanup(func() { _ = server.Shutdown() })
	return f
}

// askInternalDomain sends one A query for name through proxy().
func askInternalDomain(t *testing.T, p *prog, cfg *ctrld.Config, name string) *proxyResponse {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "192.168.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), ctrld.ReqIdCtxKey{}, requestID())
	ufr := p.upstreamFor(ctx, "0", cfg.Listener["0"], addr, "", name)
	return p.proxy(ctx, &proxyRequest{msg: newDnsMsgWithHostname(dns.Fqdn(name), dns.TypeA), ufr: ufr})
}

// markInternalDomainResolverDown marks upstream.internal_0 down, the state it
// is in after the VPN was off, or on a VPN that does not route to it.
func markInternalDomainResolverDown(p *prog) string {
	const upstream = upstreamPrefix + internalDomainUpstreamPrefix + "0"
	p.um.mu.Lock()
	p.um.markDown(upstream, maxFailureRequest, "timer")
	p.um.mu.Unlock()
	return upstream
}

// The field case that followed #708 and #739. The organization's Internal
// Domain sits below its public zone, so public DNS, and a home router
// forwarding to it, answers a VPN-only name with an empty NOERROR and the
// public zone's SOA (TTL 900), not NXDOMAIN. That answer is final in the
// network fallback and is served as a success, so the cap of #739, which
// covered only negative rcodes, never ran and macOS cached "no address" for
// 15 minutes. Every answer from the network fallback must have a short life.
func TestInternalDomainsFallbackEmptyNOERRORHasShortLifetime(t *testing.T) {
	network := startPublicZoneFixture(t)
	useOSResolverFixture(t, network)

	cfg := internalDomainsTestConfig()
	applyInternalDomains(cfg, []controld.SplitDNS{{Domain: "corp.example", Mode: controld.SplitDNSModeResolvers, Resolvers: []string{blackholeUDPAddr(t)}}})
	p := newInternalDomainsProg(t, cfg)
	captureInternalDomainProbes(p)
	markInternalDomainResolverDown(p)

	res := askInternalDomain(t, p, cfg, "vpn-only.corp.example")
	if res == nil || res.answer == nil || res.answer.Rcode != dns.RcodeSuccess || len(res.answer.Answer) != 0 {
		t.Fatalf("answer = %v, want the network's empty NOERROR", res)
	}
	if got := len(network.questions()); got != 1 {
		t.Fatalf("network resolver asked %d times, want the fallback once", got)
	}
	if got := negativeLifetime(t, res.answer); got > internalDomainNetworkTTL {
		t.Errorf("negative lifetime = %ds, want at most %ds so the host asks again soon", got, internalDomainNetworkTTL)
	}
}

// A split-horizon name gets its public address from the network fallback.
// That address also stands in for the organization's answer only while the
// resolver is out of reach, so its TTL is capped the same way.
func TestInternalDomainsFallbackAddressHasShortLifetime(t *testing.T) {
	useOSResolverFixture(t, startPublicZoneFixture(t))

	cfg := internalDomainsTestConfig()
	applyInternalDomains(cfg, []controld.SplitDNS{{Domain: "corp.example", Mode: controld.SplitDNSModeResolvers, Resolvers: []string{blackholeUDPAddr(t)}}})
	p := newInternalDomainsProg(t, cfg)
	captureInternalDomainProbes(p)
	markInternalDomainResolverDown(p)

	res := askInternalDomain(t, p, cfg, "public.corp.example")
	if res == nil || res.answer == nil || res.answer.Rcode != dns.RcodeSuccess || len(res.answer.Answer) != 1 {
		t.Fatalf("answer = %v, want the network's public address", res)
	}
	if got := res.answer.Answer[0].Header().Ttl; got > internalDomainNetworkTTL {
		t.Errorf("answer TTL = %ds, want at most %ds", got, internalDomainNetworkTTL)
	}
}

// ctrld's own cache must not keep the network fallback's answer either. It is
// stored under the organization resolver's cache key, and the cache is read
// before any resolver is asked, so a cached copy would be served for its whole
// TTL after the resolver is reachable again.
func TestInternalDomainsFallbackAnswerIsNotCached(t *testing.T) {
	network := startPublicZoneFixture(t)
	useOSResolverFixture(t, network)
	internal := startRcodeDNSFixture(t, dns.RcodeSuccess, false)

	cfg := internalDomainsTestConfig()
	cfg.Service.CacheEnable = true
	applyInternalDomains(cfg, []controld.SplitDNS{{Domain: "corp.example", Mode: controld.SplitDNSModeResolvers, Resolvers: []string{internal.addr}}})
	p := newInternalDomainsProg(t, cfg)
	cache, err := dnscache.NewLRUCache(16)
	if err != nil {
		t.Fatal(err)
	}
	p.cache = cache
	captureInternalDomainProbes(p)
	markInternalDomainResolverDown(p)

	if res := askInternalDomain(t, p, cfg, "public.corp.example"); res == nil || res.answer == nil || len(res.answer.Answer) != 1 {
		t.Fatalf("answer = %v, want the network's public address", res)
	}

	// The endpoint is back where the resolver is reachable.
	p.resetDownInternalDomainFallbackUpstreams(internalDomainResetInterface)
	res := askInternalDomain(t, p, cfg, "public.corp.example")
	if res == nil || res.answer == nil || len(res.answer.Answer) != 1 {
		t.Fatalf("answer = %v, want the organization resolver's address", res)
	}
	if a, ok := res.answer.Answer[0].(*dns.A); !ok || a.A.String() != "10.9.9.9" {
		t.Errorf("answer = %v, want the organization resolver's 10.9.9.9, not the cached network answer", res.answer.Answer[0])
	}
	if got := internal.questions(); len(got) != 1 {
		t.Errorf("organization resolver questions = %v, want the second lookup", got)
	}
}

// internalDomainNetworkHarness is the network callback harness with a prog
// that also serves Internal Domain queries.
func internalDomainNetworkHarness(t *testing.T, resolver string) (*networkEventsHarness, *ctrld.Config) {
	t.Helper()
	h := newNetworkEventsHarness(t, "en0")
	cfg := internalDomainsTestConfig()
	applyInternalDomains(cfg, []controld.SplitDNS{{Domain: "corp.example", Mode: controld.SplitDNSModeResolvers, Resolvers: []string{resolver}}})
	h.prog.cfg = cfg
	h.prog.um = newUpstreamMonitor(cfg)
	h.prog.lanLoopGuard = newLoopGuard()
	h.prog.ptrLoopGuard = newLoopGuard()
	captureInternalDomainProbes(h.prog)
	return h, cfg
}

// tunnelTestState is the home network on en0, with a VPN tunnel holding the
// given addresses when it has any.
func tunnelTestState(tunnelIPs ...string) *netmon.State {
	extra := map[string][]string{}
	if tunnelIPs != nil {
		extra["utun4"] = tunnelIPs
	}
	return orderTestState("en0", "192.168.1.203/24", extra, nil)
}

// The field sequence. The resolver went down on a VPN profile that does not
// route to it. The user switches to the VPN that does: the tunnel interface
// appears at 17:11:52, the first lookup arrives at 17:11:54, and the VPN
// settle, which #708 relied on, runs at 17:12:00. The tunnel is not a valid
// interface, so the change is ignored, and before the fix nothing marked the
// resolver up until the settle. The first lookup on the new tunnel must ask
// the organization resolver.
func TestInternalDomainsResolverAskedRightAfterATunnelAppears(t *testing.T) {
	internal := startRcodeDNSFixture(t, dns.RcodeSuccess, false)
	network := startPublicZoneFixture(t)
	useOSResolverFixture(t, network)
	h, cfg := internalDomainNetworkHarness(t, internal.addr)
	upstream := markInternalDomainResolverDown(h.prog)

	h.handle(tunnelTestState(), tunnelTestState("172.27.236.137/21"), false)

	if h.prog.um.isDown(upstream) {
		t.Fatal("the resolver is still down after a VPN tunnel appeared")
	}
	res := askInternalDomain(t, h.prog, cfg, "backoffice.corp.example")
	if res == nil || res.answer == nil || res.answer.Rcode != dns.RcodeSuccess || len(res.answer.Answer) != 1 {
		t.Fatalf("answer = %v, want the organization resolver's address", res)
	}
	if got := internal.questions(); len(got) != 1 {
		t.Errorf("organization resolver questions = %v, want the lookup", got)
	}
	if got := network.questions(); len(got) != 0 {
		t.Errorf("network asked %v although the organization resolver answered", got)
	}
}

// Only a change that can reach a new resolver ends the down marks. A tunnel
// going away, an interface with only a link-local address (macOS keeps idle
// system tunnels like that) and AirDrop churn do not, so an endpoint off the
// organization network keeps its shortcut through every other network event.
func TestInternalDomainsResolverStaysDownWithoutNewReach(t *testing.T) {
	h, _ := internalDomainNetworkHarness(t, "10.20.0.2:53")
	upstream := markInternalDomainResolverDown(h.prog)

	for _, tc := range []struct {
		name          string
		before, after *netmon.State
	}{
		{"tunnel removed", tunnelTestState("172.27.236.137/21"), tunnelTestState()},
		{"link-local tunnel", tunnelTestState(), tunnelTestState("fe80::a884:3abc:2dba:9a1e/64")},
		{"AirDrop", tunnelTestState(), func() *netmon.State {
			s := tunnelTestState()
			s.Interface["awdl0"] = netmon.Interface{Interface: &net.Interface{Name: "awdl0", Flags: net.FlagUp}}
			s.InterfaceIPs["awdl0"] = []netip.Prefix{netip.MustParsePrefix("fe80::6081:deff:fec6:d1ca/64")}
			return s
		}()},
	} {
		h.handle(tc.before, tc.after, false)
		if !h.prog.um.isDown(upstream) {
			t.Fatalf("%s: the resolver was marked up, want it still skipped", tc.name)
		}
	}
}

// A wake can land on another network, or with the VPN already reconnected.
func TestInternalDomainsResolverMarkedUpOnWake(t *testing.T) {
	cfg := internalDomainsTestConfig()
	applyInternalDomains(cfg, []controld.SplitDNS{{Domain: "corp.example", Mode: controld.SplitDNSModeResolvers, Resolvers: []string{"10.20.0.2"}}})
	p := newInternalDomainsProg(t, cfg)
	upstream := markInternalDomainResolverDown(p)
	clock := time.Date(2026, 11, 24, 17, 11, 52, 0, time.UTC)
	hostWokeTestClock(t, &clock)
	hostWokeTestHold(p)

	p.noteHostWoke("netmon", 0, hostWokeTestState())

	if p.um.isDown(upstream) {
		t.Fatal("the resolver is still down after the host woke")
	}
}
