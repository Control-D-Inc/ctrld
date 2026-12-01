package cli

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/net/netmon"
)

// The Windows lab's IPv6-only network (ctrld#761): a stable address and a
// temporary address in fd66:6:6::/64, Windows reporting the temporary one as a
// /128, a link-local address, and no IPv4 default route.
func v6OnlyLabState(extra ...netip.Prefix) *netmon.State {
	ips := []netip.Prefix{
		netip.MustParsePrefix("fd66:6:6:0:37fa:6c50:a911:d8f6/64"),
		netip.MustParsePrefix("fd66:6:6:0:69f3:9ab6:d56:1423/128"),
		netip.MustParsePrefix("fe80::5580:f160:e93b:ddae/64"),
	}
	return &netmon.State{HaveV6: true, InterfaceIPs: map[string][]netip.Prefix{"Ethernet": append(ips, extra...)}}
}

// TestDNS64RouteStateUnchangedOnSameNetworkAddressEvents covers the address
// events that Windows raises on the same IPv6-only network after synthesis is
// on: a new temporary address, and an APIPA address once DHCPv4 gives up. Each
// must keep the NAT64 prefix; a reset drops synthesis while discovery runs
// again, and the AAAA lookups answered in that window come back empty.
func TestDNS64RouteStateUnchangedOnSameNetworkAddressEvents(t *testing.T) {
	before := v6OnlyLabState()
	for name, after := range map[string]*netmon.State{
		"new temporary address": {HaveV6: true, InterfaceIPs: map[string][]netip.Prefix{"Ethernet": {
			netip.MustParsePrefix("fd66:6:6:0:37fa:6c50:a911:d8f6/64"),
			netip.MustParsePrefix("fd66:6:6:0:885c:61ae:fa42:54f4/128"),
			netip.MustParsePrefix("fe80::5580:f160:e93b:ddae/64"),
		}}},
		"APIPA address added": v6OnlyLabState(netip.MustParsePrefix("169.254.95.46/16")),
	} {
		t.Run(name, func(t *testing.T) {
			if dns64RouteStateChanged(&networkChangeDelta{Old: before, New: after}) {
				t.Fatal("an address event on the same IPv6-only network counted as a network change")
			}
			p := &prog{}
			p.dns64.prefix = netip.MustParsePrefix("64:ff9b::/96")
			p.dns64.active = true
			p.dns64.checkedAt = time.Now()
			p.handleDNS64NetworkChange(&networkChangeDelta{Old: before, New: after}, false)
			if !p.dns64.active || !p.dns64.prefix.IsValid() {
				t.Fatal("an address event on the same IPv6-only network dropped the NAT64 prefix")
			}
		})
	}
}

// TestDNS64RouteStateChangedOnNewSubnet keeps the other side: a different
// subnet, with or without a default-route interface, is a new network.
func TestDNS64RouteStateChangedOnNewSubnet(t *testing.T) {
	other := &netmon.State{HaveV6: true, InterfaceIPs: map[string][]netip.Prefix{"Ethernet": {
		netip.MustParsePrefix("2001:db8:7::10/64"),
		netip.MustParsePrefix("fe80::5580:f160:e93b:ddae/64"),
	}}}
	if !dns64RouteStateChanged(&networkChangeDelta{Old: v6OnlyLabState(), New: other}) {
		t.Fatal("a move to another IPv6 subnet did not count as a change")
	}
	withRoute := func(s *netmon.State) *netmon.State { c := *s; c.DefaultRouteInterface = "Ethernet"; return &c }
	if !dns64RouteStateChanged(&networkChangeDelta{Old: withRoute(v6OnlyLabState()), New: withRoute(other)}) {
		t.Fatal("a move to another IPv6 subnet on the default-route interface did not count as a change")
	}
	// A host route outside every listed subnet still identifies the network.
	lone := func(a string) *netmon.State {
		return &netmon.State{HaveV6: true, InterfaceIPs: map[string][]netip.Prefix{"wg0": {netip.MustParsePrefix(a)}}}
	}
	if !dns64RouteStateChanged(&networkChangeDelta{Old: lone("2001:db8:1::5/128"), New: lone("2001:db8:2::5/128")}) {
		t.Fatal("a change of a lone /128 address did not count as a change")
	}
}

// TestNAT64DiscoveryRetriesAfterFailedQuery covers the move to an IPv6-only
// network: the first discovery query goes to the previous network's resolver
// and fails, and the OS resolver learns the new nameservers a second later.
// Discovery must run again within dns64DiscoverRetryInterval, not wait out the
// 5-minute recheck.
func TestNAT64DiscoveryRetriesAfterFailedQuery(t *testing.T) {
	old := dns64NetworkClassFn
	dns64NetworkClassFn = func() (bool, bool, error) { return false, false, nil }
	t.Cleanup(func() { dns64NetworkClassFn = old })

	var calls atomic.Int32
	oldResolve := dns64DiscoverResolveFn
	dns64DiscoverResolveFn = func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("dial udp 192.168.77.1:53: i/o timeout")
		}
		r := new(dns.Msg)
		r.SetReply(msg)
		r.Answer = []dns.RR{&dns.AAAA{
			Hdr:  dns.RR_Header{Name: dns64WellKnownName, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: net.ParseIP("64:ff9b::c000:aa"),
		}}
		return r, nil
	}
	t.Cleanup(func() { dns64DiscoverResolveFn = oldResolve })

	p := &prog{}
	p.dns64Active() // starts the first discovery, which fails
	waitDNS64(t, func() bool {
		p.dns64.mu.Lock()
		defer p.dns64.mu.Unlock()
		return calls.Load() == 1 && !p.dns64.discovering
	})
	p.dns64.mu.Lock()
	wait := dns64RecheckInterval - time.Since(p.dns64.checkedAt)
	p.dns64.mu.Unlock()
	if wait > dns64DiscoverRetryInterval {
		t.Fatalf("next discovery after a failed query is %s away, want at most %s", wait, dns64DiscoverRetryInterval)
	}

	// Once the retry interval has passed, the next lookup discovers again.
	p.dns64.mu.Lock()
	p.dns64.checkedAt = time.Now().Add(-dns64RecheckInterval)
	p.dns64.mu.Unlock()
	p.dns64Active()
	waitDNS64(t, func() bool {
		p.dns64.mu.Lock()
		defer p.dns64.mu.Unlock()
		return p.dns64.active
	})
	if got := p.dns64.prefix; got != dns64WellKnownPrefix {
		t.Fatalf("prefix after retry = %s, want %s", got, dns64WellKnownPrefix)
	}
}

// TestNAT64DiscoveryRetryIgnoresOldNetwork: a failed query from a network that
// has since changed must not shorten the new network's schedule.
func TestNAT64DiscoveryRetryIgnoresOldNetwork(t *testing.T) {
	p := &prog{}
	p.dns64.generation = 2
	checked := time.Now()
	p.dns64.checkedAt = checked
	p.retryNAT64Discovery(1)
	if !p.dns64.checkedAt.Equal(checked) {
		t.Fatal("a failed discovery from an earlier network rescheduled the current one")
	}
}

func waitDNS64(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// #772: in Windows Standard mode the OS resolver can still hold the previous
// network's nameservers after the move. Discovery must not send ipv4only.arpa
// to them; it retries within dns64DiscoverRetryInterval instead, and goes out
// once a read has found the new network's nameservers.
func TestNAT64DiscoveryWaitsForFreshOSResolver(t *testing.T) {
	old, oldHold := dns64NetworkClassFn, staleOSResolverHoldFn
	dns64NetworkClassFn = func() (bool, bool, error) { return false, false, nil }
	staleOSResolverHoldFn = func() bool { return true }
	t.Cleanup(func() { dns64NetworkClassFn, staleOSResolverHoldFn = old, oldHold })

	var calls atomic.Int32
	oldResolve := dns64DiscoverResolveFn
	dns64DiscoverResolveFn = func(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
		calls.Add(1)
		r := new(dns.Msg)
		r.SetReply(msg)
		r.Answer = []dns.RR{&dns.AAAA{
			Hdr:  dns.RR_Header{Name: dns64WellKnownName, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: net.ParseIP("64:ff9b::c000:aa"),
		}}
		return r, nil
	}
	t.Cleanup(func() { dns64DiscoverResolveFn = oldResolve })

	p := &prog{}
	p.markOSResolverStale()
	p.dns64Active()
	waitDNS64(t, func() bool {
		p.dns64.mu.Lock()
		defer p.dns64.mu.Unlock()
		return !p.dns64.discovering
	})
	if n := calls.Load(); n != 0 {
		t.Fatalf("discovery sent %d queries to the stale OS resolver", n)
	}
	p.dns64.mu.Lock()
	wait := dns64RecheckInterval - time.Since(p.dns64.checkedAt)
	p.dns64.mu.Unlock()
	if wait > dns64DiscoverRetryInterval {
		t.Fatalf("next discovery is %s away, want at most %s", wait, dns64DiscoverRetryInterval)
	}

	p.noteOSResolverRead([]string{"fd66:6:6::1"})
	p.dns64.mu.Lock()
	p.dns64.checkedAt = time.Now().Add(-dns64RecheckInterval)
	p.dns64.mu.Unlock()
	p.dns64Active()
	waitDNS64(t, func() bool {
		p.dns64.mu.Lock()
		defer p.dns64.mu.Unlock()
		return p.dns64.active
	})
	if calls.Load() != 1 {
		t.Fatalf("discovery queries after the fresh read = %d, want 1", calls.Load())
	}
}
