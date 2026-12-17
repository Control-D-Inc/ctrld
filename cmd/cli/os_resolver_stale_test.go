package cli

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/net/netmon"

	"github.com/Control-D-Inc/ctrld"
)

// A network change marks the OS resolver stale and reads the new network's
// nameservers before the re-bootstrap and the route lookup that follows it, so
// no query after the change meets the previous network's nameservers
// unmarked (#628).
func TestNetworkChangeReadsOSResolverBeforeReBootstrap(t *testing.T) {
	h := newNetworkEventsHarness(t, "en0", "en7")
	var events []string
	networkChangeReadOSResolverFn = func(*prog) { events = append(events, "read") }
	networkChangeDefaultRouteIPFn = func() string {
		events = append(events, "route")
		return ""
	}
	before := orderTestState("", "", map[string][]string{"en0": nil}, map[string]bool{"en0": true})
	before.HaveV4 = false
	after := orderTestState("en7", "", map[string][]string{"en0": nil, "en7": {"192.0.2.30/24"}}, map[string]bool{"en0": true})

	h.handle(before, after, false)

	if want := []string{"read", "route"}; !slices.Equal(events, want) {
		t.Fatalf("events = %v, want %v", events, want)
	}
}

// The read at a network change does not wait for the system to publish the
// nameservers, and keeps the OS resolver stale when it finds none.
func TestReadOSResolverOnNetworkChange(t *testing.T) {
	for _, tc := range []struct {
		name      string
		found     []string
		wantStale bool
	}{
		{"none yet", nil, true},
		{"found", []string{"[fd66:6:6::1]:53"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureDebugMainLog(t)
			oldQuick, oldFull := initializeOsResolverQuick, initializeOsResolver
			t.Cleanup(func() { initializeOsResolverQuick, initializeOsResolver = oldQuick, oldFull })
			var reasons []string
			initializeOsResolverQuick = func(reason string) []string {
				reasons = append(reasons, reason)
				return tc.found
			}
			initializeOsResolver = func(bool, string) []string {
				t.Fatal("the network-change read used the full read")
				return nil
			}
			p := &prog{}

			p.readOSResolverOnNetworkChange()

			if want := []string{osResolverReasonNetworkChange}; !slices.Equal(reasons, want) {
				t.Fatalf("reads = %v, want %v", reasons, want)
			}
			if got := p.osResolverStale(); got != tc.wantStale {
				t.Fatalf("stale = %v, want %v", got, tc.wantStale)
			}
		})
	}
}

// The stale mark ends by itself, so a network whose nameservers are never read
// does not hold the lookup for good.
func TestOSResolverStaleExpires(t *testing.T) {
	now := time.Date(2026, 10, 14, 9, 0, 0, 0, time.UTC)
	oldNow := networkEventsNowFn
	t.Cleanup(func() { networkEventsNowFn = oldNow })
	networkEventsNowFn = func() time.Time { return now }
	p := &prog{}
	p.markOSResolverStale()
	now = now.Add(osResolverStaleHold - time.Second)
	if !p.osResolverStale() {
		t.Fatal("not stale within the hold")
	}
	now = now.Add(time.Second)
	if p.osResolverStale() {
		t.Fatal("still stale after the hold")
	}
}

// staleTestResolver fails every upstream, and answers through the OS resolver
// only when osAnswers is set.
type staleTestResolver struct {
	os        bool
	osAnswers bool
}

func (r staleTestResolver) Resolve(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	if !r.os || !r.osAnswers {
		return nil, errors.New("network is unreachable")
	}
	answer := new(dns.Msg)
	answer.SetReply(msg)
	return answer, nil
}

// While the OS resolver holds nameservers read before the network change, a
// failed ipv4only.arpa AAAA lookup gets no answer, so the host retries it
// instead of ending its NAT64 prefix discovery on a SERVFAIL from the previous
// network's nameservers (#628). Every other failure still gets SERVFAIL.
func TestStaleOSResolverHoldsNAT64Discovery(t *testing.T) {
	for _, tc := range []struct {
		name      string
		qname     string
		qtype     uint16
		stale     bool
		osAnswers bool
		wantDrop  bool
		wantRcode int
	}{
		{"stale discovery", "ipv4only.arpa.", dns.TypeAAAA, true, false, true, 0},
		{"stale discovery, any case", "IPv4Only.Arpa.", dns.TypeAAAA, true, false, true, 0},
		{"fresh discovery", "ipv4only.arpa.", dns.TypeAAAA, false, false, false, dns.RcodeServerFailure},
		{"stale A lookup", "ipv4only.arpa.", dns.TypeA, true, false, false, dns.RcodeServerFailure},
		{"stale other name", "example.com.", dns.TypeAAAA, true, false, false, dns.RcodeServerFailure},
		{"stale discovery answered", "ipv4only.arpa.", dns.TypeAAAA, true, true, false, dns.RcodeSuccess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureDebugMainLog(t)
			leak := true
			cfg := &ctrld.Config{Upstream: map[string]*ctrld.UpstreamConfig{
				"0": {Name: "control d", Type: ctrld.ResolverTypeDOH, Endpoint: "https://192.0.2.1/dns-query", Timeout: 100},
			}}
			cfg.Service.LeakOnUpstreamFailure = &leak
			p := &prog{cfg: cfg, um: newUpstreamMonitor(cfg)}
			p.um.after = func(time.Duration, func()) {}
			p.lanLoopGuard = newLoopGuard()
			p.ptrLoopGuard = newLoopGuard()
			t.Cleanup(func() { p.querySampler.closeExpired(time.Now().Add(querySampleWindow)) })
			oldResolver, oldRecovery := newResolverFn, queryRecoveryFn
			t.Cleanup(func() { newResolverFn, queryRecoveryFn = oldResolver, oldRecovery })
			newResolverFn = func(uc *ctrld.UpstreamConfig) (ctrld.Resolver, error) {
				return staleTestResolver{os: uc.Name == osUpstreamConfig.Name, osAnswers: tc.osAnswers}, nil
			}
			queryRecoveryFn = func(*prog, RecoveryReason) {}
			// The network's nameservers are known; they fail to answer.
			stubNetworkNameservers(t, true)
			if tc.stale {
				p.markOSResolverStale()
			}
			msg := new(dns.Msg)
			msg.SetQuestion(tc.qname, tc.qtype)

			res := p.proxy(context.Background(), &proxyRequest{msg: msg, ufr: &upstreamForResult{
				upstreams: []string{upstreamPrefix + "0"}, srcAddr: "127.0.0.1:5353",
			}})

			if res.drop != tc.wantDrop {
				t.Fatalf("drop = %v, want %v", res.drop, tc.wantDrop)
			}
			if tc.wantDrop {
				if res.answer != nil {
					t.Fatalf("dropped query has an answer: %v", res.answer)
				}
				return
			}
			if res.answer == nil || res.answer.Rcode != tc.wantRcode {
				t.Fatalf("answer = %v, want rcode %s", res.answer, dns.RcodeToString[tc.wantRcode])
			}
		})
	}
}

// #772: in Windows Standard mode the adapter DNS stays ctrld's through a
// network change, so the OS resolver keeps the previous network's nameservers
// until a read finds the new ones. A LAN name such as wpad.lan went to them in
// plaintext on the new network. While they are stale, no query reaches them;
// once a read finds the new ones, queries go out again.
func TestStaleOSResolverSendsNothingToPreviousNetwork(t *testing.T) {
	for _, tc := range []struct {
		name     string
		hold     bool
		stale    bool
		wantSent bool
	}{
		{"Windows Standard, stale", true, true, false},
		{"Windows Standard, fresh", true, false, true},
		{"other platforms or intercept, stale", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureDebugMainLog(t)
			cfg := &ctrld.Config{Upstream: map[string]*ctrld.UpstreamConfig{
				"0": {Name: "control d", Type: ctrld.ResolverTypeDOH, Endpoint: "https://192.0.2.1/dns-query", Timeout: 100},
			}}
			p := &prog{cfg: cfg, um: newUpstreamMonitor(cfg)}
			p.um.after = func(time.Duration, func()) {}
			p.lanLoopGuard = newLoopGuard()
			p.ptrLoopGuard = newLoopGuard()
			t.Cleanup(func() { p.querySampler.closeExpired(time.Now().Add(querySampleWindow)) })
			oldResolver, oldRecovery, oldHold := newResolverFn, queryRecoveryFn, staleOSResolverHoldFn
			t.Cleanup(func() { newResolverFn, queryRecoveryFn, staleOSResolverHoldFn = oldResolver, oldRecovery, oldHold })
			staleOSResolverHoldFn = func() bool { return tc.hold }
			sent := 0
			newResolverFn = func(uc *ctrld.UpstreamConfig) (ctrld.Resolver, error) {
				if uc.Name == osUpstreamConfig.Name {
					sent++
				}
				return staleTestResolver{os: uc.Name == osUpstreamConfig.Name, osAnswers: true}, nil
			}
			queryRecoveryFn = func(*prog, RecoveryReason) {}
			if tc.stale {
				p.markOSResolverStale()
			}
			msg := new(dns.Msg)
			msg.SetQuestion("wpad.lan.", dns.TypeA)

			res := p.proxy(context.Background(), &proxyRequest{msg: msg, ufr: &upstreamForResult{
				upstreams: []string{upstreamOS}, srcAddr: "127.0.0.1:5353",
			}})

			if got := sent > 0; got != tc.wantSent {
				t.Fatalf("OS resolver queries sent = %d, want sent = %v", sent, tc.wantSent)
			}
			if !tc.wantSent && (res.answer == nil || res.answer.Rcode != dns.RcodeServerFailure) {
				t.Fatalf("answer = %v, want SERVFAIL", res.answer)
			}
			if !tc.wantSent && p.upstreamMonitorNow().isDown(upstreamOS) {
				t.Fatal("a held query counted as an OS resolver failure")
			}
		})
	}
}

// The link going down is an ignored network change, and the change that
// brings the new network can come many seconds later. In the lab wpad.lan
// went to the previous network's resolver in that gap, so losing an address
// family already marks the OS resolver stale.
func TestMarkOSResolverStaleOnLoss(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	oldNow, oldHold := networkEventsNowFn, staleOSResolverHoldFn
	t.Cleanup(func() { networkEventsNowFn, staleOSResolverHoldFn = oldNow, oldHold })
	networkEventsNowFn = func() time.Time { return now }
	for _, tc := range []struct {
		name              string
		hold              bool
		v4Before, v4After bool
		v6Before, v6After bool
		wantStale         bool
	}{
		{"IPv4 lost", true, true, false, false, false, true},
		{"IPv6 lost", true, false, false, true, false, true},
		{"IPv4 gained", true, false, true, false, false, false},
		{"nothing lost", true, true, true, true, true, false},
		{"IPv4 lost, no hold", false, true, false, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			staleOSResolverHoldFn = func() bool { return tc.hold }
			p := &prog{}
			p.markOSResolverStaleOnLoss(&networkChangeDelta{
				Old: &netmon.State{HaveV4: tc.v4Before, HaveV6: tc.v6Before},
				New: &netmon.State{HaveV4: tc.v4After, HaveV6: tc.v6After},
			})
			if got := p.osResolverStale(); got != tc.wantStale {
				t.Fatalf("stale = %v, want %v", got, tc.wantStale)
			}
		})
	}
}

// The lab's sequence (#772): the home link goes down while it still holds its
// IPv4 address, which handleNetworkChange ignores. That ignored change must
// already mark the OS resolver stale.
func TestIgnoredLinkDownMarksOSResolverStale(t *testing.T) {
	h := newNetworkEventsHarness(t, "Ethernet")
	dnsIntercept = false // restored by the harness
	oldHold := staleOSResolverHoldFn
	t.Cleanup(func() { staleOSResolverHoldFn = oldHold })
	staleOSResolverHoldFn = func() bool { return true }
	before := orderTestState("Ethernet", "", map[string][]string{"Ethernet": {"192.168.77.125/24"}}, nil)
	after := orderTestState("Ethernet", "", map[string][]string{"Ethernet": {"192.168.77.125/24"}}, map[string]bool{"Ethernet": true})
	after.HaveV4 = false

	h.handle(before, after, false)

	if h.reconciled != 0 {
		t.Fatalf("the link-down change was accepted (%d reconciles), want it ignored", h.reconciled)
	}
	if !h.prog.osResolverStale() {
		t.Fatal("the OS resolver is not stale after the link went down")
	}
}
