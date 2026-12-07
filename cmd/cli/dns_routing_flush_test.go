package cli

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// flushRecorder replaces the OS cache flush, and runs the flusher's timers
// synchronously on a clock the test moves.
type flushRecorder struct {
	mu      sync.Mutex
	flushes int
	now     time.Time
	pending []func()
}

func (r *flushRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.flushes
}

// advance moves the clock by d and runs the timers that are due. Timers here
// are only ever the one trailing flush.
func (r *flushRecorder) advance(d time.Duration) {
	r.mu.Lock()
	r.now = r.now.Add(d)
	due := r.pending
	r.pending = nil
	r.mu.Unlock()
	for _, fn := range due {
		fn()
	}
}

// useFlushRecorder installs a recorder for p: OS flushes are counted, a flush
// with no delay runs at once, and a delayed one waits for advance.
func useFlushRecorder(t *testing.T, p *prog) *flushRecorder {
	t.Helper()
	r := &flushRecorder{now: time.Unix(1_800_000_000, 0)}
	prev := dnsRoutingFlushOSCacheFn
	dnsRoutingFlushOSCacheFn = func() {
		r.mu.Lock()
		r.flushes++
		r.mu.Unlock()
	}
	t.Cleanup(func() { dnsRoutingFlushOSCacheFn = prev })
	p.dnsRoutingFlush = &dnsRoutingFlusher{
		interval: dnsRoutingFlushInterval,
		flush:    p.flushDNSCachesAfterRoutingChange,
		now: func() time.Time {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.now
		},
		after: func(d time.Duration, fn func()) {
			if d == 0 {
				fn()
				return
			}
			r.mu.Lock()
			r.pending = append(r.pending, fn)
			r.mu.Unlock()
		},
	}
	return r
}

// routingFlushProg returns a prog whose VPN DNS manager is wired as in
// production (onRoutesChanged), with discovery returning *snapshot.
func routingFlushProg(t *testing.T, snapshot *[]ctrld.VPNDNSConfig) (*prog, *flushRecorder) {
	t.Helper()
	p := &prog{cfg: &ctrld.Config{}}
	return p, wireRoutingFlush(t, p, snapshot)
}

// #787: the VPN's tunnel came back, discovery found no VPN DNS yet, and the
// lookups in that gap got Control D's NXDOMAIN. When the delayed re-check then
// finds the VPN's DNS, the caches are flushed, so the NXDOMAIN does not
// outlive the gap. Refreshes that find the same routes do not flush.
func TestVPNDNSRoutesAppearingFlushesDNSCaches(t *testing.T) {
	var snapshot []ctrld.VPNDNSConfig
	p, r := routingFlushProg(t, &snapshot)

	p.vpnDNS.Refresh(true) // tunnel address back, VPN DNS not yet published
	if got := r.count(); got != 0 {
		t.Fatalf("refresh with no VPN DNS before or after: %d flushes, want 0", got)
	}
	snapshot = []ctrld.VPNDNSConfig{{InterfaceName: "utun5", Domains: []string{"tailnet.ts.net"}, Servers: []string{"100.100.100.100"}}}
	p.vpnDNS.Refresh(true) // delayed re-check: VPN DNS published
	if got := r.count(); got != 1 {
		t.Fatalf("VPN DNS route appeared: %d flushes, want 1", got)
	}
	for i := 0; i < 50; i++ { // the field log has a VPN DNS refresh every 2-5 s
		r.advance(3 * time.Second)
		p.vpnDNS.Refresh(true)
	}
	if got := r.count(); got != 1 {
		t.Fatalf("50 refreshes with unchanged routes: %d flushes, want still 1", got)
	}
	// The same servers listed in another order are the same routing.
	snapshot = []ctrld.VPNDNSConfig{{InterfaceName: "utun5", Domains: []string{"tailnet.ts.net"}, Servers: []string{"100.100.100.100"}},
		{InterfaceName: "utun6", Servers: []string{"10.0.0.2", "10.0.0.1"}}}
	p.vpnDNS.Refresh(true)
	snapshot[1].Servers = []string{"10.0.0.1", "10.0.0.2"}
	r.advance(dnsRoutingFlushInterval)
	p.vpnDNS.Refresh(true)
	if got := r.count(); got != 2 {
		t.Fatalf("domainless server added then reordered: %d flushes, want 2", got)
	}
}

// The route-only refresh after a VPN settles is wired the same way, and a VPN
// going away (its routes removed) flushes too: the names it served now go to
// Control D, and an answer the VPN gave must not be served from a cache.
func TestVPNDNSRoutesRemovedFlushesDNSCaches(t *testing.T) {
	snapshot := []ctrld.VPNDNSConfig{{InterfaceName: "utun4", Domains: []string{"corp.example"}, Servers: []string{"10.20.0.2"}}}
	p, r := routingFlushProg(t, &snapshot)
	p.vpnDNS.RefreshRoutesOnly()
	if got := r.count(); got != 1 {
		t.Fatalf("route added (route-only refresh): %d flushes, want 1", got)
	}
	snapshot = nil
	r.advance(dnsRoutingFlushInterval)
	p.vpnDNS.RefreshRoutesOnly()
	if got := r.count(); got != 2 {
		t.Fatalf("route removed: %d flushes, want 2", got)
	}
}

// A flapping VPN changes its routes many times a second. The flush runs at
// once for the first change, then at most once per interval, and the changes
// inside the interval get one trailing flush, so the final routing is always
// flushed.
func TestDNSRoutingFlushIsRateLimited(t *testing.T) {
	var snapshot []ctrld.VPNDNSConfig
	p, r := routingFlushProg(t, &snapshot)
	for i := 0; i < 20; i++ {
		if i%2 == 0 {
			snapshot = []ctrld.VPNDNSConfig{{InterfaceName: "utun5", Domains: []string{"flap.example"}, Servers: []string{"10.9.0.1"}}}
		} else {
			snapshot = nil
		}
		p.vpnDNS.Refresh(false)
	}
	if got := r.count(); got != 1 {
		t.Fatalf("20 route changes inside one interval: %d flushes, want 1 now", got)
	}
	r.advance(dnsRoutingFlushInterval)
	if got := r.count(); got != 2 {
		t.Fatalf("after the interval: %d flushes, want 1 trailing flush", got)
	}
	r.advance(dnsRoutingFlushInterval)
	if got := r.count(); got != 2 {
		t.Fatalf("no change since: %d flushes, want no more", got)
	}
}

// #786 family: an Internal Domain resolver that was down and answers again
// (background re-check, a lookup, or a reset on a new network) changes who
// answers its names, so the caches are flushed. Another upstream coming back
// does not flush on its own; its recovery does (completeUpstreamRecovery).
func TestInternalDomainResolverUpFlushesDNSCaches(t *testing.T) {
	cfg := internalDomainsTestConfig()
	p := newInternalDomainsProg(t, cfg)
	r := useFlushRecorder(t, p)
	p.um.onUp = p.upstreamMarkedUp

	internal := upstreamPrefix + internalDomainUpstreamPrefix + "0"
	p.um.mu.Lock()
	p.um.markDown(internal, maxFailureRequest, "timer")
	p.um.markDown(upstreamPrefix+"0", maxFailureRequest, "timer")
	p.um.mu.Unlock()

	p.um.noteSuccess(upstreamPrefix + "0")
	if got := r.count(); got != 0 {
		t.Fatalf("ordinary upstream up: %d flushes, want 0", got)
	}
	p.um.noteSuccess(internal)
	if got := r.count(); got != 1 {
		t.Fatalf("Internal Domain resolver up: %d flushes, want 1", got)
	}
	p.um.noteSuccess(internal) // already up
	if got := r.count(); got != 1 {
		t.Fatalf("answer from a resolver that is up: %d flushes, want still 1", got)
	}
	p.um.mu.Lock()
	p.um.markDown(internal, maxFailureRequest, "timer")
	p.um.mu.Unlock()
	p.um.retire() // a reload closes the outage without changing routing
	r.advance(dnsRoutingFlushInterval)
	if got := r.count(); got != 1 {
		t.Fatalf("reload: %d flushes, want still 1", got)
	}
}

// ctrld's own response cache is purged by the flush, so with cache_enable on
// an answer cached before the routing change is asked again, not served.
func TestDNSRoutingFlushPurgesResponseCache(t *testing.T) {
	upstream := startAnswerFixture(t, dns.RcodeSuccess, true)
	var snapshot []ctrld.VPNDNSConfig
	p, ask := vpnRouteOutageProg(t, upstream.addr, blackholeUDPAddr(t), false)
	wireRoutingFlush(t, p, &snapshot)
	cache, err := dnscache.NewLRUCache(16)
	if err != nil {
		t.Fatal(err)
	}
	p.cache = cache
	p.cfg.Service.CacheEnable = true

	if res := ask("host.example.net.", dns.TypeA); res == nil || res.answer == nil || res.cached {
		t.Fatalf("first lookup = %+v, want an answer from the upstream", res)
	}
	if res := ask("host.example.net.", dns.TypeA); res == nil || !res.cached {
		t.Fatalf("second lookup = %+v, want a cache hit before the routing change", res)
	}
	snapshot = []ctrld.VPNDNSConfig{{InterfaceName: "utun5", Domains: []string{"example.org"}, Servers: []string{"10.9.0.1"}}}
	p.vpnDNS.Refresh(true)
	if res := ask("host.example.net.", dns.TypeA); res == nil || res.cached {
		t.Fatalf("lookup after the routing change = %+v, want it asked again", res)
	}
	if got := len(upstream.questions()); got != 2 {
		t.Fatalf("upstream asked %d times, want 2", got)
	}
}

// wireRoutingFlush gives p a flush recorder and a VPN DNS manager wired as in
// production, whose discovery returns *snapshot.
func wireRoutingFlush(t *testing.T, p *prog, snapshot *[]ctrld.VPNDNSConfig) *flushRecorder {
	t.Helper()
	r := useFlushRecorder(t, p)
	m := newVPNDNSManager(nil)
	m.discoverVPNDNS = func(context.Context) []ctrld.VPNDNSConfig { return *snapshot }
	m.discoverTailscaleRoutes = nil
	m.publishSources = nil
	m.onRoutesChanged = func() { p.dnsRoutingChanged(dnsRoutingVPNRoutes) }
	p.vpnDNS = m
	return r
}

// While an Intercept-mode recovery runs, every name goes to the network's DNS
// (the recovery bypass). When it completes, the configured upstreams answer
// again, so the caches are flushed: an answer the network's DNS gave during
// the outage must not outlive it. A recovery that does not complete does not
// flush.
func TestInterceptRecoveryCompletionFlushesDNSCaches(t *testing.T) {
	h := newRecoveryEventHarness(t)
	r := useFlushRecorder(t, h.prog)

	h.prog.handleRecovery(RecoveryReasonNetworkChange)
	if got := r.count(); got != 1 {
		t.Fatalf("completed recovery: %d flushes, want 1", got)
	}

	waitForUpstreamRecoveryFn = func(*prog, context.Context, map[string]*ctrld.UpstreamConfig, *recoveryDiagnostic) (string, error) {
		return "", context.Canceled
	}
	r.advance(dnsRoutingFlushInterval)
	h.prog.handleRecovery(RecoveryReasonNetworkChange)
	r.advance(dnsRoutingFlushInterval)
	if got := r.count(); got != 1 {
		t.Fatalf("canceled recovery: %d flushes, want still 1", got)
	}
}
