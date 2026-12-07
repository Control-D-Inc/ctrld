package cli

import (
	"strings"
	"sync"
	"time"
)

// When ctrld changes which server answers a name, an answer handed out before
// the change can still be held by a cache in front of the new server:
// ctrld's own response cache, and the cache of the operating system's resolver
// (mDNSResponder on macOS, the DNS Client on Windows). Apps then keep getting
// the old answer, often a negative one, for its whole TTL, although every
// lookup that reaches ctrld would now be answered correctly. Without ctrld,
// macOS empties its cache whenever its own DNS settings change, so the same
// event costs nothing.
//
// Each report of this was a different window in which ctrld gave a stand-in
// answer: an Internal Domain resolver still marked down after the VPN came
// back (#708, #739, #786), a VPN whose DNS settings appeared a few seconds
// after its tunnel (#787). Closing each window does not close the next one.
// So whenever ctrld's routing of names changes, the caches are flushed, and
// an answer given before the change cannot outlive it. The routing changes
// are:
//
//   - the VPN DNS routes (domains and servers) change;
//   - an Internal Domain resolver is marked up again;
//   - an upstream recovery completes and the recovery bypass ends.
//
// Network Bound flushes for its own state change (reevaluateNetworkBound).
//
// A flush makes every app ask once more, so it runs only on a real change, at
// most once per dnsRoutingFlushInterval. A change inside that interval is
// flushed once at its end, so the last routing state is always flushed.

// dnsRoutingFlushInterval is the shortest time between two flushes.
const dnsRoutingFlushInterval = 5 * time.Second

// Reasons for a DNS routing flush, logged with it.
const (
	dnsRoutingVPNRoutes         = "vpn_dns_routes"
	dnsRoutingInternalDomainUp  = "internal_domain_up"
	dnsRoutingRecoveryCompleted = "recovery_completed"
)

// dnsRoutingFlushOSCacheFn flushes the DNS cache of the operating system. It
// is the flush that Network Bound runs. A test replaces it, because it runs
// host tools.
var dnsRoutingFlushOSCacheFn = networkBoundFlushOSCache

// dnsRoutingFlusher limits flushes to one per interval and keeps one trailing
// flush for the changes inside it.
type dnsRoutingFlusher struct {
	interval time.Duration
	// flush runs one flush with the reason of the last change.
	flush func(reason string)
	// now and after are seams, so a test controls time. after runs fn after d
	// on another goroutine; d is 0 for a flush that runs at once.
	now   func() time.Time
	after func(d time.Duration, fn func())

	mu     sync.Mutex
	last   time.Time
	armed  bool
	reason string
}

// request asks for a flush. It never blocks on the flush: callers hold locks
// on the query path.
func (f *dnsRoutingFlusher) request(reason string) {
	f.mu.Lock()
	f.reason = reason
	if f.armed {
		f.mu.Unlock()
		return
	}
	now := f.now()
	if f.last.IsZero() || now.Sub(f.last) >= f.interval {
		f.last = now
		f.mu.Unlock()
		f.after(0, func() { f.flush(reason) })
		return
	}
	f.armed = true
	wait := f.interval - now.Sub(f.last)
	f.mu.Unlock()
	f.after(wait, f.trailing)
}

// trailing runs the flush held back by the interval.
func (f *dnsRoutingFlusher) trailing() {
	f.mu.Lock()
	f.armed = false
	f.last = f.now()
	reason := f.reason
	f.mu.Unlock()
	f.flush(reason)
}

// dnsRoutingFlusherFor returns the flusher of the program, made on first use.
func (p *prog) dnsRoutingFlusherFor() *dnsRoutingFlusher {
	p.dnsRoutingFlushOnce.Do(func() {
		if p.dnsRoutingFlush != nil {
			return
		}
		// The OS flush is read once here, so the flush goroutine does not
		// read the package variable a test may be replacing.
		osFlush := dnsRoutingFlushOSCacheFn
		p.dnsRoutingFlush = &dnsRoutingFlusher{
			interval: dnsRoutingFlushInterval,
			flush:    func(reason string) { p.flushDNSCachesAfterRoutingChange(reason, osFlush) },
			now:      time.Now,
			after:    func(d time.Duration, fn func()) { time.AfterFunc(d, fn) },
		}
	})
	return p.dnsRoutingFlush
}

// dnsRoutingChanged records that ctrld's routing of names changed, and flushes
// the DNS caches (see the top of this file).
func (p *prog) dnsRoutingChanged(reason string) {
	p.dnsRoutingFlusherFor().request(reason)
}

// flushDNSCachesAfterRoutingChange purges ctrld's response cache and flushes
// the cache of the operating system's resolver with osFlush. It does nothing
// once the program is stopping.
func (p *prog) flushDNSCachesAfterRoutingChange(reason string, osFlush func()) {
	if !p.beginNetworkActivity() {
		return
	}
	defer p.netMonitorWG.Done()
	// Only the cache is read, not p.cfg: the flush runs on its own goroutine,
	// after the change that asked for it, and needs nothing else of the
	// program's configuration.
	p.mu.Lock()
	cache := p.cache
	p.mu.Unlock()
	if cache != nil {
		cache.Purge()
	}
	osFlush()
	journal(mainLog.Load().Info()).Str("reason", reason).
		Msg("Flushed DNS caches after a DNS routing change")
}

// upstreamMarkedUp is the upstream monitor's hook for an upstream that was
// down and is up again. An Internal Domain resolver that comes back changes
// who answers its names: while it was down, the network fallback or a
// SERVFAIL answered them. Other upstreams flush when their recovery completes
// (completeUpstreamRecovery), not on every answer.
func (p *prog) upstreamMarkedUp(upstream string) {
	if strings.HasPrefix(upstream, upstreamPrefix+internalDomainUpstreamPrefix) {
		p.dnsRoutingChanged(dnsRoutingInternalDomainUp)
	}
}
