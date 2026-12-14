package cli

import (
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/Control-D-Inc/ctrld"
)

// osResolverStaleHold bounds how long the OS resolver's nameservers count as
// read before the last network change, when no read finds new ones.
const osResolverStaleHold = 30 * time.Second

// After a network change, the OS resolver keeps the previous network's
// nameservers until a read finds the new ones. In Standard mode that read
// usually has to wait for the recovery to remove ctrld's DNS settings: while
// ctrld's own address is the configured server, the system reports nothing
// else, and on macOS an RDNSS-only IPv6 network has no other source.
//
// macOS discovers the NAT64 prefix of an IPv6-only network by resolving
// ipv4only.arpa (RFC 7050), through ctrld while ctrld is still the system
// resolver. A SERVFAIL from the previous network's nameservers ends that
// discovery, and macOS then never starts its CLAT, which an IPv4-only upstream
// needs to come back (#628). So while the nameservers are stale, ctrld sends
// no answer to that lookup when it fails, and macOS retries it, by then
// against the new network's resolver.

// markOSResolverStale records a network change the OS resolver may predate.
func (p *prog) markOSResolverStale() {
	p.osResolverStaleUntil.Store(networkEventsNowFn().Add(osResolverStaleHold).UnixNano())
}

// noteOSResolverRead records the result of a nameserver read: a read that
// found nameservers holds the current network's, so they are no longer stale.
// A read that found none kept the stale ones.
func (p *prog) noteOSResolverRead(ns []string) {
	if len(ns) > 0 {
		p.osResolverStaleUntil.Store(0)
	}
}

// osResolverStale reports whether the OS resolver still holds nameservers
// read before the last network change.
func (p *prog) osResolverStale() bool {
	return networkEventsNowFn().UnixNano() < p.osResolverStaleUntil.Load()
}

// A Windows Standard-mode network change does not reset the adapter DNS any
// more (#768), so nothing makes Windows report the new network's nameservers
// until a read finds them. Until then the OS resolver holds the previous
// network's, and a LAN name such as wpad.lan, or an upstream failure that falls
// back to the OS resolver, went to them in plaintext on the new network (#772:
// wpad.lan to 192.168.77.1 on an IPv6-only network, for about 4 s after the
// link went down). While they are stale, ctrld sends nothing to them: the
// query fails as it would against an unreachable resolver, and the next read
// that finds the new network's nameservers ends the hold.

// staleOSResolverHoldFn reports whether ctrld holds OS resolver queries while
// the nameservers are stale. Only Windows Standard mode does, where the
// probe-first recovery keeps ctrld's DNS settings in place. A test replaces it.
var staleOSResolverHoldFn = func() bool { return networkChangeProbeFirstFn() && !dnsIntercept }

// holdStaleOSResolver reports whether an OS resolver query must not be sent,
// because its nameservers predate the last network change.
func (p *prog) holdStaleOSResolver() bool {
	return staleOSResolverHoldFn() && p.osResolverStale()
}

// markOSResolverStaleOnLoss marks the OS resolver stale when the network lost
// an address family that it had. A link that goes down is an ignored change,
// which reads no nameservers, and the next accepted change can come many
// seconds later.
func (p *prog) markOSResolverStaleOnLoss(delta *networkChangeDelta) {
	if delta == nil || delta.Old == nil || delta.New == nil || !staleOSResolverHoldFn() {
		return
	}
	if (delta.Old.HaveV4 && !delta.New.HaveV4) || (delta.Old.HaveV6 && !delta.New.HaveV6) {
		p.markOSResolverStale()
	}
}

// osResolverHasNetworkNameserversFn reports whether the OS resolver holds a
// nameserver of the network. A test replaces it.
var osResolverHasNetworkNameserversFn = ctrld.OsResolverHasNetworkNameservers

// isNAT64DiscoveryQuery reports whether msg is the RFC 7050 NAT64 prefix
// discovery lookup, AAAA for ipv4only.arpa.
func isNAT64DiscoveryQuery(msg *dns.Msg) bool {
	if msg == nil || len(msg.Question) != 1 {
		return false
	}
	q := msg.Question[0]
	return q.Qtype == dns.TypeAAAA && strings.EqualFold(dns.Fqdn(q.Name), dns64WellKnownName)
}

// readOSResolverOnNetworkChange marks the OS resolver stale and reads the new
// network's nameservers once, without waiting for the system to publish them:
// in Standard mode ctrld's own address is still the configured server here,
// and on macOS a full read retries scutil for about a second while holding the
// lock that every OS resolver query takes. Where the system does report the
// new nameservers, as in intercept mode or with DHCPv4, the read replaces the
// stale ones before the re-bootstrap.
func (p *prog) readOSResolverOnNetworkChange() {
	p.markOSResolverStale()
	ns := initializeOsResolverQuick(osResolverReasonNetworkChange)
	p.noteOSResolverRead(ns)
	if len(ns) > 0 {
		mainLog.Load().Debug().Msgf("Network change: OS resolver nameservers: %v", ns)
	} else {
		mainLog.Load().Debug().Msg("Network change: no new OS resolver nameservers yet; holding failed ipv4only.arpa lookups until they are read")
	}
}
