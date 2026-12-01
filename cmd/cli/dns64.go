package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
	"tailscale.com/net/netmon"

	ctrld "github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// DNS64 synthesis for IPv6-only networks WITHOUT client-side 464XLAT (no
// CLAT). On such networks the carrier's DNS64 resolver is load-bearing: it
// synthesizes AAAA records mapping IPv4-only destinations into the NAT64
// prefix, and there is no CLAT interface to carry real IPv4 traffic. When
// ctrld answers with genuine A records there, IPv4-only destinations become
// unreachable — DNS resolves but connectivity fails (issue companion to
// #533; tethering is unaffected because Apple/Android always provide CLAT).
//
// ctrld therefore performs its own RFC 6147-style synthesis after filtering:
// when the network is IPv6-only with no CLAT and a NAT64 prefix is known,
// an AAAA query whose (policy-approved) answer contains no AAAA records is
// re-resolved as an A query through the same upstream, and the A records are
// mapped into the NAT64 prefix. Blocked answers are never synthesized —
// synthesis runs on the answer the policy engine already approved.
//
// NAT64 prefix discovery uses RFC 7050: resolve AAAA for ipv4only.arpa
// through the network's own resolvers and derive the prefix from the
// embedded well-known IPv4 addresses (192.0.0.170/171). PREF64 router
// advertisements (RFC 8781) are not parsed; RFC 7050 covers the same
// networks without OS-specific RA plumbing.

const (
	// dns64RecheckInterval bounds how often network state (CLAT presence,
	// IPv4 availability, NAT64 prefix) is re-evaluated.
	dns64RecheckInterval = 5 * time.Minute
	// dns64WellKnownName is the RFC 7050 discovery name.
	dns64WellKnownName = "ipv4only.arpa."
	// dns64DiscoverTimeout bounds one background discovery attempt.
	dns64DiscoverTimeout = 5 * time.Second
	// dns64DiscoverRetryInterval is how soon a discovery whose query failed
	// runs again. Right after a network change the OS resolver can still hold
	// the previous network's nameservers, so the first query fails while the
	// new network's resolver would answer a few seconds later.
	dns64DiscoverRetryInterval = 5 * time.Second
)

// rfc7050WellKnown are the IPv4 addresses embedded in ipv4only.arpa AAAA
// answers on DNS64 networks (RFC 7050).
var rfc7050WellKnown = []netip.Addr{
	netip.AddrFrom4([4]byte{192, 0, 0, 170}),
	netip.AddrFrom4([4]byte{192, 0, 0, 171}),
}

var dns64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")

// clatPrefix is the RFC 7335 IPv4 service-continuity prefix used by
// client-side translators (CLAT).
var clatPrefix = netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 0, 0}), 29)

type dns64State struct {
	mu          sync.Mutex
	checkedAt   time.Time
	active      bool         // network is v6-only, no CLAT, prefix known
	prefix      netip.Prefix // discovered NAT64 prefix (/96)
	discovering bool
	generation  uint64
	// classErrLogged reports that the log already holds a failed network
	// class read for this network. A network change clears it.
	classErrLogged bool
}

// dns64NetworkClassFn is a seam for tests.
var dns64NetworkClassFn = currentDNS64NetworkClass

// Seams for the reads of currentDNS64NetworkClass.
var (
	// dns64DefaultRouteInterfaceFn returns the default-route interface that
	// netmon reports. On Windows, netmon reports the IPv4 default route only.
	dns64DefaultRouteInterfaceFn = netmon.DefaultRouteInterface
	// dns64IPv6DefaultRouteInterfaceFn returns the interface of the IPv6
	// default route on a platform where netmon reports IPv4 only, else "".
	dns64IPv6DefaultRouteInterfaceFn = ipv6DefaultRouteInterface
	dns64InterfaceAddrsFn            = interfaceAddrsByName
	dns64AllInterfaceAddrsFn         = net.InterfaceAddrs
)

func interfaceAddrsByName(name string) ([]net.Addr, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return iface.Addrs()
}

func addrFromNetAddr(a net.Addr) (netip.Addr, bool) {
	var ip net.IP
	switch v := a.(type) {
	case *net.IPNet:
		ip = v.IP
	case *net.IPAddr:
		ip = v.IP
	default:
		return netip.Addr{}, false
	}
	nip, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return nip.Unmap(), true
}

// dns64NetworkClass classifies the host addressing state from interface
// addresses. Only IPv4 on the default-route interface counts as usable, so
// RFC1918 addresses owned by Docker, Parallels, VMware, and similar virtual
// interfaces do not disable DNS64. CLAT is detected across all interfaces.
func dns64NetworkClass(defaultRouteAddrs, allAddrs []net.Addr) (hasUsableIPv4, hasCLAT bool) {
	for _, a := range allAddrs {
		nip, ok := addrFromNetAddr(a)
		if !ok || !nip.Is4() {
			continue
		}
		if clatPrefix.Contains(nip) {
			hasCLAT = true
		}
	}
	for _, a := range defaultRouteAddrs {
		nip, ok := addrFromNetAddr(a)
		if !ok || !nip.Is4() || clatPrefix.Contains(nip) {
			continue
		}
		if nip.IsLoopback() || nip.IsLinkLocalUnicast() || nip.IsUnspecified() {
			continue
		}
		hasUsableIPv4 = true
	}
	return hasUsableIPv4, hasCLAT
}

// dns64DefaultRouteInterface returns the interface that carries the default
// route. On an IPv6-only network there is no IPv4 default route, and on
// Windows netmon then reports no interface, so the IPv6 default route is used.
func dns64DefaultRouteInterface() (string, error) {
	name, err := dns64DefaultRouteInterfaceFn()
	if err != nil {
		return "", err
	}
	if name != "" {
		return name, nil
	}
	name, err = dns64IPv6DefaultRouteInterfaceFn()
	if err != nil {
		return "", fmt.Errorf("no IPv4 default route, and the IPv6 default route could not be read: %w", err)
	}
	if name == "" {
		return "", errors.New("no IPv4 or IPv6 default route interface")
	}
	return name, nil
}

func currentDNS64NetworkClass() (hasUsableIPv4, hasCLAT bool, err error) {
	defaultRouteInterface, err := dns64DefaultRouteInterface()
	if err != nil {
		return false, false, err
	}
	defaultRouteAddrs, err := dns64InterfaceAddrsFn(defaultRouteInterface)
	if err != nil {
		return false, false, fmt.Errorf("read the addresses of default-route interface %q: %w", defaultRouteInterface, err)
	}
	allAddrs, err := dns64AllInterfaceAddrsFn()
	if err != nil {
		return false, false, err
	}
	hasUsableIPv4, hasCLAT = dns64NetworkClass(defaultRouteAddrs, allAddrs)
	return hasUsableIPv4, hasCLAT, nil
}

// nat64PrefixFromAnswer derives the NAT64 prefix from an ipv4only.arpa AAAA
// answer per RFC 7050: find an AAAA embedding a well-known IPv4 address in
// its last 4 bytes and take the leading /96.
func nat64PrefixFromAnswer(answer *dns.Msg) (netip.Prefix, bool) {
	if answer == nil {
		return netip.Prefix{}, false
	}
	for _, rr := range answer.Answer {
		aaaa, ok := rr.(*dns.AAAA)
		if !ok {
			continue
		}
		v6, ok := netip.AddrFromSlice(aaaa.AAAA.To16())
		if !ok || v6.Is4() {
			continue
		}
		b := v6.As16()
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		for _, wk := range rfc7050WellKnown {
			if embedded == wk {
				var p [16]byte
				copy(p[:12], b[:12])
				return netip.PrefixFrom(netip.AddrFrom16(p), 96), true
			}
		}
	}
	return netip.Prefix{}, false
}

// synthesizeAAAAFromA returns a copy of aAnswer converted into an AAAA
// answer for the original AAAA request: every A record is mapped into the
// NAT64 prefix; other records (CNAMEs etc.) are preserved.
func synthesizeAAAAFromA(req *dns.Msg, aAnswer *dns.Msg, prefix netip.Prefix) *dns.Msg {
	if aAnswer == nil {
		return nil
	}
	out := aAnswer.Copy()
	out.SetReply(req)
	out.Rcode = aAnswer.Rcode
	out.Compress = true
	// An authenticated A RRset alone cannot authenticate synthesized AAAA.
	// maybeDNS64 also checks the original AAAA denial before setting AD.
	out.AuthenticatedData = false
	answers := make([]dns.RR, 0, len(aAnswer.Answer))
	pb := prefix.Addr().As16()
	for _, rr := range aAnswer.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			// Preserve CNAME chain records unchanged.
			answers = append(answers, dns.Copy(rr))
			continue
		}
		v4 := a.A.To4()
		if v4 == nil {
			continue
		}
		v4Addr, ok := netip.AddrFromSlice(v4)
		if !ok || !v4Addr.IsGlobalUnicast() || (prefix == dns64WellKnownPrefix && v4Addr.IsPrivate()) {
			continue
		}
		var b [16]byte
		copy(b[:12], pb[:12])
		copy(b[12:], v4)
		aaaa := &dns.AAAA{
			Hdr: dns.RR_Header{
				Name:   a.Hdr.Name,
				Rrtype: dns.TypeAAAA,
				Class:  a.Hdr.Class,
				Ttl:    a.Hdr.Ttl,
			},
			AAAA: net.IP(b[:]),
		}
		answers = append(answers, aaaa)
	}
	out.Answer = answers
	return out
}

// answerHasAAAA reports whether the answer section contains any AAAA record.
func answerHasAAAA(answer *dns.Msg) bool {
	if answer == nil {
		return false
	}
	for _, rr := range answer.Answer {
		if _, ok := rr.(*dns.AAAA); ok {
			return true
		}
	}
	return false
}

// dns64Eligible reports whether an answer qualifies for DNS64 synthesis:
// an AAAA query answered NOERROR with no AAAA records. NXDOMAIN and error
// rcodes are never synthesized (RFC 6147 §5.1.2: the name genuinely does
// not exist or the query failed).
func dns64Eligible(req, answer *dns.Msg) bool {
	if !dns64RequestAllowed(req) || answer == nil {
		return false
	}
	if answer.Rcode != dns.RcodeSuccess {
		return false
	}
	return !answerHasAAAA(answer)
}

// Apply the same client gate to cold synthesis and fresh/stale variants.
// In particular, RFC 6147 section 5.5 forbids synthesis for CD+DO clients.
// Retain the existing conservative bypass for all CD requests.
func dns64RequestAllowed(req *dns.Msg) bool {
	return req != nil && len(req.Question) > 0 && req.Question[0].Qtype == dns.TypeAAAA && !req.CheckingDisabled
}

// dns64Active reports whether synthesis should currently run, re-evaluating
// network class and (if needed) kicking off background prefix discovery at
// most every dns64RecheckInterval.
func (p *prog) dns64Active() bool {
	s := &p.dns64
	s.mu.Lock()
	if time.Since(s.checkedAt) < dns64RecheckInterval {
		active := s.active
		s.mu.Unlock()
		return active
	}
	s.checkedAt = time.Now()
	generation := s.generation
	s.mu.Unlock()

	hasV4, hasCLAT, err := dns64NetworkClassFn()
	s.mu.Lock()
	if generation != s.generation {
		active := s.active
		s.mu.Unlock()
		return active
	}
	if err != nil {
		s.active = false
		logErr := !s.classErrLogged
		s.classErrLogged = true
		s.mu.Unlock()
		if logErr {
			journal(mainLog.Load().Warn()).Err(err).Msg("dns64: could not read the network class; AAAA synthesis stays off on this network")
		}
		return false
	}
	defer s.mu.Unlock()
	if hasV4 || hasCLAT {
		// Dual-stack or 464XLAT: the OS/CLAT handles IPv4 reachability;
		// synthesis would be unnecessary (and on CLAT networks, harmful —
		// real A records are preferable so traffic uses the CLAT).
		s.generation++
		s.active = false
		s.prefix = netip.Prefix{}
		s.discovering = false
		return false
	}
	s.active = s.prefix.IsValid()
	if !s.discovering {
		s.discovering = true
		generation := s.generation
		go p.discoverNAT64Prefix(generation)
	}
	return s.active
}

func (p *prog) activeDNS64Prefix() (netip.Prefix, bool) {
	if !p.dns64Active() {
		return netip.Prefix{}, false
	}
	p.dns64.mu.Lock()
	defer p.dns64.mu.Unlock()
	return p.dns64.prefix, p.dns64.prefix.IsValid()
}

// dns64PrefixSnapshot reports the stored NAT64 prefix and whether synthesis
// runs. It reads the state only, because a report of the network must not
// reclassify it or start a discovery query.
func (p *prog) dns64PrefixSnapshot() (netip.Prefix, bool) {
	p.dns64.mu.Lock()
	defer p.dns64.mu.Unlock()
	return p.dns64.prefix, p.dns64.active
}

func dns64CacheVariant(prefix netip.Prefix) string {
	return "dns64:" + prefix.String()
}

func dns64CacheKey(msg *dns.Msg, upstream string, prefix netip.Prefix) dnscache.Key {
	variant := dns64CacheVariant(prefix)
	// DO changes the authentication and DNSSEC data in a synthesized reply.
	// Do not reuse a non-DO result for a DO client (or the reverse).
	if opt := msg.IsEdns0(); opt != nil && opt.Do() {
		variant += ":do"
	}
	return dnscache.NewVariantKey(msg, upstream, variant)
}

func (p *prog) resetDNS64State() {
	p.dns64.mu.Lock()
	p.dns64.generation++
	p.dns64.checkedAt = time.Time{}
	p.dns64.active = false
	p.dns64.prefix = netip.Prefix{}
	p.dns64.discovering = false
	p.dns64.classErrLogged = false
	p.dns64.mu.Unlock()
}

func dns64RouteStateChanged(delta *networkChangeDelta) bool {
	if delta == nil || delta.Old == nil || delta.New == nil {
		return true
	}
	if delta.Old.DefaultRouteInterface != delta.New.DefaultRouteInterface ||
		delta.Old.HaveV4 != delta.New.HaveV4 || delta.Old.HaveV6 != delta.New.HaveV6 {
		return true
	}
	if dns64StateHasCLAT(delta.Old) != dns64StateHasCLAT(delta.New) {
		return true
	}
	oldPrefixes := dns64RoutePrefixes(delta.Old)
	newPrefixes := dns64RoutePrefixes(delta.New)
	if len(oldPrefixes) != len(newPrefixes) {
		return true
	}
	newPrefixSet := make(map[netip.Prefix]struct{}, len(newPrefixes))
	for _, prefix := range newPrefixes {
		newPrefixSet[prefix] = struct{}{}
	}
	for _, prefix := range oldPrefixes {
		if _, ok := newPrefixSet[prefix]; !ok {
			return true
		}
	}
	return false
}

// dns64RoutePrefixes returns the subnets that identify the network of the
// default route. Without a default-route interface (on Windows, an IPv6-only
// network has no IPv4 default route), the subnets of all interfaces are used,
// so a move between two IPv6-only networks still counts as a change.
//
// Subnets, not addresses: a new temporary IPv6 address (RFC 8981) or a
// changed host address in the same subnet is the same network, and resetting
// there would drop a working NAT64 prefix until discovery runs again. Windows
// reports a temporary address as a /128, so a host prefix that lies inside
// another listed subnet is dropped too.
// Link-local subnets (fe80::/10, 169.254.0.0/16) exist on every network, and
// Windows adds 169.254.x.x when DHCPv4 gets no answer on an IPv6-only network,
// so they do not identify a network either.
func dns64RoutePrefixes(state *netmon.State) []netip.Prefix {
	var addrs []netip.Prefix
	if state.DefaultRouteInterface != "" {
		addrs = state.InterfaceIPs[state.DefaultRouteInterface]
	} else {
		for _, ifacePrefixes := range state.InterfaceIPs {
			addrs = append(addrs, ifacePrefixes...)
		}
	}
	var subnets, hosts []netip.Prefix
	for _, a := range addrs {
		addr := a.Addr().Unmap()
		if addr.IsLinkLocalUnicast() {
			continue
		}
		subnet := netip.PrefixFrom(addr, a.Bits()).Masked()
		if subnet.IsSingleIP() {
			hosts = append(hosts, subnet)
		} else {
			subnets = append(subnets, subnet)
		}
	}
	seen := make(map[netip.Prefix]struct{}, len(subnets)+len(hosts))
	prefixes := make([]netip.Prefix, 0, len(subnets)+len(hosts))
	add := func(p netip.Prefix) {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			prefixes = append(prefixes, p)
		}
	}
	for _, s := range subnets {
		add(s)
	}
	for _, h := range hosts {
		covered := false
		for _, s := range subnets {
			if s.Contains(h.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			add(h)
		}
	}
	return prefixes
}

func dns64StateHasCLAT(state *netmon.State) bool {
	for _, prefixes := range state.InterfaceIPs {
		for _, prefix := range prefixes {
			if clatPrefix.Contains(prefix.Addr().Unmap()) {
				return true
			}
		}
	}
	return false
}

func (p *prog) handleDNS64NetworkChange(delta *networkChangeDelta, major bool) {
	if major || dns64RouteStateChanged(delta) {
		p.resetDNS64State()
	}
}

func (p *prog) storeDiscoveredNAT64Prefix(generation uint64, prefix netip.Prefix) bool {
	p.dns64.mu.Lock()
	defer p.dns64.mu.Unlock()
	if p.dns64.generation != generation {
		return false
	}
	p.dns64.prefix = prefix
	p.dns64.active = true
	p.dns64.checkedAt = time.Now()
	return true
}

// dns64DiscoverResolveFn sends the discovery query through the OS resolver. A
// test replaces it.
var dns64DiscoverResolveFn = func(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	resolver, err := ctrld.NewResolver(osUpstreamConfig)
	if err != nil {
		return nil, fmt.Errorf("could not create OS resolver: %w", err)
	}
	return resolver.Resolve(ctx, msg)
}

// retryNAT64Discovery makes the next dns64Active call after
// dns64DiscoverRetryInterval re-evaluate the network and discover again,
// instead of waiting out the full dns64RecheckInterval.
func (p *prog) retryNAT64Discovery(generation uint64) {
	p.dns64.mu.Lock()
	defer p.dns64.mu.Unlock()
	if p.dns64.generation != generation {
		return
	}
	p.dns64.checkedAt = time.Now().Add(dns64DiscoverRetryInterval - dns64RecheckInterval)
}

// discoverNAT64Prefix resolves ipv4only.arpa AAAA through the OS-discovered
// resolvers (the network's own DNS64 resolver) and stores the derived
// prefix. Runs in the background. A failed query is retried after
// dns64DiscoverRetryInterval; an answer without a prefix leaves synthesis
// inactive until the next recheck window.
func (p *prog) discoverNAT64Prefix(generation uint64) {
	defer func() {
		p.dns64.mu.Lock()
		if p.dns64.generation == generation {
			p.dns64.discovering = false
		}
		p.dns64.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), dns64DiscoverTimeout)
	defer cancel()

	// The query goes to the OS resolver. Its nameservers can still be the
	// previous network's (os_resolver_stale.go); retry once a read finds the
	// new ones.
	if p.holdStaleOSResolver() {
		mainLog.Load().Debug().Msg("dns64: OS resolver nameservers predate the network change; retrying NAT64 prefix discovery later")
		p.retryNAT64Discovery(generation)
		return
	}
	msg := new(dns.Msg)
	msg.SetQuestion(dns64WellKnownName, dns.TypeAAAA)
	answer, err := dns64DiscoverResolveFn(ctx, msg)
	if err != nil {
		mainLog.Load().Debug().Err(err).Msg("dns64: NAT64 prefix discovery query failed")
		p.retryNAT64Discovery(generation)
		return
	}
	prefix, ok := nat64PrefixFromAnswer(answer)
	if !ok {
		p.logNAT64Result("")
		return
	}
	if !p.storeDiscoveredNAT64Prefix(generation, prefix) {
		return
	}
	p.logNAT64Result(prefix.String())
}

// logNAT64Result reports one discovery result. An empty prefix means that the
// network has none. Both results report a change of the network, so both go to
// the journal at info.
func (p *prog) logNAT64Result(prefix string) {
	if !p.noteNAT64Result(prefix) {
		return
	}
	if prefix == "" {
		journal(mainLog.Load().Info()).Msg("dns64: no NAT64 prefix present (not a DNS64 network)")
		return
	}
	journal(mainLog.Load().Info()).Msgf("dns64: discovered NAT64 prefix %s; enabling AAAA synthesis for IPv6-only network without CLAT", prefix)
}

// noteNAT64Result reports whether this NAT64 result differs from the one that
// the journal already holds. An empty prefix means no prefix. Discovery runs
// every recheck window, and the journal keeps the changes only.
func (p *prog) noteNAT64Result(prefix string) bool {
	p.lastNAT64Mu.Lock()
	defer p.lastNAT64Mu.Unlock()
	if p.lastNAT64Logged == prefix {
		return false
	}
	p.lastNAT64Logged = prefix
	return true
}

// maybeDNS64 applies DNS64 synthesis to an already-filtered answer when the
// network requires it. resolveA re-resolves the question as an A query
// through the same upstream that produced the answer.
func (p *prog) maybeDNS64(ctx context.Context, req *dns.Msg, answer *dns.Msg, resolveA func(*dns.Msg) *dns.Msg) (*dns.Msg, netip.Prefix) {
	if !dns64Eligible(req, answer) || !p.dns64Active() {
		return answer, netip.Prefix{}
	}
	p.dns64.mu.Lock()
	prefix := p.dns64.prefix
	generation := p.dns64.generation
	p.dns64.mu.Unlock()
	if !prefix.IsValid() {
		return answer, netip.Prefix{}
	}
	aReq := req.Copy()
	aReq.Question[0].Qtype = dns.TypeA
	aAnswer := resolveA(aReq)
	if aAnswer == nil || aAnswer.Rcode != dns.RcodeSuccess || !sameQuestion(aReq, aAnswer) {
		return answer, netip.Prefix{}
	}
	synth := synthesizeAAAAFromA(req, aAnswer, prefix)
	p.dns64.mu.Lock()
	current := p.dns64.active && p.dns64.generation == generation && p.dns64.prefix == prefix
	p.dns64.mu.Unlock()
	if !current {
		return answer, netip.Prefix{}
	}
	if synth == nil || !answerHasAAAA(synth) {
		// The companion A lookup completed successfully, so this passthrough
		// answer is definitive for the current prefix and may be cached in the
		// DNS64 variant to avoid repeating both upstream lookups.
		return answer, prefix
	}
	// RFC 6147 section 5.5: AD may describe synthesis only when both the
	// AAAA denial and the A response were authenticated by our upstream.
	// Without DO, synthesized responses must not assert AD.
	if opt := req.IsEdns0(); opt != nil && opt.Do() {
		synth.AuthenticatedData = answer.AuthenticatedData && aAnswer.AuthenticatedData
	}
	ctrld.Log(ctx, mainLog.Load().Debug(), "dns64: synthesized AAAA from A records via NAT64 prefix %s", prefix)
	return synth, prefix
}
