package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Control-D-Inc/ctrld"
	"tailscale.com/net/tsaddr"
)

// maxTailscaleRoutes bounds the routes taken from one Tailscale DNS config so
// a very large App Connector set cannot grow the route table without limit.
const maxTailscaleRoutes = 10000

// tailscaleRouteRetryDelays are the waits before each retry after a failed
// LocalAPI read while quad-100 is still discovered. Retries stop after the
// last one, so a steady network costs nothing.
var tailscaleRouteRetryDelays = []time.Duration{5 * time.Second, 15 * time.Second, 60 * time.Second}

// tailscaleDNSConfig is the subset of Tailscale's LocalAPI dns-config response
// (tailcfg.DNSConfig) that ctrld reads. Routes maps a DNS suffix to the
// resolvers Tailscale uses for it: Split DNS entries and App Connector domains.
type tailscaleDNSConfig struct {
	Routes map[string][]struct {
		Addr string `json:"Addr"`
	} `json:"Routes"`
}

// tailscaleRoute is one suffix that quad-100 resolves.
type tailscaleRoute struct {
	Domain string
	// NeedsPassthrough is set when quad-100 forwards the suffix as plain DNS
	// on port 53 to a Tailscale IPv4 address. pf passes that traffic only
	// through the VPN DNS interface passthrough, which exists in non-exit mode
	// only. Everywhere else it would be redirected back to ctrld.
	NeedsPassthrough bool
	// TunnelResolvers are plain port-53 IPv4 resolvers outside the Tailscale
	// range, such as a cloud VPC resolver behind a subnet router. quad-100
	// reaches them over the tunnel, and so through the passthrough, only when
	// the host routes them to the Tailscale interface. The route is taken only
	// after a route table lookup has shown that for every one of them.
	TunnelResolvers []netip.Addr
}

// tailscaleResolverPath tells how quad-100 reaches one route resolver, as seen
// by ctrld's pf rules.
type tailscaleResolverPath int

const (
	// tailscaleResolverLoopFree: not plain DNS on port 53 (DoH over the
	// tailnet, peerAPI), or no upstream at all. pf never redirects it.
	tailscaleResolverLoopFree tailscaleResolverPath = iota
	// tailscaleResolverViaPassthrough: plain DNS on port 53 to a Tailscale
	// IPv4 address, reached on the tunnel interface.
	tailscaleResolverViaPassthrough
	// tailscaleResolverViaTunnelRoute: plain DNS on port 53 to another IPv4
	// address. It reaches the passthrough only when the host routes it to the
	// Tailscale interface (a subnet route), which the route table tells.
	tailscaleResolverViaTunnelRoute
	// tailscaleResolverLoops: plain DNS on port 53 to an address the
	// passthrough never covers (IPv6, unspecified), or an unknown form.
	tailscaleResolverLoops
)

// classifyTailscaleResolver classifies one dnstype.Resolver Addr: a plain IP,
// an IP:port, or an http(s) URL. Unknown forms are treated as looping, so the
// suffix keeps going to Control D as it did before Tailscale routes existed.
// For a plain port-53 resolver it also returns its address.
func classifyTailscaleResolver(addr string) (tailscaleResolverPath, netip.Addr) {
	addr = strings.TrimSpace(addr)
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		u, err := url.Parse(addr)
		if err != nil || u.Hostname() == "" {
			return tailscaleResolverLoops, netip.Addr{}
		}
		if u.Port() != "53" {
			return tailscaleResolverLoopFree, netip.Addr{}
		}
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil {
			return tailscaleResolverLoops, netip.Addr{}
		}
		return classifyTailscalePort53(ip)
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		return classifyTailscalePort53(ip)
	}
	if ipp, err := netip.ParseAddrPort(addr); err == nil {
		if ipp.Port() != 53 {
			return tailscaleResolverLoopFree, netip.Addr{}
		}
		return classifyTailscalePort53(ipp.Addr())
	}
	return tailscaleResolverLoops, netip.Addr{}
}

// classifyTailscalePort53 classifies a plain port-53 resolver. The pf
// passthrough is IPv4-only and covers only the tunnel interface. That carries
// the Tailscale CGNAT range in non-exit mode, and any other IPv4 address the
// host routes to the tunnel (an accepted subnet route).
func classifyTailscalePort53(ip netip.Addr) (tailscaleResolverPath, netip.Addr) {
	ip = ip.Unmap()
	if !ip.Is4() || ip.IsUnspecified() || ip.IsLoopback() {
		return tailscaleResolverLoops, netip.Addr{}
	}
	if tsaddr.CGNATRange().Contains(ip) {
		return tailscaleResolverViaPassthrough, ip
	}
	return tailscaleResolverViaTunnelRoute, ip
}

// parseTailscaleRoutes returns the sorted, normalized routes of a dns-config
// response. It drops the root, IP literals and names that cannot be DNS
// suffixes, and suffixes with a resolver that quad-100 can reach only through
// pf's port-53 redirect. Those keep going to Control D rather than loop.
func parseTailscaleRoutes(body []byte) ([]tailscaleRoute, error) {
	var cfg tailscaleDNSConfig
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil, err
	}
	byDomain := make(map[string]tailscaleRoute, len(cfg.Routes))
	var looping []string
	for suffix, resolvers := range cfg.Routes {
		domain := normalizeVPNDomain(strings.TrimPrefix(strings.TrimSpace(suffix), "*."))
		if !validTailscaleRouteDomain(domain) {
			continue
		}
		route := tailscaleRoute{Domain: domain}
		loops := false
		for _, resolver := range resolvers {
			path, ip := classifyTailscaleResolver(resolver.Addr)
			switch path {
			case tailscaleResolverViaPassthrough:
				route.NeedsPassthrough = true
			case tailscaleResolverViaTunnelRoute:
				route.NeedsPassthrough = true
				route.TunnelResolvers = appendUniqueAddr(route.TunnelResolvers, ip)
			case tailscaleResolverLoops:
				loops = true
			}
		}
		if loops {
			looping = append(looping, domain)
			continue
		}
		if prev, ok := byDomain[domain]; ok {
			route.NeedsPassthrough = route.NeedsPassthrough || prev.NeedsPassthrough
			for _, ip := range prev.TunnelResolvers {
				route.TunnelResolvers = appendUniqueAddr(route.TunnelResolvers, ip)
			}
		}
		byDomain[domain] = route
	}
	routes := make([]tailscaleRoute, 0, len(byDomain))
	for _, route := range byDomain {
		routes = append(routes, route)
	}
	slices.SortFunc(routes, func(a, b tailscaleRoute) int { return strings.Compare(a.Domain, b.Domain) })
	if len(looping) > 0 {
		slices.Sort(looping)
		mainLog.Load().Debug().Msgf("Tailscale DNS config: skipped %d routes whose port-53 resolvers pf would redirect back to ctrld: %s",
			len(looping), tailscaleDomainList(looping))
	}
	if len(routes) > maxTailscaleRoutes {
		mainLog.Load().Warn().Msgf("Tailscale DNS config has %d routes; keeping the first %d", len(routes), maxTailscaleRoutes)
		routes = routes[:maxTailscaleRoutes]
	}
	return routes, nil
}

// maxLoggedTailscaleDomains bounds the domain names one log line lists.
const maxLoggedTailscaleDomains = 20

// tailscaleDomainList joins domains for a log line, keeping the first
// maxLoggedTailscaleDomains.
func tailscaleDomainList(domains []string) string {
	if len(domains) <= maxLoggedTailscaleDomains {
		return strings.Join(domains, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(domains[:maxLoggedTailscaleDomains], ", "), len(domains)-maxLoggedTailscaleDomains)
}

func appendUniqueAddr(addrs []netip.Addr, ip netip.Addr) []netip.Addr {
	if slices.Contains(addrs, ip) {
		return addrs
	}
	return append(addrs, ip)
}

// tailscaleTunnelResolvers lists the resolvers of routes that are taken only
// when the route table sends them to the Tailscale interface.
func tailscaleTunnelResolvers(routes []tailscaleRoute) []netip.Addr {
	var addrs []netip.Addr
	for _, route := range routes {
		for _, ip := range route.TunnelResolvers {
			addrs = appendUniqueAddr(addrs, ip)
		}
	}
	return addrs
}

func validTailscaleRouteDomain(domain string) bool {
	if domain == "" || net.ParseIP(domain) != nil {
		return false
	}
	return !strings.ContainsAny(domain, " /:*\t\r\n")
}

// isTailscaleServiceIP reports whether server is Tailscale's DNS service
// address (quad-100) in either address family.
func isTailscaleServiceIP(server string) bool {
	ip := net.ParseIP(server)
	if ip == nil {
		return false
	}
	return ip.Equal(net.IP(tsaddr.TailscaleServiceIP().AsSlice())) ||
		ip.Equal(net.IP(tsaddr.TailscaleServiceIPv6().AsSlice()))
}

func hasTailscaleResolver(configs []ctrld.VPNDNSConfig) bool {
	for _, config := range configs {
		if slices.ContainsFunc(config.Servers, isTailscaleServiceIP) {
			return true
		}
	}
	return false
}

// withTailscaleRouteDomains returns configs with the route domains appended to
// every config whose servers include Tailscale's service IP. Other configs are
// returned unchanged, so non-Tailscale resolvers never gain these routes.
// Routes that need the pf passthrough are added only to a config that gets
// one: a named interface in non-exit mode. A route with tunnel resolvers is
// added only when resolverIfaces, the route table's interface of each, names
// that config's interface for all of them; otherwise quad-100's forward would
// leave on another interface, where pf redirects it back to ctrld. It also
// returns the set of domains that were added, and the domains it left out for
// a resolver off the tunnel.
func withTailscaleRouteDomains(configs []ctrld.VPNDNSConfig, routes []tailscaleRoute, resolverIfaces map[netip.Addr]string) ([]ctrld.VPNDNSConfig, map[string]bool, []string) {
	if len(routes) == 0 {
		return configs, nil, nil
	}
	added := make(map[string]bool)
	offTunnel := make(map[string]bool)
	out := make([]ctrld.VPNDNSConfig, len(configs))
	for i, config := range configs {
		out[i] = config
		if !slices.ContainsFunc(config.Servers, isTailscaleServiceIP) {
			continue
		}
		hasPassthrough := config.InterfaceName != "" && !config.IsExitMode
		merged := append([]string{}, config.Domains...)
		for _, route := range routes {
			if route.NeedsPassthrough && !hasPassthrough {
				continue
			}
			if !resolversOnInterface(route.TunnelResolvers, resolverIfaces, config.InterfaceName) {
				offTunnel[route.Domain] = true
				continue
			}
			if !slices.Contains(merged, route.Domain) {
				merged = append(merged, route.Domain)
				added[route.Domain] = true
			}
		}
		out[i].Domains = merged
	}
	var skipped []string
	for domain := range offTunnel {
		if !added[domain] {
			skipped = append(skipped, domain)
		}
	}
	slices.Sort(skipped)
	return out, added, skipped
}

// resolversOnInterface reports whether the route table sends every resolver to
// iface. A resolver missing from ifaces was not looked up, or has no route.
func resolversOnInterface(resolvers []netip.Addr, ifaces map[netip.Addr]string, iface string) bool {
	for _, ip := range resolvers {
		if got, ok := ifaces[ip]; !ok || got == "" || got != iface {
			return false
		}
	}
	return true
}

// tailscaleRouteState keeps the last good Tailscale route set and the bounded
// retry after a failed read.
type tailscaleRouteState struct {
	// last is the last successful read. It is guarded by the manager's
	// discoveryMu, which every refresh holds.
	last []tailscaleRoute

	mu       sync.Mutex
	timer    *time.Timer
	next     int  // index into tailscaleRouteRetryDelays of the next retry
	retrying bool // a retry timer fired and its refresh has not read yet
	closed   bool
}

// takeRetry reports whether the refresh now reading was started by a retry.
func (s *tailscaleRouteState) takeRetry() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	retrying := s.retrying
	s.retrying = false
	return retrying
}

// scheduleRetry arms the next retry after a failed read. A failure outside a
// retry restarts the sequence unless a retry is already pending.
func (s *tailscaleRouteState) scheduleRetry(fromRetry bool, refresh func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if !fromRetry {
		if s.timer != nil {
			return
		}
		s.next = 0
	}
	if s.next >= len(tailscaleRouteRetryDelays) {
		return
	}
	delay := tailscaleRouteRetryDelays[s.next]
	s.next++
	s.timer = time.AfterFunc(delay, func() {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		s.timer = nil
		s.retrying = true
		s.mu.Unlock()
		refresh()
	})
}

// stopRetry cancels a pending retry and resets the sequence.
func (s *tailscaleRouteState) stopRetry() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	s.next = 0
	s.retrying = false
}

// close stops retries for good.
func (s *tailscaleRouteState) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

// tailscaleRoutesFor reads the Tailscale DNS routes when a discovered resolver
// is Tailscale's. After a failed read it keeps the last good set and schedules
// a bounded retry; without a Tailscale resolver it forgets the set.
// The caller must hold m.discoveryMu.
func (m *vpnDNSManager) tailscaleRoutesFor(configs []ctrld.VPNDNSConfig) []tailscaleRoute {
	fromRetry := m.tailscale.takeRetry()
	if m.discoverTailscaleRoutes == nil || !hasTailscaleResolver(configs) {
		m.tailscale.last = nil
		m.tailscale.stopRetry()
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), tailscaleLocalAPITimeout)
	defer cancel()
	routes, err := m.discoverTailscaleRoutes(ctx)
	if err != nil {
		mainLog.Load().Debug().Err(err).Msgf("Tailscale DNS routes unavailable; keeping %d last known routes and retrying", len(m.tailscale.last))
		retry := m.retryRefresh
		if retry == nil {
			retry = func() { m.Refresh(true) }
		}
		m.tailscale.scheduleRetry(fromRetry, retry)
		return m.tailscale.last
	}
	m.tailscale.last = routes
	m.tailscale.stopRetry()
	return routes
}

// Close stops background work of the manager and clears the server to adapter
// table it published, so queries stop binding to VPN adapters once intercept
// is torn down or the manager is replaced. It is safe on a nil manager.
func (m *vpnDNSManager) Close() {
	if m == nil {
		return
	}
	m.tailscale.close()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.closed && m.publishSources != nil {
		m.publishSources(nil)
	}
	m.closed = true
}

// withTailscaleRoutes adds the Tailscale DNS routes to configs. It looks up
// the interface of the routes' tunnel resolvers once per refresh, never per
// query, and returns what it found for each of them ("" when there is no
// route), for tunnelResolverRoutesChanged to compare against later. The caller
// must hold m.discoveryMu.
func (m *vpnDNSManager) withTailscaleRoutes(configs []ctrld.VPNDNSConfig) ([]ctrld.VPNDNSConfig, map[string]bool, map[netip.Addr]string) {
	routes := m.tailscaleRoutesFor(configs)
	resolvers := tailscaleTunnelResolvers(routes)
	var ifaces map[netip.Addr]string
	if len(resolvers) > 0 && m.tailscaleResolverInterfaces != nil {
		ifaces = m.tailscaleResolverInterfaces(resolvers)
	}
	out, added, offTunnel := withTailscaleRouteDomains(configs, routes, ifaces)
	if len(offTunnel) > 0 {
		mainLog.Load().Debug().Msgf("Tailscale DNS config: skipped %d routes whose port-53 resolvers are not routed through Tailscale: %s",
			len(offTunnel), tailscaleDomainList(offTunnel))
	}
	return out, added, resolverInterfaceSnapshot(resolvers, ifaces)
}

// resolverInterfaceSnapshot records the looked-up interface of each resolver,
// "" for one without a route. Nil when there are no tunnel resolvers.
func resolverInterfaceSnapshot(resolvers []netip.Addr, ifaces map[netip.Addr]string) map[netip.Addr]string {
	if len(resolvers) == 0 {
		return nil
	}
	snapshot := make(map[netip.Addr]string, len(resolvers))
	for _, ip := range resolvers {
		snapshot[ip] = ifaces[ip]
	}
	return snapshot
}

// tunnelResolverRoutesChanged looks up the tunnel resolvers of the applied
// Tailscale routes again and reports whether any of them is now reached on
// another interface, or gained or lost its route. A subnet route can come or
// go while the tunnel stays up (--accept-routes, the subnet router stops
// advertising), and no other network event reports that: a route kept after
// its resolver left the tunnel sends quad-100's forward back to ctrld in a
// loop. It does nothing, and looks up nothing, when no applied route has a
// tunnel resolver.
func (m *vpnDNSManager) tunnelResolverRoutesChanged() bool {
	if m == nil {
		return false
	}
	m.mu.RLock()
	snapshot := m.tunnelResolverIfaces
	lookup := m.tailscaleResolverInterfaces
	m.mu.RUnlock()
	if len(snapshot) == 0 || lookup == nil {
		return false
	}
	resolvers := make([]netip.Addr, 0, len(snapshot))
	for ip := range snapshot {
		resolvers = append(resolvers, ip)
	}
	slices.SortFunc(resolvers, netip.Addr.Compare)
	now := lookup(resolvers)
	for _, ip := range resolvers {
		if now[ip] != snapshot[ip] {
			mainLog.Load().Debug().Msgf("Tailscale DNS route resolver %s moved from interface %q to %q; refreshing VPN DNS",
				ip, snapshot[ip], now[ip])
			return true
		}
	}
	return false
}
