package cli

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/rs/zerolog"
	"tailscale.com/net/netmon"

	"github.com/Control-D-Inc/ctrld"
)

var vpnDNSSettlingEnabled = runtime.GOOS == "windows"

// vpnDNSExemption represents a VPN DNS server that needs pf/WFP exemption,
// including the interface it was discovered on. The interface is used on macOS
// to create interface-scoped pf exemptions that allow the VPN's local DNS
// handler (e.g., Tailscale's MagicDNS Network Extension) to receive queries
// from all processes — not just ctrld.
type vpnDNSExemption struct {
	Server     string // DNS server IP (e.g., "100.100.100.100")
	Interface  string // Interface name from scutil (e.g., "utun11"), may be empty
	IsExitMode bool   // True if this VPN is in exit/full-tunnel mode (all traffic routed through VPN)
}

// vpnDNSExemptFunc is called when VPN DNS servers change, to update
// the intercept layer (WFP/pf) to permit VPN DNS traffic.
type vpnDNSExemptFunc func(exemptions []vpnDNSExemption) error

// vpnDNSManager tracks active VPN DNS configurations and provides
// domain-to-upstream routing for VPN split DNS.
type vpnDNSManager struct {
	mu      sync.RWMutex
	configs []ctrld.VPNDNSConfig
	// Map of domain suffix → DNS servers for fast lookup
	routes map[string][]string
	// DNS servers from VPN interfaces that have no domain/suffix config.
	// These are NOT added to the global OS resolver. They're only used
	// as additional nameservers for queries that match split-DNS rules
	// (from ctrld config, AD domain, or VPN suffix config).
	domainlessServers []string
	// appliedExemptions advances only after the platform PF/WFP callback succeeds.
	// Keeping it separate from discovered configs makes failed rule updates retryable.
	appliedExemptions []vpnDNSExemption
	// retainedAfterEmptyDiscovery means Windows reported an empty VPN DNS
	// snapshot once while previous VPN DNS state existed. We keep that last-known
	// state for one guarded refresh cycle because Windows can briefly report an
	// intermediate empty adapter/DNS state after sleep/wake or reconnect.
	retainedAfterEmptyDiscovery bool
	// discoverVPNDNS is injected for tests so Refresh does not depend on the
	// runner host's real VPN/virtual adapter state.
	discoverVPNDNS func(context.Context) []ctrld.VPNDNSConfig
	// discoverTailscaleRoutes reads the Split DNS and App Connector suffixes
	// that Tailscale resolves internally and does not publish to the OS. Nil
	// where the OS already exposes them.
	discoverTailscaleRoutes func(context.Context) ([]tailscaleRoute, error)
	// tailscaleResolverInterfaces looks up, in the route table, the interface
	// that reaches each Tailscale route resolver outside the Tailscale range.
	// Nil looks up nothing, so routes that need it are left out.
	tailscaleResolverInterfaces func([]netip.Addr) map[netip.Addr]string
	// tunnelResolverIfaces is the interface of each tunnel resolver of the
	// applied Tailscale routes when they were applied ("" without a route).
	// Guarded by mu.
	tunnelResolverIfaces map[netip.Addr]string
	// tailscale keeps the last good Tailscale route set and the bounded retry
	// after a failed LocalAPI read.
	tailscale tailscaleRouteState
	// retryRefresh runs the refresh of a Tailscale route retry. The program
	// sets it to admit the refresh through its network activity gate, so a
	// retry never runs during shutdown. Nil means m.Refresh(true).
	retryRefresh func()
	// refreshStateMu keeps noisy network-change storms from running overlapping
	// full VPN DNS refreshes and retains one trailing refresh when an event arrives
	// during discovery so the newest OS state is not lost.
	refreshStateMu sync.Mutex
	refreshRunning bool
	refreshPending bool
	discoveryMu    sync.Mutex
	// repeats holds the last refresh summary. The manager has no prog, and a
	// network change storm runs one refresh per delta.
	repeats repeatLogger
	// Called when VPN DNS server list changes, to update intercept exemptions.
	onServersChanged vpnDNSExemptFunc
	// onRoutesChanged is called, with mu held, when a refresh changes the VPN
	// DNS routes or the domainless servers, so which server answers a name
	// changed. It must not block. Nil calls nothing.
	onRoutesChanged func()
	// publishSources publishes which VPN adapter lists each server, the
	// process-wide table that queries bind their source from
	// (ctrld.SetVPNDNSSources). Nil publishes nothing, as in tests that build a
	// manager directly.
	publishSources func([]ctrld.VPNDNSConfig)
	// closed is set by Close under mu. A closed manager no longer publishes,
	// so a refresh that finishes after Close cannot restore its table.
	closed bool
}

// vpnDNSRefreshKey names the repeat counter of the refresh summary.
const vpnDNSRefreshKey = "vpn_dns_refresh"

// newVPNDNSManager creates a new manager. Only call when dnsIntercept is active.
// exemptFunc is called whenever VPN DNS servers are discovered/changed, to update
// the OS-level intercept rules to permit ctrld's outbound queries to those IPs.
func newVPNDNSManager(exemptFunc vpnDNSExemptFunc) *vpnDNSManager {
	return &vpnDNSManager{
		routes:                      make(map[string][]string),
		discoverVPNDNS:              ctrld.DiscoverVPNDNS,
		discoverTailscaleRoutes:     discoverTailscaleRoutesFn,
		tailscaleResolverInterfaces: tailscaleResolverInterfacesFn,
		onServersChanged:            exemptFunc,
		publishSources:              ctrld.SetVPNDNSSources,
	}
}

// publishSourcesLocked publishes configs as the server to adapter table unless
// the manager is closed. m.mu must be held.
func (m *vpnDNSManager) publishSourcesLocked(configs []ctrld.VPNDNSConfig) {
	if !m.closed && m.publishSources != nil {
		m.publishSources(configs)
	}
}

// Refresh re-discovers VPN DNS configs from the OS.
// Called on network change events. Overlapping calls are coalesced into one
// trailing refresh so a newer OS snapshot is never silently discarded.
func (m *vpnDNSManager) Refresh(guardAgainstNoNameservers bool) {
	m.refreshStateMu.Lock()
	if m.refreshRunning {
		m.refreshPending = true
		m.refreshStateMu.Unlock()
		mainLog.Load().Debug().Msg("VPN DNS refresh already running, coalescing trailing refresh")
		return
	}
	m.refreshRunning = true
	m.refreshStateMu.Unlock()

	for {
		m.refreshOnce(guardAgainstNoNameservers)

		m.refreshStateMu.Lock()
		if m.refreshPending {
			m.refreshPending = false
			m.refreshStateMu.Unlock()
			guardAgainstNoNameservers = true
			continue
		}
		m.refreshRunning = false
		m.refreshStateMu.Unlock()
		return
	}
}

func (m *vpnDNSManager) refreshOnce(guardAgainstNoNameservers bool) {
	logger := mainLog.Load()
	m.discoveryMu.Lock()
	defer m.discoveryMu.Unlock()

	logger.Debug().Msg("Refreshing VPN DNS configurations")
	discoverVPNDNS := m.discoverVPNDNS
	if discoverVPNDNS == nil {
		discoverVPNDNS = ctrld.DiscoverVPNDNS
	}
	configs := discoverVPNDNS(context.Background())

	// Detect exit mode: if the default route goes through a VPN DNS interface,
	// the VPN is routing ALL traffic (exit node / full tunnel). This is more
	// reliable than scutil flag parsing because the routing table is the ground
	// truth for traffic flow, regardless of how the VPN presents itself in scutil.
	if dri, err := netmon.DefaultRouteInterface(); err == nil && dri != "" {
		for i := range configs {
			if configs[i].InterfaceName == dri {
				if !configs[i].IsExitMode {
					logger.Info().Msgf("VPN DNS on %s: default route interface match — EXIT MODE (route-based detection)", dri)
				}
				configs[i].IsExitMode = true
			}
		}
	}
	// Tailscale routes go in after exit mode is known: routes that need the
	// pf passthrough are skipped in exit mode.
	configs, tailscaleDomains, tunnelResolverIfaces := m.withTailscaleRoutes(configs)
	if len(tailscaleDomains) > 0 {
		logger.Debug().Msgf("Added %d Tailscale DNS routes -> Tailscale resolver", len(tailscaleDomains))
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if vpnDNSSettlingEnabled && len(configs) == 0 && guardAgainstNoNameservers && m.hasVPNDNSStateLocked() {
		if !m.retainedAfterEmptyDiscovery {
			exemptions := m.currentExemptionsLocked()
			m.retainedAfterEmptyDiscovery = true
			logger.Debug().Msgf(
				"VPN DNS discovery empty; retaining last-known VPN DNS state for one guarded refresh (%d domainless servers, %d exemptions)",
				len(m.domainlessServers), len(exemptions))
			if m.onServersChanged != nil {
				if err := m.onServersChanged(exemptions); err != nil {
					logger.Error().Err(err).Msg("Failed to re-apply retained VPN DNS exemptions")
				} else {
					m.appliedExemptions = append([]vpnDNSExemption(nil), exemptions...)
				}
			}
			return
		}
		logger.Debug().Msgf(
			"VPN DNS discovery still empty on next guarded refresh; clearing retained VPN DNS state (%d domainless servers)",
			len(m.domainlessServers))
	}

	// Any discovery path that does not return with retained state clears the
	// settling marker: non-empty discovery replaces old servers immediately, and
	// an unguarded/second empty discovery clears stale state below.
	m.retainedAfterEmptyDiscovery = false
	m.configs = configs
	m.tunnelResolverIfaces = tunnelResolverIfaces
	m.publishSourcesLocked(configs)
	prevRoutes, prevDomainless := m.routes, m.domainlessServers
	defer m.noteRoutesChangedLocked(prevRoutes, prevDomainless)

	// Build domain -> DNS servers mapping
	for _, config := range configs {
		logger.Debug().Msgf("Processing VPN interface %s with %d domains and %d servers",
			config.InterfaceName, len(config.Domains), len(config.Servers))
	}
	routes, shadowed := buildVPNDNSRoutes(configs)
	m.routes = routes
	for _, s := range shadowed {
		logger.Debug().Msgf("Ignoring scoped resolver %v on %s for %s: %v serves it for ordinary lookups",
			s.scopedServers, s.iface, s.domain, routes[s.domain])
	}
	for _, domain := range sortedRouteDomains(routes) {
		// Tailscale routes can number in the thousands; one summary line
		// above covers them.
		if !tailscaleDomains[domain] {
			logger.Debug().Msgf("Added VPN DNS route: %s -> %v", domain, routes[domain])
		}
	}

	// Collect unique VPN DNS exemptions (server + interface) for pf/WFP rules.
	type exemptionKey struct{ server, iface string }
	seen := make(map[exemptionKey]bool)
	var exemptions []vpnDNSExemption
	for _, config := range configs {
		for _, server := range config.Servers {
			key := exemptionKey{server, config.InterfaceName}
			if !seen[key] {
				seen[key] = true
				exemptions = append(exemptions, vpnDNSExemption{
					Server:     server,
					Interface:  config.InterfaceName,
					IsExitMode: config.IsExitMode,
				})
			}
		}
	}

	// Collect domain-less VPN DNS servers. These are NOT added to the global
	// OS resolver (that would pollute captive portal / DHCP flows). Instead,
	// they're stored separately and only used for queries that match existing
	// split-DNS rules (from ctrld config, AD domain, or VPN suffix config).
	var domainlessServers []string
	seen2 := make(map[string]bool)
	for _, config := range configs {
		if len(config.Domains) == 0 && len(config.Servers) > 0 {
			logger.Debug().Msgf("VPN interface %s has DNS servers but no domains, storing as split-rule fallback: %v",
				config.InterfaceName, config.Servers)
			for _, s := range config.Servers {
				if !seen2[s] {
					seen2[s] = true
					domainlessServers = append(domainlessServers, s)
				}
			}
		}
	}
	m.domainlessServers = domainlessServers

	summary := fmt.Sprintf("%d configs, %d routes, %d domainless servers, %d unique exemptions",
		len(m.configs), len(m.routes), len(m.domainlessServers), len(exemptions))
	if changed, repeats := m.repeats.changed(vpnDNSRefreshKey, summary); changed {
		logger.Debug().Uint64("repeats", repeats).Msgf("VPN DNS refresh completed: %s", summary)
	}

	// Update intercept rules only when desired exemptions differ from the last
	// successfully applied set. Failed PF/WFP callbacks remain retryable on the
	// next refresh even when discovery returns the same VPN DNS state.
	m.updateInterceptExemptionsIfChanged(logger, exemptions, "VPN DNS")
}

func (m *vpnDNSManager) updateInterceptExemptionsIfChanged(logger *zerolog.Logger, desired []vpnDNSExemption, reason string) {
	if m.onServersChanged == nil {
		return
	}
	if vpnDNSExemptionsEqual(m.appliedExemptions, desired) {
		logger.Debug().Msgf("VPN DNS exemptions unchanged after %s refresh; skipping intercept rule update", reason)
		return
	}
	if err := m.onServersChanged(desired); err != nil {
		logger.Error().Err(err).Msg("Failed to update intercept exemptions for VPN DNS servers")
		return
	}
	m.appliedExemptions = append([]vpnDNSExemption(nil), desired...)
}

// RefreshRoutesOnly re-discovers VPN DNS configs and updates ctrld's
// in-memory split-DNS routes. It applies intercept exemptions only when that set
// changes, while holding the shared discovery lane so a concurrent full refresh
// cannot commit a newer snapshot and then be overwritten by this one.
func (m *vpnDNSManager) RefreshRoutesOnly() (routes, domainlessServers, exemptions int) {
	logger := mainLog.Load()

	m.discoveryMu.Lock()
	defer m.discoveryMu.Unlock()

	logger.Debug().Msg("Refreshing VPN DNS route state only")
	discoverVPNDNS := m.discoverVPNDNS
	if discoverVPNDNS == nil {
		discoverVPNDNS = ctrld.DiscoverVPNDNS
	}
	configs := discoverVPNDNS(context.Background())

	if dri, err := netmon.DefaultRouteInterface(); err == nil && dri != "" {
		for i := range configs {
			if configs[i].InterfaceName == dri {
				configs[i].IsExitMode = true
			}
		}
	}
	configs, _, tunnelResolverIfaces := m.withTailscaleRoutes(configs)

	m.mu.Lock()
	defer m.mu.Unlock()

	m.retainedAfterEmptyDiscovery = false
	m.configs = configs
	m.tunnelResolverIfaces = tunnelResolverIfaces
	m.publishSourcesLocked(configs)
	prevRoutes, prevDomainless := m.routes, m.domainlessServers
	defer m.noteRoutesChangedLocked(prevRoutes, prevDomainless)
	m.routes, _ = buildVPNDNSRoutes(configs)

	var domainless []string
	seenDomainless := make(map[string]bool)
	for _, config := range configs {
		if len(config.Domains) == 0 && len(config.Servers) > 0 {
			for _, server := range config.Servers {
				if !seenDomainless[server] {
					seenDomainless[server] = true
					domainless = append(domainless, server)
				}
			}
		}
	}
	m.domainlessServers = domainless
	currentExemptions := m.currentExemptionsLocked()

	logger.Debug().Msgf("VPN DNS route-only refresh completed: %d configs, %d routes, %d domainless servers, %d exemptions",
		len(m.configs), len(m.routes), len(m.domainlessServers), len(currentExemptions))
	m.updateInterceptExemptionsIfChanged(logger, currentExemptions, "route-only VPN DNS")
	return len(m.routes), len(m.domainlessServers), len(currentExemptions)
}

// noteRoutesChangedLocked calls onRoutesChanged when the routes or the
// domainless servers differ from prevRoutes and prevDomainless. A refresh
// that finds the same state, which most do, calls nothing. m.mu must be held.
func (m *vpnDNSManager) noteRoutesChangedLocked(prevRoutes map[string][]string, prevDomainless []string) {
	if m.onRoutesChanged == nil || m.closed {
		return
	}
	if sameVPNDNSRoutes(prevRoutes, m.routes) && sameServerSet(prevDomainless, m.domainlessServers) {
		return
	}
	m.onRoutesChanged()
}

// sameVPNDNSRoutes reports whether a and b route every domain to the same
// set of servers. Nil and empty are the same. Order is ignored: discovery can
// list the same servers in another order, and an answer cached before that
// is still right, so it must not cost a flush.
func sameVPNDNSRoutes(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for domain, servers := range a {
		other, ok := b[domain]
		if !ok || !sameServerSet(servers, other) {
			return false
		}
	}
	return true
}

// sameServerSet reports whether a and b hold the same servers in any order.
func sameServerSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func (m *vpnDNSManager) markInterceptExemptionsApplied(applied []vpnDNSExemption) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if vpnDNSExemptionsEqual(m.currentExemptionsLocked(), applied) {
		m.appliedExemptions = append([]vpnDNSExemption(nil), applied...)
	}
}

func (m *vpnDNSManager) interceptExemptionsPending() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return !vpnDNSExemptionsEqual(m.appliedExemptions, m.currentExemptionsLocked())
}

func (m *vpnDNSManager) hasVPNDNSStateLocked() bool {
	return len(m.configs) > 0 || len(m.routes) > 0 || len(m.domainlessServers) > 0
}

func (m *vpnDNSManager) currentExemptionsLocked() []vpnDNSExemption {
	type key struct{ server, iface string }
	seen := make(map[key]bool)
	var exemptions []vpnDNSExemption
	for _, config := range m.configs {
		for _, server := range config.Servers {
			k := key{server, config.InterfaceName}
			if seen[k] {
				continue
			}
			seen[k] = true
			exemptions = append(exemptions, vpnDNSExemption{
				Server:     server,
				Interface:  config.InterfaceName,
				IsExitMode: config.IsExitMode,
			})
		}
	}
	return exemptions
}

// ShouldFailClosedAfterVPNDNSTransportFailure reports whether split-rule
// queries should fail closed instead of falling back to OS/public DNS after
// every candidate VPN DNS server failed before returning a DNS packet. This is
// Windows-only and only active while serving retained VPN DNS state from a
// guarded empty discovery, which is the short window where Windows can report
// VPN DNS before routes to those servers are usable after wake/reconnect.
func (m *vpnDNSManager) ShouldFailClosedAfterVPNDNSTransportFailure(domain string, servers []string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !vpnDNSSettlingEnabled || len(servers) == 0 || !m.retainedAfterEmptyDiscovery || !m.hasVPNDNSStateLocked() {
		return false
	}

	mainLog.Load().Debug().Msgf(
		"VPN DNS transport failed for %s while retained VPN DNS state is active; suppressing OS fallback for this query (servers=%v)",
		domain, servers)
	return true
}

// VPNDNSReachable records that a VPN DNS server returned a DNS response. The
// response may be negative (NXDOMAIN/SERVFAIL); the important signal is that
// the VPN DNS transport is reachable again.
func (m *vpnDNSManager) VPNDNSReachable() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.retainedAfterEmptyDiscovery {
		mainLog.Load().Debug().Msg("VPN DNS transport recovered; clearing retained-empty-discovery state")
	}
	m.retainedAfterEmptyDiscovery = false
}

// normalizeVPNDomain accepts OS suffix and Linux routing-domain spellings.
// The root alone is not a split-DNS route (including the Linux ~. catch-all).
// scopedRouteShadow records a scoped resolver's domain that a non-scoped
// resolver already serves, for logging.
type scopedRouteShadow struct {
	domain        string
	iface         string
	scopedServers []string
}

// buildVPNDNSRoutes maps each discovered domain to its DNS servers.
//
// A scoped resolver (macOS "for scoped queries") is used by the OS only for
// lookups bound to its interface. When a non-scoped resolver also claims the
// domain, ordinary lookups go to the non-scoped one, so ctrld must too: a home
// router handing out the company's domain must not take it from the VPN
// (customer report, ctrld v1.5.11). A scoped resolver still provides a route
// for a domain no non-scoped resolver claims, as before. Among resolvers of
// the same kind the last one wins, as before.
func buildVPNDNSRoutes(configs []ctrld.VPNDNSConfig) (map[string][]string, []scopedRouteShadow) {
	routes := make(map[string][]string)
	fromScoped := make(map[string]bool)
	var shadowed []scopedRouteShadow
	for _, config := range configs {
		for _, domain := range config.Domains {
			domain = normalizeVPNDomain(domain)
			if domain == "" {
				continue
			}
			if _, ok := routes[domain]; ok && config.Scoped && !fromScoped[domain] {
				shadowed = append(shadowed, scopedRouteShadow{domain, config.InterfaceName, config.Servers})
				continue
			}
			routes[domain] = append([]string{}, config.Servers...)
			fromScoped[domain] = config.Scoped
		}
	}
	return routes, shadowed
}

// sortedRouteDomains returns the route domains in a stable order for logging.
func sortedRouteDomains(routes map[string][]string) []string {
	domains := make([]string, 0, len(routes))
	for d := range routes {
		domains = append(domains, d)
	}
	sort.Strings(domains)
	return domains
}

func normalizeVPNDomain(domain string) string {
	domain = strings.TrimPrefix(domain, "~")
	domain = strings.TrimPrefix(domain, ".")
	return strings.ToLower(strings.TrimSuffix(domain, "."))
}

// UpstreamForDomain checks if the domain matches any VPN search domain.
// Returns VPN DNS servers if matched, nil otherwise.
func (m *vpnDNSManager) UpstreamForDomain(domain string) []string {
	if domain == "" {
		return nil
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	domain = strings.TrimSuffix(domain, ".")
	domain = strings.ToLower(domain)

	// Walk label boundaries from most to least specific. Map iteration order
	// must never choose a parent VPN's resolver over a matching child zone.
	for domain != "" {
		if servers, ok := m.routes[domain]; ok {
			return append([]string{}, servers...)
		}
		i := strings.IndexByte(domain, '.')
		if i < 0 {
			break
		}
		domain = domain[i+1:]
	}

	return nil
}

// DomainlessServers returns VPN DNS servers that have no associated domains.
// These should only be used for queries matching split-DNS rules, not for
// general OS resolver queries (to avoid polluting captive portal / DHCP flows).
func (m *vpnDNSManager) DomainlessServers() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string{}, m.domainlessServers...)
}

// CurrentServers returns the current set of unique VPN DNS server IPs.
func (m *vpnDNSManager) CurrentServers() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	seen := make(map[string]bool)
	var servers []string
	for _, ss := range m.routes {
		for _, s := range ss {
			if !seen[s] {
				seen[s] = true
				servers = append(servers, s)
			}
		}
	}
	return servers
}

// CurrentExemptions returns VPN DNS server + interface pairs for pf exemption rules.
func (m *vpnDNSManager) CurrentExemptions() []vpnDNSExemption {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.currentExemptionsLocked()
}

// Routes returns a copy of the current VPN DNS routes for debugging.
func (m *vpnDNSManager) Routes() map[string][]string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	routes := make(map[string][]string)
	for domain, servers := range m.routes {
		routes[domain] = append([]string{}, servers...)
	}
	return routes
}

// upstreamConfigFor creates a legacy upstream configuration for the given VPN DNS server.
func (m *vpnDNSManager) upstreamConfigFor(server string) *ctrld.UpstreamConfig {
	// Use net.JoinHostPort to correctly handle both IPv4 and IPv6 addresses.
	// Previously, the strings.Contains(":") check would skip appending ":53"
	// for IPv6 addresses (they contain colons), leaving a bare address like
	// "2a0d:6fc0:9b0:3600::1" which net.Dial rejects with "too many colons".
	// net.JoinHostPort produces "[2a0d:6fc0:9b0:3600::1]:53" as required.
	endpoint := net.JoinHostPort(server, "53")

	return &ctrld.UpstreamConfig{
		Name:     "VPN DNS",
		Type:     ctrld.ResolverTypeLegacy,
		Endpoint: endpoint,
		Timeout:  2000,
	}
}
