//go:build darwin

package ctrld

import (
	"bufio"
	"context"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// DiscoverVPNDNS discovers DNS servers and search domains from VPN interfaces on macOS.
// Parses `scutil --dns` output to find VPN resolver configurations.
func DiscoverVPNDNS(ctx context.Context) []VPNDNSConfig {
	if isMobile() {
		return nil
	}
	logger := *ProxyLogger.Load()

	Log(ctx, logger.Debug(), "Discovering VPN DNS configurations on macOS")

	cmd := exec.CommandContext(ctx, "scutil", "--dns")
	output, err := cmd.Output()
	if err != nil {
		Log(ctx, logger.Error().Err(err), "Failed to execute scutil --dns")
		return nil
	}

	return parseScutilOutput(ctx, string(output))
}

// parseScutilOutput parses the output of `scutil --dns` to extract VPN DNS configurations.
func parseScutilOutput(ctx context.Context, output string) []VPNDNSConfig {
	logger := *ProxyLogger.Load()

	Log(ctx, logger.Debug(), "Parsing scutil --dns output")

	resolverBlockRe := regexp.MustCompile(`resolver #(\d+)`)
	searchDomainRe := regexp.MustCompile(`search domain\[\d+\] : (.+)`)
	// Matches singular "domain : value" entries (e.g., Tailscale per-domain resolvers).
	singleDomainRe := regexp.MustCompile(`^domain\s+:\s+(.+)`)
	nameserverRe := regexp.MustCompile(`nameserver\[\d+\] : (.+)`)
	ifIndexRe := regexp.MustCompile(`if_index : (\d+) \((.+)\)`)

	var vpnConfigs []VPNDNSConfig
	var currentResolver *resolverInfo
	var allResolvers []resolverInfo

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		if match := resolverBlockRe.FindStringSubmatch(line); match != nil {
			if currentResolver != nil {
				allResolvers = append(allResolvers, *currentResolver)
			}
			resolverNum, _ := strconv.Atoi(match[1])
			currentResolver = &resolverInfo{
				Number: resolverNum,
			}
			continue
		}

		if currentResolver == nil {
			continue
		}

		if match := searchDomainRe.FindStringSubmatch(line); match != nil {
			domain := strings.TrimSpace(match[1])
			if domain != "" {
				currentResolver.Domains = append(currentResolver.Domains, domain)
				currentResolver.SearchDomains = append(currentResolver.SearchDomains, domain)
			}
			continue
		}

		// Parse singular "domain : value" (used by Tailscale per-domain resolvers).
		if match := singleDomainRe.FindStringSubmatch(line); match != nil {
			domain := strings.TrimSpace(match[1])
			if domain != "" {
				currentResolver.Domains = append(currentResolver.Domains, domain)
				currentResolver.MatchDomains = append(currentResolver.MatchDomains, domain)
			}
			continue
		}

		if match := nameserverRe.FindStringSubmatch(line); match != nil {
			server := strings.TrimSpace(match[1])
			if ip := net.ParseIP(server); ip != nil && !ip.IsLoopback() {
				currentResolver.Servers = append(currentResolver.Servers, server)
			}
			continue
		}

		if match := ifIndexRe.FindStringSubmatch(line); match != nil {
			currentResolver.InterfaceName = strings.TrimSpace(match[2])
			continue
		}

		if strings.HasPrefix(line, "flags") {
			if idx := strings.Index(line, ":"); idx >= 0 {
				currentResolver.Flags = strings.TrimSpace(line[idx+1:])
			}
			continue
		}
	}

	if currentResolver != nil {
		allResolvers = append(allResolvers, *currentResolver)
	}

	localSearchDomains := localNetworkSearchDomains(ctx, allResolvers)
	for _, resolver := range allResolvers {
		ifaceName, domainless := defaultTunnelResolver(ctx, &resolver, localSearchDomains)
		if !domainless {
			if !isSplitDNSResolver(ctx, &resolver) {
				continue
			}
			ifaceName = resolverInterface(ctx, &resolver)
		}

		config := VPNDNSConfig{
			InterfaceName: ifaceName,
			Servers:       resolver.Servers,
			Domains:       resolver.Domains,
			Scoped:        resolver.Scoped(),
		}
		if domainless {
			// The VPN named no domains of its own; the search domains it
			// carries came from the local network.
			config.Domains = nil
			// This is the system's default resolver, so the VPN carries
			// every lookup and its interface must stay intercepted.
			config.IsExitMode = true
		}

		vpnConfigs = append(vpnConfigs, config)

		Log(ctx, logger.Debug(), "Found VPN DNS config - Interface: %s, Servers: %v, Domains: %v",
			config.InterfaceName, config.Servers, config.Domains)
	}

	// Detect exit mode: if a VPN DNS server IP also appears as the system's default
	// resolver (no search domains, no Supplemental flag), the VPN is routing ALL traffic
	// (not just specific domains). In exit mode, ctrld must continue intercepting DNS
	// on the VPN interface to enforce its profile on all queries.
	defaultResolverIPs := make(map[string]bool)
	for _, resolver := range allResolvers {
		if len(resolver.Servers) > 0 && len(resolver.Domains) == 0 &&
			!strings.Contains(resolver.Flags, "Supplemental") &&
			!strings.Contains(resolver.Flags, "Scoped") {
			for _, server := range resolver.Servers {
				defaultResolverIPs[server] = true
			}
		}
	}
	for i := range vpnConfigs {
		for _, server := range vpnConfigs[i].Servers {
			if defaultResolverIPs[server] {
				vpnConfigs[i].IsExitMode = true
				Log(ctx, logger.Info(), "VPN DNS config on %s detected as EXIT MODE — server %s is also the system default resolver",
					vpnConfigs[i].InterfaceName, server)
				break
			}
		}
	}

	Log(ctx, logger.Debug(), "VPN DNS discovery completed: found %d VPN interfaces", len(vpnConfigs))
	return vpnConfigs
}

// resolverInterface returns the interface a resolver entry belongs to. When
// scutil doesn't provide if_index (common with Tailscale MagicDNS per-domain
// resolvers, and with VPN clients such as GlobalProtect that register their DNS
// without an interface), it looks up the outbound interface from the routing
// table. This is needed for interface-scoped pf exemptions, and to tell a VPN's
// resolver from the local network's.
func resolverInterface(ctx context.Context, resolver *resolverInfo) string {
	if resolver.InterfaceName != "" || len(resolver.Servers) == 0 {
		return resolver.InterfaceName
	}
	logger := *ProxyLogger.Load()
	ifaceName := routeInterfaceForIP(ctx, resolver.Servers[0])
	if ifaceName != "" {
		Log(ctx, logger.Debug(), "Resolver #%d: resolved interface %q from routing table for %s",
			resolver.Number, ifaceName, resolver.Servers[0])
	}
	return ifaceName
}

// routeInterfaceForIP is resolveInterfaceForIP, replaceable in tests.
var routeInterfaceForIP = resolveInterfaceForIP

// defaultTunnelResolver reports whether a resolver entry is the system's
// default resolver set by a VPN that names no DNS domains of its own, and
// returns its interface.
//
// Some VPN clients (GlobalProtect is the field case) set their DNS servers as
// the system's default resolver without naming any domains. ctrld cannot route
// by suffix to such a resolver, but it must still know these servers belong to
// the VPN: otherwise the OS resolver treats them like the local network's DNS,
// and a home router or hotspot that answers first wins for internal names that
// also exist publicly. Windows keeps these servers as domain-less VPN DNS; this
// is the macOS equivalent.
//
// The default resolver is the first entry of the main section, and it has no
// match domain ("domain : x"). It qualifies when its servers route through a
// tunnel interface and every search domain it lists is one the local network
// handed out (localSearchDomains): macOS keeps the Wi-Fi network's DHCP search
// domain, such as "lan" from a home router, on the default resolver after the
// VPN takes it over. A search domain the VPN pushed itself makes the entry an
// ordinary split-DNS resolver instead. The Supplemental flag is not checked:
// macOS sets it on a default resolver a VPN registers with an empty match
// domain, and still uses that resolver for every lookup (/etc/resolv.conf).
//
// Scoped entries, later main-section entries, and the local network's own
// resolver (routed over a physical interface) never qualify.
func defaultTunnelResolver(ctx context.Context, resolver *resolverInfo, localSearchDomains map[string]bool) (string, bool) {
	if resolver.Number != 1 || resolver.Scoped() || len(resolver.Servers) == 0 || len(resolver.MatchDomains) != 0 {
		return "", false
	}
	for _, d := range resolver.SearchDomains {
		if !localSearchDomains[normalizeSearchDomain(d)] {
			return "", false
		}
	}
	ifaceName := resolverInterface(ctx, resolver)
	if !isTunnelInterfaceName(ifaceName) {
		return "", false
	}
	logger := *ProxyLogger.Load()
	Log(ctx, logger.Debug(), "Resolver #%d: domain-less VPN DNS resolver — interface: %q, servers: %v, local network search domains: %v",
		resolver.Number, ifaceName, resolver.Servers, resolver.SearchDomains)
	return ifaceName, true
}

// localNetworkSearchDomains returns the search domains of the scoped resolvers
// on physical interfaces: the domains the local network handed out.
func localNetworkSearchDomains(ctx context.Context, resolvers []resolverInfo) map[string]bool {
	domains := make(map[string]bool)
	for i := range resolvers {
		r := &resolvers[i]
		if !r.Scoped() || r.InterfaceName == "" || isTunnelInterfaceName(r.InterfaceName) {
			continue
		}
		for _, d := range r.SearchDomains {
			domains[normalizeSearchDomain(d)] = true
		}
	}
	return domains
}

func normalizeSearchDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// isTunnelInterfaceName reports whether name is a macOS tunnel interface:
// utun (Network Extension and WireGuard VPNs), ipsec (built-in IKEv2/IPsec),
// or ppp (L2TP/PPTP).
func isTunnelInterfaceName(name string) bool {
	for _, prefix := range []string{"utun", "ipsec", "ppp"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// resolveInterfaceForIP uses the macOS routing table to determine which network
// interface would be used to reach the given IP address. This is a fallback for
// when scutil --dns doesn't include if_index in the resolver entry (common with
// Tailscale MagicDNS per-domain resolvers).
//
// Runs: route -n get <ip> and parses the "interface:" line from the output.
// Returns empty string on any error (callers should treat as "unknown interface").
func resolveInterfaceForIP(ctx context.Context, ip string) string {
	logger := *ProxyLogger.Load()

	cmd := exec.CommandContext(ctx, "route", "-n", "get", ip)
	output, err := cmd.Output()
	if err != nil {
		Log(ctx, logger.Debug(), "route -n get %s failed: %v", ip, err)
		return ""
	}

	// Parse "interface: utun11" from route output.
	for _, line := range strings.Split(string(output), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			iface := strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
			if iface != "" && iface != "lo0" {
				return iface
			}
		}
	}
	return ""
}

type resolverInfo struct {
	Number        int
	InterfaceName string
	Servers       []string
	Domains       []string // SearchDomains and MatchDomains, in scutil order
	SearchDomains []string // "search domain[n] : x"
	MatchDomains  []string // "domain : x"
	Flags         string   // Raw flags line (e.g., "Supplemental, Request A records")
}

// Scoped reports whether macOS uses this resolver only for lookups bound to
// its interface. Every entry under "DNS configuration (for scoped queries)"
// carries the Scoped flag.
func (r *resolverInfo) Scoped() bool {
	for _, f := range strings.Split(r.Flags, ",") {
		if strings.TrimSpace(f) == "Scoped" {
			return true
		}
	}
	return false
}

// isSplitDNSResolver reports whether a scutil --dns resolver entry represents a
// split DNS configuration that ctrld should forward to. Any resolver with both
// non-loopback DNS servers and search domains qualifies — this covers VPN adapters
// (F5, Tailscale, Cisco AnyConnect, etc.) and any other virtual interface that
// registers search domains (e.g., corporate proxies, containers).
//
// We intentionally avoid heuristics about interface names or domain suffixes:
// if an interface declares "these domains resolve via these servers," we honor it.
// The only exclusions are mDNS entries (bare ".local" without an interface binding).
//
// Note: loopback servers are already filtered out during parsing in parseScutilOutput.
func isSplitDNSResolver(ctx context.Context, resolver *resolverInfo) bool {
	logger := *ProxyLogger.Load()

	// Must have both DNS servers and search domains to be a useful split DNS route.
	if len(resolver.Servers) == 0 || len(resolver.Domains) == 0 {
		Log(ctx, logger.Debug(), "Resolver #%d: skipping — no servers (%d) or no domains (%d)",
			resolver.Number, len(resolver.Servers), len(resolver.Domains))
		return false
	}

	// Skip multicast DNS entries. scutil --dns shows a resolver for ".local" that
	// handles mDNS — it has no interface binding and the sole domain is "local".
	// Real VPN entries with ".local" suffix (e.g., "corp.example.com") will have an
	// interface name or additional domains.
	if len(resolver.Domains) == 1 {
		domain := strings.ToLower(strings.TrimSpace(resolver.Domains[0]))
		if domain == "local" || domain == ".local" {
			Log(ctx, logger.Debug(), "Resolver #%d: skipping — mDNS resolver", resolver.Number)
			return false
		}
	}

	Log(ctx, logger.Debug(), "Resolver #%d: split DNS resolver — interface: %q, servers: %v, domains: %v",
		resolver.Number, resolver.InterfaceName, resolver.Servers, resolver.Domains)
	return true
}
