package cli

import (
	"time"
)

// A Tailscale route to a subnet-routed resolver is taken only while the route
// table sends that resolver to the Tailscale interface (withTailscaleRoutes).
// Routes can change while the tunnel stays up: --accept-routes is turned off,
// or the subnet router stops advertising the subnet. netmon's state has no
// routes, so no network change callback runs, and the route would keep going
// to quad-100, whose forward now leaves on the LAN where pf sends it back to
// ctrld. Two things look the resolvers up again: a route table change seen on
// the route socket (darwin), and the pf watchdog as a bounded backstop for a
// missed message.

// tunnelResolverRecheckDelay coalesces the burst of route socket messages one
// change makes into one lookup.
const tunnelResolverRecheckDelay = time.Second

// routeChangeNotifier is a monitor that reports route table changes.
type routeChangeNotifier interface {
	RegisterRouteChangeCallback(func()) func()
}

// scheduleTunnelResolverRecheck runs recheckTunnelResolverRoutes once, after
// tunnelResolverRecheckDelay, for any number of calls inside that delay.
func (p *prog) scheduleTunnelResolverRecheck() {
	p.tunnelResolverRecheckMu.Lock()
	defer p.tunnelResolverRecheckMu.Unlock()
	if p.tunnelResolverRecheckTimer != nil {
		return
	}
	p.tunnelResolverRecheckTimer = time.AfterFunc(tunnelResolverRecheckDelay, func() {
		p.tunnelResolverRecheckMu.Lock()
		p.tunnelResolverRecheckTimer = nil
		p.tunnelResolverRecheckMu.Unlock()
		p.recheckTunnelResolverRoutes()
	})
}

// recheckTunnelResolverRoutes refreshes VPN DNS when a tunnel resolver of the
// applied Tailscale routes is now reached on another interface. Like other
// background refreshes it is admitted through the network activity gate, and
// it leaves pf alone while a VPN's ruleset is settling: the watchdog retries.
func (p *prog) recheckTunnelResolverRoutes() {
	if !p.beginNetworkActivity() {
		return
	}
	defer p.netMonitorWG.Done()
	if p.pfStabilizing.Load() {
		return
	}
	p.vpnDNSJournalMu.Lock()
	m := p.vpnDNS
	p.vpnDNSJournalMu.Unlock()
	if m.tunnelResolverRoutesChanged() {
		m.Refresh(true)
	}
}
