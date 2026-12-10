package cli

import (
	"time"

	"tailscale.com/net/netmon"

	"github.com/Control-D-Inc/ctrld/internal/router"
)

// A link can go down after the default route has already moved to another
// one: a laptop on Wi-Fi plugs in a USB tether, which takes the route, and
// Wi-Fi is turned off a few seconds later. handleNetworkChange ignores that
// change, because no link came up or changed its addresses and the default
// route stayed where it was. The OS resolver then kept the nameservers the
// gone link supplied until the next accepted change, which can be minutes
// later. On Linux the Wi-Fi network's 10.10.10.1 and 76.76.2.22 stayed for
// about 8 minutes on the tether, and with a Network Bound profile off the
// organization network every lookup went to them, 76.76.2.22 being a Control
// D resolver (#779).

// osResolverReasonLinkDown is the journal reason of the read after a link
// that was in use went down.
const osResolverReasonLinkDown = "link_down"

// linkDownOSResolverRecheck is how long after a link goes down the OS resolver
// is read a second time. The system can publish the remaining links'
// nameservers a moment after the kernel reports the link down (on Linux,
// systemd-resolved rewrites its resolv.conf after the link state changes).
const linkDownOSResolverRecheck = 3 * time.Second

// Tests replace these.
var (
	linkDownOSResolverReadFn  = (*prog).readOSResolverAfterLinkDown
	linkDownOSResolverAfterFn = time.AfterFunc
)

// lostUsableLink reports whether a valid interface that was up with a usable
// address in old is down, gone, or without a usable address in new.
func lostUsableLink(old, new *netmon.State, valid map[string]struct{}) bool {
	if old == nil || new == nil {
		return false
	}
	for name := range valid {
		oldIface, ok := old.Interface[name]
		if !ok || !oldIface.IsUp() || len(filterUsableIPs(old.InterfaceIPs[name])) == 0 {
			continue
		}
		newIface, ok := new.Interface[name]
		if !ok || !newIface.IsUp() || len(filterUsableIPs(new.InterfaceIPs[name])) == 0 {
			return true
		}
	}
	return false
}

// readOSResolverAfterLinkDown reads the nameservers of the links that remain,
// at once and again after linkDownOSResolverRecheck. A read that finds none
// keeps the current list, like every other quick read.
func (p *prog) readOSResolverAfterLinkDown() {
	if router.Name() != "" {
		// Routers run no recovery and read their nameservers elsewhere.
		return
	}
	read := func() {
		ns := initializeOsResolverQuick(osResolverReasonLinkDown)
		p.noteOSResolverRead(ns)
		mainLog.Load().Debug().Msgf("Link down: OS resolver nameservers: %v", ns)
	}
	read()
	linkDownOSResolverAfterFn(linkDownOSResolverRecheck, func() {
		if !p.beginNetworkActivity() {
			return
		}
		defer p.netMonitorWG.Done()
		read()
	})
}
