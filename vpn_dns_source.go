package ctrld

import (
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
)

// vpnDNSAdapter is an adapter whose DNS settings list a VPN DNS server.
type vpnDNSAdapter struct {
	name  string
	addrs []netip.Addr
}

// vpnDNSSources maps a VPN DNS server address to the adapters whose DNS
// settings list it, in discovery order.
var vpnDNSSources atomic.Pointer[map[netip.Addr][]vpnDNSAdapter]

// SetVPNDNSSources replaces the record of which adapter each VPN DNS server
// belongs to. A query to such a server then leaves from that adapter when the
// route to the server would not (see vpnDNSSourceFor).
//
// A config without Addresses is skipped, so this only has an effect where VPN
// DNS discovery reports adapter addresses, which is Windows.
func SetVPNDNSSources(configs []VPNDNSConfig) {
	table := make(map[netip.Addr][]vpnDNSAdapter)
	for _, c := range configs {
		if len(c.Addresses) == 0 {
			continue
		}
		adapter := vpnDNSAdapter{name: c.InterfaceName, addrs: slices.Clone(c.Addresses)}
		for _, s := range c.Servers {
			addr, err := netip.ParseAddr(s)
			if err != nil || addr.Zone() != "" {
				continue
			}
			addr = addr.Unmap()
			if slices.ContainsFunc(table[addr], func(a vpnDNSAdapter) bool { return a.name == adapter.name }) {
				continue
			}
			table[addr] = append(table[addr], adapter)
		}
	}
	vpnDNSSources.Store(&table)
}

// vpnDNSSourceFor returns the source address for a query to server, and the
// name of the adapter it belongs to, when server is a VPN DNS server and the
// route to it leaves from an adapter that does not list it.
//
// The Windows DNS Client sends a query from the adapter that lists the server.
// A route lookup can instead pick the physical address, for example when an
// IPsec tunnel carries traffic by its source address rather than by a route,
// and the tunnel then drops the query. When the route already leaves from an
// adapter that lists the server, nil is returned and the route is kept: it
// reaches the server the same way the DNS Client would.
//
// nil is also returned when server is not a VPN DNS server or the adapter has
// no address of the server's family.
func vpnDNSSourceFor(server string, routeSource func(string) net.IP) (net.IP, string) {
	table := vpnDNSSources.Load()
	if table == nil || len(*table) == 0 {
		return nil, ""
	}
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		return nil, ""
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return nil, ""
	}
	addr = addr.Unmap()
	adapters := (*table)[addr]
	if len(adapters) == 0 {
		return nil, ""
	}
	if routeSource != nil {
		if routed, ok := netip.AddrFromSlice(routeSource(server)); ok {
			routed = routed.Unmap()
			for _, a := range adapters {
				if slices.Contains(a.addrs, routed) {
					return nil, ""
				}
			}
		}
	}
	for _, a := range adapters {
		for _, src := range a.addrs {
			if src.Is4() == addr.Is4() {
				return net.IP(src.AsSlice()), a.name
			}
		}
	}
	return nil, ""
}

// vpnDNSSourceAddrs returns the addresses of ips that a query can leave from:
// unicast, not loopback or link-local, with IPv4-mapped addresses unmapped.
func vpnDNSSourceAddrs(ips []net.IP) []netip.Addr {
	var addrs []netip.Addr
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() || slices.Contains(addrs, addr) {
			continue
		}
		addrs = append(addrs, addr)
	}
	return addrs
}
