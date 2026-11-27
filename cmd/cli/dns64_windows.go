package cli

import (
	"golang.org/x/sys/windows"
	"tailscale.com/net/netmon"
)

// ipv6DefaultRouteInterface returns the interface of the lowest-metric IPv6
// default route. netmon.DefaultRouteInterface reports the IPv4 default route
// only on Windows, so an IPv6-only network has no default-route interface
// there.
func ipv6DefaultRouteInterface() (string, error) {
	iface, err := netmon.GetWindowsDefault(windows.AF_INET6)
	if err != nil {
		return "", err
	}
	if iface == nil {
		return "", nil
	}
	return iface.FriendlyName(), nil
}
