//go:build !windows

package cli

// ipv6DefaultRouteInterface returns "". netmon reports the IPv4 default route
// only on Windows, so this fallback is for Windows.
func ipv6DefaultRouteInterface() (string, error) {
	return "", nil
}
