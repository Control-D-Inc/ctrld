//go:build !darwin

package cli

import "net/netip"

// tailscaleResolverInterfacesFn is nil off macOS: Tailscale DNS routes are read
// from the LocalAPI on macOS only.
var tailscaleResolverInterfacesFn func([]netip.Addr) map[netip.Addr]string
