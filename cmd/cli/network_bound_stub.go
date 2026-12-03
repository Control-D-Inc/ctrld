//go:build !unix && !windows

package cli

// interfaceDNSSuffixes has no source of DNS suffixes on this platform, so a
// Network Bound profile is never detected as on the network.
func interfaceDNSSuffixes() ([]interfaceDNSSuffix, error) {
	return nil, nil
}
