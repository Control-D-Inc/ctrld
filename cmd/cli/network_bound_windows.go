package cli

import (
	"fmt"
	"syscall"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// interfaceDNSSuffixes returns the DNS suffixes of every adapter that is up,
// VPN adapters included. A DHCP-assigned office suffix is the adapter's
// connection-specific suffix (DNSSuffix); the supplemental list
// (FirstDNSSuffix) holds suffixes registered through the DNS Client API, as
// Tailscale does. Both count.
func interfaceDNSSuffixes() ([]interfaceDNSSuffix, error) {
	aas, err := winipcfg.GetAdaptersAddresses(syscall.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return nil, fmt.Errorf("winipcfg.GetAdaptersAddresses: %w", err)
	}
	var out []interfaceDNSSuffix
	for _, aa := range aas {
		if aa.OperStatus != winipcfg.IfOperStatusUp || aa.IfType == winipcfg.IfTypeSoftwareLoopback {
			continue
		}
		name := aa.FriendlyName()
		if s := aa.DNSSuffix(); s != "" {
			out = append(out, interfaceDNSSuffix{Interface: name, Suffix: s})
		}
		for sd := aa.FirstDNSSuffix; sd != nil; sd = sd.Next {
			out = append(out, interfaceDNSSuffix{Interface: name, Suffix: sd.String()})
		}
	}
	return out, nil
}
