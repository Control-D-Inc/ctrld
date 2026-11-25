package cli

// interfaceDNSSuffixes returns the DNS suffixes of every resolver in
// "scutil --dns", scoped and unscoped: its search domains, and the match
// domain of a per-domain resolver. /etc/resolv.conf shows only the primary
// service, so a second interface or a VPN would be missed there, and a
// split-DNS VPN such as Tailscale publishes its domains as per-domain
// resolvers ("domain : x") rather than as search domains.
func interfaceDNSSuffixes() ([]interfaceDNSSuffix, error) {
	entries, err := runSCUtilDNSFn()
	if err != nil {
		return nil, err
	}
	return scutilDNSSuffixes(entries), nil
}
