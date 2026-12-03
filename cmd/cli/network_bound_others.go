//go:build unix && !darwin && !linux

package cli

// interfaceDNSSuffixes returns the search list of the system resolver.
func interfaceDNSSuffixes() ([]interfaceDNSSuffix, error) {
	sds, err := searchDomains()
	if err != nil {
		return nil, err
	}
	out := make([]interfaceDNSSuffix, 0, len(sds))
	for _, d := range sds {
		out = append(out, interfaceDNSSuffix{Suffix: string(d)})
	}
	return out, nil
}
