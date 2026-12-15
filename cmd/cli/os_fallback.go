package cli

// noOSFallbackUpstreams reports whether every upstream serving a query is set
// with os_fallback = false.
//
// proxy() uses this to keep such a query off the OS resolver: off the
// OS-resolver catch-all after the upstreams fail, and out of the recovery
// bypass in Intercept mode. The OS resolver can use a public nameserver, so a
// private name meant for a private upstream (a Tailscale MagicDNS name, a home
// lab or corporate suffix) could leak to it, and the client could get and cache
// a public NXDOMAIN. The query gets SERVFAIL instead. The failure also does not
// start the endpoint-wide recovery flow, which exists for the loss of general
// DNS, not for one unavailable private upstream.
//
// A query that any other upstream also serves keeps the usual behaviour, as
// does a query with no upstream (it goes to the OS resolver itself).
func (p *prog) noOSFallbackUpstreams(upstreams []string) bool {
	if len(upstreams) == 0 {
		return false
	}
	configs := p.upstreamConfigsFromUpstreamNumbers(upstreams)
	if len(configs) != len(upstreams) {
		return false
	}
	for _, uc := range configs {
		if uc == nil || uc.AllowsOSFallback() {
			return false
		}
	}
	return true
}
