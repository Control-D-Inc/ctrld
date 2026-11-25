package cli

// networkBoundFlushOSCache flushes the mDNSResponder and directory services
// caches, so answers cached under the previous Network Bound state are asked
// again. The iOS sandbox cannot start a process.
func networkBoundFlushOSCache() {
	if isMobile() {
		return
	}
	if err := FlushDNSCache(); err != nil {
		mainLog.Load().Debug().Err(err).Msg("Network Bound: could not flush the OS DNS cache")
	}
}
