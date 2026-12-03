package cli

// networkBoundFlushOSCache flushes the Windows DNS Client cache, so answers
// cached under the previous Network Bound state are asked again.
func networkBoundFlushOSCache() {
	flushDNSCacheOnly()
}
