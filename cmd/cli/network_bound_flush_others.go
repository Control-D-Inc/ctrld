//go:build !windows && !darwin

package cli

// networkBoundFlushOSCache does nothing here: ctrld does not manage an OS DNS
// cache on this platform.
func networkBoundFlushOSCache() {}
