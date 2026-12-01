//go:build !windows

package cli

import "errors"

// startRecoveryDNSGuard is Windows only: the probe-first recovery that uses it
// runs on Windows only.
func startRecoveryDNSGuard() (func(), error) {
	return nil, errors.New("the recovery DNS guard is Windows only")
}
