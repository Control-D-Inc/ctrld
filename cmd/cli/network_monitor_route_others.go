//go:build !darwin

package cli

import (
	"io"

	"tailscale.com/net/netmon"
)

// startNetmonWaker is darwin only: netmon v1.104 skips no extra route socket
// messages on other platforms.
func startNetmonWaker(*netmon.Monitor, func(), func(string, ...any)) (io.Closer, error) {
	return nil, nil
}
