// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

// ctrld: this fork does not include upstream manager.go (the MagicDNS
// Manager). This file holds the declarations from upstream manager.go that the
// forked OS configurators use, copied as is except for the health warnable code,
// which has the "ctrld-" prefix like the other warnables in this fork.

import (
	"errors"
	"fmt"
	"time"

	"tailscale.com/health"
)

var (
	// errEmptyBaseConfig is returned by compileConfig when the OS has no
	// upstream resolvers to forward the default route to. See
	// https://github.com/tailscale/tailscale/issues/20341
	errEmptyBaseConfig = errors.New("no upstream resolvers in OS base config")
)

var osConfigurationSetWarnable = health.Register(&health.Warnable{
	Code:  "ctrld-dns-set-os-config-failed",
	Title: "Failed to set system DNS configuration",
	Text: func(args health.Args) string {
		return fmt.Sprintf("Tailscale failed to set the DNS configuration of your device: %v", args[health.ArgError])
	},
	Severity:  health.SeverityMedium,
	DependsOn: []*health.Warnable{health.NetworkStatusWarnable},
})

// TrampleDNS is an event indicating we detected that DNS config was
// overwritten by another process.
type TrampleDNS struct {
	LastTrample       time.Time
	TramplesInTimeout int64
}
