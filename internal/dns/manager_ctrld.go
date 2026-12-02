// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package dns

// ctrld: this fork does not include upstream manager.go (the MagicDNS
// Manager). This file holds the declarations from upstream manager.go that the
// forked OS configurators use, copied as is. The health warnable from upstream
// manager.go, osConfigurationSetWarnable, is in resolved.go, its only user.

import (
	"errors"
	"time"
)

var (
	// errEmptyBaseConfig is returned by compileConfig when the OS has no
	// upstream resolvers to forward the default route to. See
	// https://github.com/tailscale/tailscale/issues/20341
	errEmptyBaseConfig = errors.New("no upstream resolvers in OS base config")
)

// TrampleDNS is an event indicating we detected that DNS config was
// overwritten by another process.
type TrampleDNS struct {
	LastTrample       time.Time
	TramplesInTimeout int64
}
