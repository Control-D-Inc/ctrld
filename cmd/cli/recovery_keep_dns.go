package cli

import (
	"context"
	"errors"
	"net"
	"runtime"
	"time"

	"github.com/Control-D-Inc/ctrld"
)

// A Standard-mode recovery used to start every network change by setting the
// adapter DNS back to DHCP, so that the OS resolver could read the new
// network's resolvers, and set it to ctrld again only after an upstream
// answered. Windows sends lookups made in that window to the network's
// resolver in plaintext, outside ctrld, even when the upstream answers at once
// (#768). On Windows, a network-change recovery now probes the upstream first
// and keeps ctrld's DNS settings when it answers.
//
// The DNS settings are still set back to DHCP in three cases:
//   - The upstream does not answer within networkChangeProbeFirstWindow. A
//     captive portal or an unreachable upstream needs the network's resolver.
//   - The network is IPv6-only, without CLAT, and Windows reports no resolver
//     for it. While the adapter DNS is ctrld's, Windows reports a resolver
//     learned from a router advertisement (RDNSS) nowhere, and NAT64
//     discovery (#761) needs that resolver. This reset runs behind the
//     recovery DNS guard (#772): WFP blocks DNS from every other process
//     until ctrld's settings are back, so nothing leaks while the adapter
//     DNS is DHCP.
//   - ctrld writes a non-loopback adapter DNS address: a machine address with
//     --rfc1918, or a LAN listener address. Windows then reports it as a
//     server, it can be the previous network's, and the DHCP lease is not
//     read (getDNSServers reads it only for a loopback-only adapter DNS).

// networkChangeProbeFirstWindow bounds the first upstream probe of a
// network-change recovery. checkUpstreamOnce waits up to the upstream's
// timeout, 1 s by default, and retries every checkUpstreamBackoffSleep, so
// the window holds about three attempts.
var networkChangeProbeFirstWindow = 5 * time.Second

// networkChangeProbeFirstFn reports whether a Standard-mode network-change
// recovery probes the upstream before it sets the DNS settings to DHCP. Only
// Windows does: the macOS #628 flow depends on the reset, and neither macOS
// nor Linux has been checked in the lab.
var networkChangeProbeFirstFn = func() bool { return runtime.GOOS == "windows" }

// resolverExposureWindow bounds how long the adapter DNS stays on DHCP while
// the guarded read waits for Windows to report the network's resolver.
var resolverExposureWindow = 3 * time.Second

// resolverExposurePoll is the gap between the reads of the guarded exposure.
var resolverExposurePoll = 100 * time.Millisecond

// recoveryDNSGuardLinger keeps the guard after ctrld's DNS settings are back.
// Windows retried a lookup to the network's resolver about 1 s after the
// settings were restored in the ctrld-qa lab (#772), so the guard outlasts
// that retry.
var recoveryDNSGuardLinger = 3 * time.Second

// startRecoveryDNSGuardFn installs the recovery DNS guard and returns the
// function that removes it. A test replaces it.
var startRecoveryDNSGuardFn = startRecoveryDNSGuard

// recoveryDNSGuardAfterFn runs the removal of the guard after the linger. A
// test replaces it.
var recoveryDNSGuardAfterFn = func(d time.Duration, f func()) { time.AfterFunc(d, f) }

// recoveryNetworkClassFn classifies the network for the resolver exposure
// check. A test replaces it.
var recoveryNetworkClassFn = currentDNS64NetworkClass

// needsResolverExposure reports whether ctrld must set the DNS settings to
// DHCP so that the OS reports the network's resolver: the network is
// IPv6-only, without CLAT, and no resolver was found. An error reading the
// network keeps the reset, as before.
func needsResolverExposure(systemNameservers []string) bool {
	if len(systemNameservers) > 0 {
		return false
	}
	hasUsableIPv4, hasCLAT, err := recoveryNetworkClassFn()
	if err != nil {
		mainLog.Load().Debug().Err(err).Msg("Network-change recovery: could not classify the network; exposing its resolvers")
		return true
	}
	return !hasUsableIPv4 && !hasCLAT
}

// probeBeforeDNSReset runs the first part of a Standard-mode network-change
// recovery on Windows. It reads the resolvers without changing the DNS
// settings, then probes the upstreams for up to networkChangeProbeFirstWindow.
// It returns the upstream that answered, or "" when the recovery must go on to
// set the DNS settings to DHCP. err is set only when the recovery itself was
// canceled.
func (p *prog) probeBeforeDNSReset(ctx context.Context, upstreams map[string]*ctrld.UpstreamConfig, diagnostic *recoveryDiagnostic) (recovered string, err error) {
	if !p.interfaceDNSLoopbackOnly() {
		journal(mainLog.Load().Info()).
			Msg("Network-change recovery: ctrld's DNS settings include a non-loopback address; setting DNS to DHCP to read the network's resolvers")
		return "", nil
	}
	_, systemNameservers := initializeOsResolverWithSystemNameserversFn(true, recoveryResolverReason)
	p.noteOSResolverRead(systemNameservers)
	if needsResolverExposure(systemNameservers) {
		if !p.exposeResolversBehindGuard(ctx) {
			return "", nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, networkChangeProbeFirstWindow)
	defer cancel()
	recovered, err = waitForUpstreamRecoveryFn(p, probeCtx, upstreams, diagnostic)
	if err == nil {
		journal(mainLog.Load().Info()).Str("upstream", journalUpstreamName(recovered)).
			Msg("Network-change recovery: upstream answered; keeping ctrld's DNS settings")
		return recovered, nil
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		mainLog.Load().Debug().Err(err).Msg("Network-change recovery: upstream probe failed")
	}
	journal(mainLog.Load().Info()).Dur("waited", networkChangeProbeFirstWindow).
		Msg("Network-change recovery: no upstream answered; setting DNS to DHCP")
	return "", nil
}

// interfaceDNSLoopbackOnly reports whether every address setDNS writes as the
// adapter DNS is a loopback address. Only then does the OS resolver read
// while ctrld's DNS settings stay in place leave out ctrld's own addresses
// and add the DHCP lease's servers instead.
//
// --rfc1918 is decided from the config, not from the machine's current
// addresses: after a move the adapter DNS can still hold the previous
// network's RFC1918 address while the new network gives the machine none
// (or has not assigned it yet), so the list setDNS would write now can be
// loopback only.
func (p *prog) interfaceDNSLoopbackOnly() bool {
	lc := p.cfg.FirstListener()
	if lc == nil {
		return false
	}
	if needRFC1918Listeners(lc) {
		return false
	}
	for _, ns := range p.interfaceDNSNameservers(lc) {
		ip := net.ParseIP(ns)
		if ip == nil || !ip.IsLoopback() {
			return false
		}
	}
	return true
}

// exposeResolversBehindGuard sets the adapter DNS to DHCP with the recovery
// DNS guard in place, reads the network's resolvers until Windows reports one
// or resolverExposureWindow passes, and sets ctrld's DNS settings again. It
// returns false when the guard could not be installed; the recovery then goes
// on with the unguarded reset, as before #772.
func (p *prog) exposeResolversBehindGuard(ctx context.Context) bool {
	stopGuard, err := startRecoveryDNSGuardFn()
	if err != nil {
		journal(mainLog.Load().Warn()).Err(err).
			Msg("Network-change recovery: IPv6-only network with no reported resolver; could not block DNS from other processes, setting DNS to DHCP to read it")
		return false
	}
	journal(mainLog.Load().Info()).
		Msg("Network-change recovery: IPv6-only network with no reported resolver; blocking DNS from other processes and setting DNS to DHCP to read it")
	recoveryResetDNSFn(p, false, false)

	var found []string
	deadline := time.Now().Add(resolverExposureWindow)
	for {
		_, ns := initializeOsResolverWithSystemNameserversFn(true, recoveryResolverReason)
		p.noteOSResolverRead(ns)
		if len(ns) > 0 {
			found = ns
			break
		}
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(resolverExposurePoll):
		}
	}

	// The settings go back on every path, including a canceled recovery, so
	// the guard never outlives a DHCP adapter DNS.
	recoverySetDNSFn(p, nil)
	recoveryDNSGuardAfterFn(recoveryDNSGuardLinger, func() {
		stopGuard()
		mainLog.Load().Debug().Msg("Network-change recovery: removed the recovery DNS guard")
	})
	if len(found) == 0 {
		journal(mainLog.Load().Warn()).Dur("waited", resolverExposureWindow).
			Msg("Network-change recovery: no resolver reported after setting DNS to DHCP; ctrld's DNS settings are back")
	} else {
		journal(mainLog.Load().Info()).Strs("nameservers", found).
			Msg("Network-change recovery: read the network's resolvers; ctrld's DNS settings are back")
	}
	return true
}
