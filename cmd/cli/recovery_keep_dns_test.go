package cli

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Control-D-Inc/ctrld"
)

// newProbeFirstHarness is the Standard-mode harness with the Windows
// probe-first flow of #768 turned on. The network reads as dual-stack and
// Windows reports a resolver, unless a test changes them.
func newProbeFirstHarness(t *testing.T) *standardRecoveryHarness {
	t.Helper()
	h := newStandardRecoveryHarness(t)
	oldProbeFirst, oldClass, oldWindow := networkChangeProbeFirstFn, recoveryNetworkClassFn, networkChangeProbeFirstWindow
	oldRFC1918, oldRFC1918Addrs := rfc1918, rfc1918AddressesFn
	t.Cleanup(func() {
		networkChangeProbeFirstFn, recoveryNetworkClassFn, networkChangeProbeFirstWindow = oldProbeFirst, oldClass, oldWindow
		rfc1918, rfc1918AddressesFn = oldRFC1918, oldRFC1918Addrs
	})
	// The default Windows listener: setDNS writes loopback addresses only.
	h.prog.cfg.Listener = map[string]*ctrld.ListenerConfig{"0": {IP: "127.0.0.1", Port: 53}}
	rfc1918 = false
	rfc1918AddressesFn = func() []string { return []string{"192.168.77.125"} }
	networkChangeProbeFirstFn = func() bool { return true }
	recoveryNetworkClassFn = func() (bool, bool, error) { return true, false, nil }
	initializeOsResolverWithSystemNameserversFn = func(bool, string) ([]string, []string) {
		h.record("quick-read")
		return []string{"192.168.77.1:53"}, []string{"192.168.77.1"}
	}
	return h
}

// #768: when an upstream answers right after a network change, Standard mode
// keeps ctrld's DNS settings. The old flow set them to DHCP first, and Windows
// sent lookups made until the upstream answered to the network's resolver.
func TestNetworkChangeRecoveryKeepsDNSWhenUpstreamAnswers(t *testing.T) {
	h := newProbeFirstHarness(t)
	waitForUpstreamRecoveryFn = func(*prog, context.Context, map[string]*ctrld.UpstreamConfig, *recoveryDiagnostic) (string, error) {
		h.record("probe")
		return h.recovered, nil
	}

	h.prog.handleRecovery(RecoveryReasonNetworkChange)

	events := h.snapshot()
	if slices.Contains(events, "reset") {
		t.Fatalf("events = %v: DNS settings were set to DHCP although the upstream answered", events)
	}
	if want := []string{"quick-read", "probe"}; !slices.Equal(events[:min(2, len(events))], want) {
		t.Fatalf("events = %v, want the resolver read and the probe first", events)
	}
	if !slices.Contains(events, "setDNS") {
		t.Fatalf("events = %v: the recovery did not re-apply ctrld's DNS settings", events)
	}
	if h.prog.recoveryRunning.Load() {
		t.Fatal("recovery still running after completion")
	}
}

// A captive portal or an unreachable upstream still needs the network's
// resolver: when no upstream answers within the window, the recovery sets the
// DNS settings to DHCP and waits as before.
func TestNetworkChangeRecoveryResetsDNSWhenUpstreamSilent(t *testing.T) {
	h := newProbeFirstHarness(t)
	networkChangeProbeFirstWindow = 20 * time.Millisecond
	probes := 0
	waitForUpstreamRecoveryFn = func(_ *prog, ctx context.Context, _ map[string]*ctrld.UpstreamConfig, _ *recoveryDiagnostic) (string, error) {
		probes++
		h.record("probe")
		if probes == 1 {
			<-ctx.Done()
			return "", ctx.Err()
		}
		return h.recovered, nil
	}

	h.prog.handleRecovery(RecoveryReasonNetworkChange)

	events := h.snapshot()
	reset := slices.Index(events, "reset")
	if reset < 0 {
		t.Fatalf("events = %v: DNS settings were not set to DHCP after the upstream stayed silent", events)
	}
	if first := slices.Index(events, "probe"); first < 0 || first > reset {
		t.Fatalf("events = %v: want a probe before the reset", events)
	}
	if probes != 2 || !slices.Contains(events[reset:], "setDNS") {
		t.Fatalf("events = %v, probes = %d: want the reset, a second wait, and the DNS settings re-applied", events, probes)
	}
}

// On an IPv6-only network without CLAT, Windows reports a resolver learned
// from a router advertisement only once the adapter DNS is set to DHCP, and
// NAT64 discovery needs it (#761). With no resolver reported there, the
// recovery keeps the reset.
func TestNetworkChangeRecoveryResetsDNSForUnreportedIPv6Resolver(t *testing.T) {
	h := newProbeFirstHarness(t)
	stubRecoveryDNSGuard(t, h, errors.New("no WFP here"))
	recoveryNetworkClassFn = func() (bool, bool, error) { return false, false, nil }
	initializeOsResolverWithSystemNameserversFn = func(bool, string) ([]string, []string) {
		h.record("quick-read")
		return nil, []string{}
	}
	waitForUpstreamRecoveryFn = func(*prog, context.Context, map[string]*ctrld.UpstreamConfig, *recoveryDiagnostic) (string, error) {
		h.record("probe")
		return h.recovered, nil
	}

	h.prog.handleRecovery(RecoveryReasonNetworkChange)

	events := h.snapshot()
	reset, probe := slices.Index(events, "reset"), slices.Index(events, "probe")
	if reset < 0 || probe < reset {
		t.Fatalf("events = %v: want the reset before any probe", events)
	}
}

// The reset stays out of every other network once a resolver is reported or
// the network has IPv4 or CLAT.
func TestNeedsResolverExposure(t *testing.T) {
	old := recoveryNetworkClassFn
	t.Cleanup(func() { recoveryNetworkClassFn = old })
	for _, tc := range []struct {
		name         string
		nameservers  []string
		ipv4, clat   bool
		classErr     error
		wantExposure bool
	}{
		{name: "resolver reported", nameservers: []string{"fd66:6:6::1"}, wantExposure: false},
		{name: "dual-stack, none reported", ipv4: true, wantExposure: false},
		{name: "IPv6-only with CLAT", clat: true, wantExposure: false},
		{name: "IPv6-only, none reported", wantExposure: true},
		{name: "network unreadable", classErr: errors.New("no default route"), wantExposure: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recoveryNetworkClassFn = func() (bool, bool, error) { return tc.ipv4, tc.clat, tc.classErr }
			if got := needsResolverExposure(tc.nameservers); got != tc.wantExposure {
				t.Fatalf("needsResolverExposure = %v, want %v", got, tc.wantExposure)
			}
		})
	}
}

// Shutdown during the probe cancels the recovery without touching the DNS
// settings.
func TestNetworkChangeRecoveryProbeCanceled(t *testing.T) {
	h := newProbeFirstHarness(t)
	waitForUpstreamRecoveryFn = func(p *prog, ctx context.Context, _ map[string]*ctrld.UpstreamConfig, _ *recoveryDiagnostic) (string, error) {
		h.record("probe")
		p.recoveryCancelMu.Lock()
		cancel := p.recoveryCancel
		p.recoveryCancelMu.Unlock()
		cancel()
		<-ctx.Done()
		return "", ctx.Err()
	}

	h.prog.handleRecovery(RecoveryReasonNetworkChange)

	events := h.snapshot()
	if slices.Contains(events, "reset") || slices.Contains(events, "setDNS") {
		t.Fatalf("events = %v: a canceled recovery changed the DNS settings", events)
	}
}

// Thomas's review on !1183: when setDNS writes a non-loopback address as the
// adapter DNS (--rfc1918, or a LAN listener address), Windows reports that
// address as a server while ctrld's settings stay, and after a move it can be
// the previous network's own host address. The DHCP lease is not read then
// either. The recovery keeps the reset there, before any probe.
func TestNetworkChangeRecoveryResetsDNSForNonLoopbackListener(t *testing.T) {
	for _, tc := range []struct {
		name     string
		listener *ctrld.ListenerConfig
		rfc1918  bool
	}{
		{name: "--rfc1918", listener: &ctrld.ListenerConfig{IP: "127.0.0.1", Port: 53}, rfc1918: true},
		{name: "LAN listener", listener: &ctrld.ListenerConfig{IP: "192.168.77.125", Port: 53}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newProbeFirstHarness(t)
			h.prog.cfg.Listener = map[string]*ctrld.ListenerConfig{"0": tc.listener}
			rfc1918 = tc.rfc1918
			waitForUpstreamRecoveryFn = func(*prog, context.Context, map[string]*ctrld.UpstreamConfig, *recoveryDiagnostic) (string, error) {
				h.record("probe")
				return h.recovered, nil
			}

			h.prog.handleRecovery(RecoveryReasonNetworkChange)

			events := h.snapshot()
			if len(events) == 0 || events[0] != "reset" {
				t.Fatalf("events = %v: want the reset first, before any resolver read or probe", events)
			}
			if slices.Contains(events, "quick-read") {
				t.Fatalf("events = %v: the resolvers were read with ctrld's non-loopback address still set", events)
			}
		})
	}
}

// The probe-first flow stays on for every listener setDNS writes as loopback
// only, and goes off for any non-loopback address in the list.
func TestInterfaceDNSLoopbackOnly(t *testing.T) {
	oldRFC1918, oldRFC1918Addrs, oldResolver := rfc1918, rfc1918AddressesFn, localResolverIPFn
	t.Cleanup(func() { rfc1918, rfc1918AddressesFn, localResolverIPFn = oldRFC1918, oldRFC1918Addrs, oldResolver })
	rfc1918AddressesFn = func() []string { return []string{"192.168.77.125"} }
	localResolverIPFn = func() string { return "" }
	for _, tc := range []struct {
		name           string
		listener       *ctrld.ListenerConfig
		rfc1918        bool
		noRFC1918Addrs bool
		want           bool
	}{
		{name: "127.0.0.1:53", listener: &ctrld.ListenerConfig{IP: "127.0.0.1", Port: 53}, want: true},
		{name: "0.0.0.0:53", listener: &ctrld.ListenerConfig{IP: "0.0.0.0", Port: 53}, want: true},
		{name: "127.0.0.1:5354", listener: &ctrld.ListenerConfig{IP: "127.0.0.1", Port: 5354}, want: true},
		{name: "127.0.0.2:53", listener: &ctrld.ListenerConfig{IP: "127.0.0.2", Port: 53}, want: true},
		{name: "127.0.0.1:53 --rfc1918", listener: &ctrld.ListenerConfig{IP: "127.0.0.1", Port: 53}, rfc1918: true, want: false},
		{name: "LAN address:53", listener: &ctrld.ListenerConfig{IP: "192.168.77.125", Port: 53}, want: false},
		// After a move to a network that gives the machine no RFC1918 address,
		// the adapter can still hold the previous network's one.
		{name: "127.0.0.1:53 --rfc1918, no RFC1918 address now", listener: &ctrld.ListenerConfig{IP: "127.0.0.1", Port: 53}, rfc1918: true, noRFC1918Addrs: true, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rfc1918 = tc.rfc1918
			rfc1918AddressesFn = func() []string { return []string{"192.168.77.125"} }
			if tc.noRFC1918Addrs {
				rfc1918AddressesFn = func() []string { return nil }
			}
			p := &prog{cfg: &ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{"0": tc.listener}}}
			if got := p.interfaceDNSLoopbackOnly(); got != tc.want {
				t.Fatalf("interfaceDNSLoopbackOnly = %v, want %v (nameservers %v)", got, tc.want, p.interfaceDNSNameservers(tc.listener))
			}
		})
	}
	if (&prog{cfg: &ctrld.Config{}}).interfaceDNSLoopbackOnly() {
		t.Fatal("interfaceDNSLoopbackOnly = true with no listener, want false (keep the reset)")
	}
}

// stubRecoveryDNSGuard replaces the WFP guard: it records "guard" and
// "unguard", or fails with startErr. The removal runs at once instead of after
// the linger.
func stubRecoveryDNSGuard(t *testing.T, h *standardRecoveryHarness, startErr error) {
	t.Helper()
	oldStart, oldAfter, oldWindow, oldPoll := startRecoveryDNSGuardFn, recoveryDNSGuardAfterFn, resolverExposureWindow, resolverExposurePoll
	t.Cleanup(func() {
		startRecoveryDNSGuardFn, recoveryDNSGuardAfterFn, resolverExposureWindow, resolverExposurePoll = oldStart, oldAfter, oldWindow, oldPoll
	})
	resolverExposureWindow, resolverExposurePoll = 50*time.Millisecond, time.Millisecond
	startRecoveryDNSGuardFn = func() (func(), error) {
		if startErr != nil {
			return nil, startErr
		}
		h.record("guard")
		return func() { h.record("unguard") }, nil
	}
	recoveryDNSGuardAfterFn = func(_ time.Duration, f func()) { f() }
}

// ipv6OnlyGuardHarness is the probe-first harness on an IPv6-only network
// without CLAT, where Windows reports the RDNSS resolver only after emptyReads
// reads with none.
func ipv6OnlyGuardHarness(t *testing.T, emptyReads int) *standardRecoveryHarness {
	t.Helper()
	h := newProbeFirstHarness(t)
	stubRecoveryDNSGuard(t, h, nil)
	recoveryNetworkClassFn = func() (bool, bool, error) { return false, false, nil }
	reads := 0
	initializeOsResolverWithSystemNameserversFn = func(bool, string) ([]string, []string) {
		reads++
		h.record("quick-read")
		if reads <= emptyReads {
			return nil, []string{}
		}
		return []string{"[fd66:6:6::1]:53"}, []string{"fd66:6:6::1"}
	}
	waitForUpstreamRecoveryFn = func(*prog, context.Context, map[string]*ctrld.UpstreamConfig, *recoveryDiagnostic) (string, error) {
		h.record("probe")
		return h.recovered, nil
	}
	return h
}

// #772: on an IPv6-only network without CLAT the adapter DNS still goes to
// DHCP so that Windows reports the RDNSS resolver, but only behind the guard
// that blocks DNS from other processes, and ctrld's settings are back before
// the guard is removed. The upstream probe then runs with ctrld's settings in
// place, and the recovery never takes the unguarded reset.
func TestNetworkChangeRecoveryGuardsResolverExposure(t *testing.T) {
	h := ipv6OnlyGuardHarness(t, 2)

	h.prog.handleRecovery(RecoveryReasonNetworkChange)

	events := h.snapshot()
	want := []string{"quick-read", "guard", "reset", "quick-read", "quick-read", "setDNS", "unguard", "probe"}
	if !slices.Equal(events[:min(len(want), len(events))], want) {
		t.Fatalf("events = %v, want %v first", events, want)
	}
	if n := countEvent(events, "reset"); n != 1 {
		t.Fatalf("events = %v: %d resets, want only the guarded one", events, n)
	}
	if h.prog.recoveryRunning.Load() {
		t.Fatal("recovery still running after completion")
	}
}

// When Windows reports no resolver within the window, ctrld's settings still
// come back before the guard goes, and the recovery goes on to the probe.
func TestNetworkChangeRecoveryGuardRestoresDNSWithoutResolver(t *testing.T) {
	h := ipv6OnlyGuardHarness(t, 1<<30)

	h.prog.handleRecovery(RecoveryReasonNetworkChange)

	events := h.snapshot()
	set, unguard, probe := slices.Index(events, "setDNS"), slices.Index(events, "unguard"), slices.Index(events, "probe")
	if set < 0 || unguard < set || probe < unguard {
		t.Fatalf("events = %v: want setDNS, then unguard, then the probe", events)
	}
	if n := countEvent(events, "reset"); n != 1 {
		t.Fatalf("events = %v: %d resets, want only the guarded one", events, n)
	}
}

// A recovery canceled during the guarded read still sets ctrld's DNS settings
// again before it removes the guard: the guard never outlives a DHCP adapter
// DNS, and the adapter is never left on DHCP without it.
func TestNetworkChangeRecoveryGuardCanceled(t *testing.T) {
	h := ipv6OnlyGuardHarness(t, 1<<30)
	resolverExposureWindow = time.Minute
	reads := 0
	initializeOsResolverWithSystemNameserversFn = func(bool, string) ([]string, []string) {
		reads++
		h.record("quick-read")
		if reads == 3 {
			h.prog.recoveryCancelMu.Lock()
			cancel := h.prog.recoveryCancel
			h.prog.recoveryCancelMu.Unlock()
			cancel()
		}
		return nil, []string{}
	}

	h.prog.handleRecovery(RecoveryReasonNetworkChange)

	events := h.snapshot()
	reset, set, unguard := slices.Index(events, "reset"), slices.Index(events, "setDNS"), slices.Index(events, "unguard")
	if reset < 0 || set < reset || unguard < set {
		t.Fatalf("events = %v: want reset, then setDNS, then unguard", events)
	}
	if slices.Contains(events, "probe") {
		t.Fatalf("events = %v: a canceled recovery probed the upstream", events)
	}
}

// Without the guard, the recovery keeps the earlier behavior: an unguarded
// reset that exposes the resolver for NAT64 discovery.
func TestNetworkChangeRecoveryGuardUnavailable(t *testing.T) {
	h := ipv6OnlyGuardHarness(t, 1<<30)
	stubRecoveryDNSGuard(t, h, errors.New("FwpmEngineOpen0 failed"))

	h.prog.handleRecovery(RecoveryReasonNetworkChange)

	events := h.snapshot()
	reset, probe := slices.Index(events, "reset"), slices.Index(events, "probe")
	if reset < 0 || probe < reset {
		t.Fatalf("events = %v: want the unguarded reset before the probe", events)
	}
	if slices.Contains(events, "guard") {
		t.Fatalf("events = %v: guard recorded although it failed", events)
	}
}

func countEvent(events []string, event string) int {
	n := 0
	for _, e := range events {
		if e == event {
			n++
		}
	}
	return n
}
