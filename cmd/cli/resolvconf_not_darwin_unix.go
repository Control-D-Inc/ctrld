//go:build unix && !darwin

package cli

import (
	"net"
	"net/netip"
	"sync"

	"tailscale.com/control/controlknobs"
	"tailscale.com/health"
	"tailscale.com/util/dnsname"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/syspolicy/policyclient"

	"github.com/Control-D-Inc/ctrld/internal/dns"
)

// noopLogf is like logf but discards formatted log messages and arguments without any processing.
var noopLogf = func(format string, args ...any) {}

// setResolvConf sets the content of the resolv.conf file using the given nameservers list.
func setResolvConf(iface *net.Interface, ns []netip.Addr) error {
	r, err := newLoopbackOSConfigurator()
	if err != nil {
		return err
	}

	oc := dns.OSConfig{
		Nameservers:   ns,
		SearchDomains: []dnsname.FQDN{},
	}
	if sds, err := searchDomains(); err == nil {
		oc.SearchDomains = sds
	} else {
		mainLog.Load().Debug().Err(err).Msg("failed to get search domains list when reverting resolv.conf file")
	}
	return r.SetDNS(oc)
}

// releaseResolvConf puts back the /etc/resolv.conf that ctrld backed up, when
// ctrld's own file is still in place. It changes nothing otherwise.
func releaseResolvConf() {
	r, err := newLoopbackOSConfigurator()
	if err != nil {
		mainLog.Load().Debug().Err(err).Msg("could not check /etc/resolv.conf for a file left by ctrld")
		return
	}
	defer r.Close()
	if r.Mode() != "direct" {
		return
	}
	if err := r.SetDNS(dns.OSConfig{}); err != nil {
		mainLog.Load().Warn().Err(err).Msg("could not restore /etc/resolv.conf left by ctrld")
	}
}

// shouldWatchResolvconf reports whether ctrld should watch changes to resolv.conf file with given OS configurator.
func shouldWatchResolvconf() bool {
	r, err := newLoopbackOSConfigurator()
	if err != nil {
		return false
	}
	switch r.Mode() {
	case "direct", "resolvconf":
		return true
	default:
		return false
	}
}

// newLoopbackOSConfigurator creates an OSConfigurator for DNS management using the "lo" interface.
func newLoopbackOSConfigurator() (dns.OSConfigurator, error) {
	return newOSConfigurator(noopLogf, "lo")
}

// dnsHealthTracker returns the health tracker given to the DNS OS
// configurators, created on first use. It must be built by health.NewTracker:
//   - A zero-value &health.Tracker{} has a nil eventbus publisher in
//     tailscale.com v1.104, so its SetUnhealthy panics. The resolv.conf
//     trample watcher calls SetUnhealthy, which crashed the ctrld service.
//   - A nil tracker does not panic, but each call on it prints a warning with
//     a stack trace to stderr when GITHUB_ACTIONS or CI=true is set. The Linux
//     package init starts the resolved manager, which calls it, so every ctrld
//     process printed that warning in CI, even for --version.
var dnsHealthTracker = sync.OnceValue(func() *health.Tracker {
	return health.NewTracker(eventbus.New())
})

// newOSConfigurator creates an OSConfigurator for DNS management on the given interface.
func newOSConfigurator(logf func(format string, args ...any), ifName string) (dns.OSConfigurator, error) {
	return dns.NewOSConfigurator(logf, dnsHealthTracker(), nil, policyclient.NoPolicyClient{}, &controlknobs.Knobs{}, ifName)
}
