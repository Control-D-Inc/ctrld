// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
	"tailscale.com/health"
	"tailscale.com/types/logger"
	"tailscale.com/util/backoff"
	"tailscale.com/util/dnsname"
)

// osConfigurationSetWarnable is declared here, not with the other copies from
// upstream manager.go in manager_ctrld.go, because only the resolved manager
// uses it in this fork. On other platforms it would be unused (staticcheck
// U1000).
var osConfigurationSetWarnable = health.Register(&health.Warnable{
	Code:  "ctrld-dns-set-os-config-failed",
	Title: "Failed to set system DNS configuration",
	Text: func(args health.Args) string {
		return fmt.Sprintf("Tailscale failed to set the DNS configuration of your device: %v", args[health.ArgError])
	},
	Severity:  health.SeverityMedium,
	DependsOn: []*health.Warnable{health.NetworkStatusWarnable},
})

// DBus entities we talk to.
//
// DBus is an RPC bus. In particular, the bus we're talking to is the
// system-wide bus (there is also a per-user session bus for
// user-specific applications).
//
// Daemons connect to the bus, and advertise themselves under a
// well-known object name. That object exposes paths, and each path
// implements one or more interfaces that contain methods, properties,
// and signals.
//
// Clients connect to the bus and walk that same hierarchy to invoke
// RPCs, get/set properties, or listen for signals.
const (
	dbusResolvedObject                        = "org.freedesktop.resolve1"
	dbusNetworkdObject                        = "org.freedesktop.network1"
	dbusResolvedPath          dbus.ObjectPath = "/org/freedesktop/resolve1"
	dbusNetworkdPath          dbus.ObjectPath = "/org/freedesktop/network1"
	dbusResolvedInterface                     = "org.freedesktop.resolve1.Manager"
	dbusNetworkdInterface                     = "org.freedesktop.network1.Manager"
	dbusPath                  dbus.ObjectPath = "/org/freedesktop/DBus"
	dbusInterface                             = "org.freedesktop.DBus"
	dbusOwnerSignal                           = "NameOwnerChanged" // broadcast when a well-known name's owning process changes.
	dbusResolvedErrorLinkBusy                 = "org.freedesktop.resolve1.LinkBusy"
)

// dbusMethods holds the fully qualified link method names of one DBus
// manager interface: systemd-resolved's or, when resolved answers LinkBusy,
// systemd-networkd's. Each resolvedManager keeps its own copy, so that two
// configurators alive at once (the package's own and one created to reset a
// link) cannot race on, or see, each other's choice of manager.
type dbusMethods struct {
	setLinkDNS          string
	setLinkDomains      string
	setLinkDefaultRoute string
	setLinkLLMNR        string
	setLinkMulticastDNS string
	setLinkDNSSEC       string
	setLinkDNSOverTLS   string
	flushCaches         string
	revertLink          string
}

func dbusMethodsFor(dbusInterface string) dbusMethods {
	m := dbusMethods{
		setLinkDNS:          dbusInterface + ".SetLinkDNS",
		setLinkDomains:      dbusInterface + ".SetLinkDomains",
		setLinkDefaultRoute: dbusInterface + ".SetLinkDefaultRoute",
		setLinkLLMNR:        dbusInterface + ".SetLinkLLMNR",
		setLinkMulticastDNS: dbusInterface + ".SetLinkMulticastDNS",
		setLinkDNSSEC:       dbusInterface + ".SetLinkDNSSEC",
		setLinkDNSOverTLS:   dbusInterface + ".SetLinkDNSOverTLS",
		flushCaches:         dbusInterface + ".FlushCaches",
		revertLink:          dbusInterface + ".RevertLink",
	}
	if dbusInterface == dbusNetworkdInterface {
		m.revertLink = dbusInterface + ".RevertLinkDNS"
	}
	return m
}

type resolvedLinkNameserver struct {
	Family  int32
	Address []byte
}

type resolvedLinkDomain struct {
	Domain      string
	RoutingOnly bool
}

// changeRequest tracks latest OSConfig and related error responses to update.
type changeRequest struct {
	config OSConfig     // configs OSConfigs, one per each SetDNS call
	res    chan<- error // response channel
}

// resolvedManager is an OSConfigurator which uses the systemd-resolved DBus API.
type resolvedManager struct {
	ctx    context.Context
	cancel func() // terminate the context, for close

	logf   logger.Logf
	health *health.Tracker
	ifidx  int

	configCR chan changeRequest // tracks OSConfigs changes and error responses

	// revertCR asks the run goroutine to hand the link's DNS back to
	// systemd-networkd (RevertNetworkdLinkDNS).
	revertCR chan revertRequest
}

// revertRequest is one RevertNetworkdLinkDNS call: handled is false when the
// link is not managed through systemd-networkd.
type revertRequest struct {
	res chan<- revertResult
}

type revertResult struct {
	handled bool
	err     error
}

func init() {
	optNewResolvedManager.Set(newResolvedManager)
}

func newResolvedManager(logf logger.Logf, health *health.Tracker, interfaceName string) (OSConfigurator, error) {
	iface, err := net.InterfaceByName(interfaceName)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	logf = logger.WithPrefix(logf, "dns: ")

	mgr := &resolvedManager{
		ctx:    ctx,
		cancel: cancel,

		logf:   logf,
		health: health,
		ifidx:  iface.Index,

		configCR: make(chan changeRequest),
		revertCR: make(chan revertRequest),
	}

	go mgr.run(ctx)

	return mgr, nil
}

func (m *resolvedManager) SetDNS(config OSConfig) error {
	// NOTE: don't close this channel, since it's possible that the SetDNS
	// call will time out and return before the run loop answers, at which
	// point it will send on the now-closed channel.
	errc := make(chan error, 1)

	select {
	case <-m.ctx.Done():
		return m.ctx.Err()
	case m.configCR <- changeRequest{config, errc}:
	}

	select {
	case <-m.ctx.Done():
		return m.ctx.Err()
	case err := <-errc:
		if err != nil {
			m.logf("failed to configure resolved: %v", err)
		}
		return err
	}
}

func newResolvedObject(conn *dbus.Conn) (dbus.BusObject, dbusMethods) {
	return conn.Object(dbusResolvedObject, dbusResolvedPath), dbusMethodsFor(dbusResolvedInterface)
}

func newNetworkdObject(conn *dbus.Conn) (dbus.BusObject, dbusMethods) {
	return conn.Object(dbusNetworkdObject, dbusNetworkdPath), dbusMethodsFor(dbusNetworkdInterface)
}

func (m *resolvedManager) run(ctx context.Context) {
	var (
		conn     *dbus.Conn
		signals  chan *dbus.Signal
		rManager dbus.BusObject // rManager is the Resolved DBus connection
		methods  dbusMethods    // link method names of rManager's interface
	)
	bo := backoff.NewBackoff("resolved-dbus", m.logf, 30*time.Second)
	needsReconnect := make(chan bool, 1)
	defer func() {
		if conn != nil {
			_ = conn.Close()
		}
	}()

	newManager := newResolvedObject
	usingNetworkd := false
	func() {
		conn, err := dbus.SystemBus()
		if err != nil {
			m.logf("dbus connection error: %v", err)
			return
		}
		rManager, methods = newManager(conn)
		if call := rManager.CallWithContext(ctx, methods.revertLink, 0, m.ifidx); call.Err != nil {
			if dbusErr, ok := call.Err.(dbus.Error); ok && dbusErr.Name == dbusResolvedErrorLinkBusy {
				m.logf("[v1] Using %s as manager", dbusNetworkdObject)
				newManager = newNetworkdObject
				usingNetworkd = true
			}
		}
	}()

	// Reconnect the systemBus if disconnected.
	reconnect := func() error {
		var err error
		signals = make(chan *dbus.Signal, 16)
		conn, err = dbus.SystemBus()
		if err != nil {
			m.logf("dbus connection error: %v", err)
		} else {
			m.logf("[v1] dbus connected")
		}

		if err != nil {
			// Backoff increases time between reconnect attempts.
			go func() {
				bo.BackOff(ctx, err)
				needsReconnect <- true
			}()
			return err
		}

		rManager, methods = newManager(conn)

		// Only receive the DBus signals we need to resync our config on
		// resolved restart. Failure to set filters isn't a fatal error,
		// we'll just receive all broadcast signals and have to ignore
		// them on our end.
		if err = conn.AddMatchSignal(dbus.WithMatchObjectPath(dbusPath), dbus.WithMatchInterface(dbusInterface), dbus.WithMatchMember(dbusOwnerSignal), dbus.WithMatchArg(0, dbusResolvedObject)); err != nil {
			m.logf("[v1] Setting DBus signal filter failed: %v", err)
		}
		conn.Signal(signals)

		// Reset backoff and set osConfigurationSetWarnable to healthy after a successful reconnect.
		bo.BackOff(ctx, nil)
		m.health.SetHealthy(osConfigurationSetWarnable)
		return nil
	}

	// Create initial systemBus connection.
	_ = reconnect()

	lastConfig := OSConfig{}

	for {
		select {
		case <-ctx.Done():
			if rManager == nil {
				return
			}
			// RevertLink resets all per-interface settings on systemd-resolved to defaults.
			// When ctx goes away systemd-resolved auto reverts.
			// Keeping for potential use in future refactor.
			if call := rManager.CallWithContext(ctx, methods.revertLink, 0, m.ifidx); call.Err != nil {
				m.logf("[v1] RevertLink: %v", call.Err)
				return
			}
			return
		case configCR := <-m.configCR:
			// Track and update sync with latest config change.
			lastConfig = configCR.config

			if rManager == nil {
				configCR.res <- fmt.Errorf("resolved DBus does not have a connection")
				continue
			}
			err := m.setConfigOverDBus(ctx, rManager, methods, configCR.config)
			configCR.res <- err
		case rr := <-m.revertCR:
			res := revertNetworkdLink(ctx, rManager, methods, m.ifidx, usingNetworkd)
			if res.handled && res.err == nil {
				// The link's DNS is networkd's again; a later resolved restart
				// must not reprogram the config this manager set before.
				lastConfig = OSConfig{}
			}
			rr.res <- res
		case <-needsReconnect:
			if err := reconnect(); err != nil {
				m.logf("[v1] SystemBus reconnect error %T", err)
			}
			continue
		case signal, ok := <-signals:
			// If signal ends and is nil then program tries to reconnect.
			if !ok {
				if err := reconnect(); err != nil {
					m.logf("[v1] SystemBus reconnect error %T", err)
				}
				continue
			}
			if lastConfig.IsZero() {
				continue
			}
			if !m.isResolvedRestartSignal(signal) {
				continue
			}
			// The resolved bus name has a new owner, meaning resolved
			// restarted. Reprogram current config.
			m.logf("systemd-resolved restarted, syncing DNS config")
			err := m.setConfigOverDBus(ctx, rManager, methods, lastConfig)
			// Set health while holding the lock, because this will
			// graciously serialize the resync's health outcome with a
			// concurrent SetDNS call.

			if err != nil {
				m.logf("failed to configure systemd-resolved: %v", err)
				m.health.SetUnhealthy(osConfigurationSetWarnable, health.Args{health.ArgError: err.Error()})
			} else {
				m.health.SetHealthy(osConfigurationSetWarnable)
			}
		}
	}
}

// isResolvedRestartSignal reports whether signal says that systemd-resolved
// has acquired a new D-Bus owner.
func (m *resolvedManager) isResolvedRestartSignal(signal *dbus.Signal) bool {
	// In theory the signal was filtered by DBus, but if AddMatchSignal in the
	// constructor failed, we may be getting other spam.
	if signal == nil {
		m.logf("[unexpected] received nil DBus signal")
		return false
	}
	if signal.Path != dbusPath || signal.Name != dbusInterface+"."+dbusOwnerSignal {
		return false
	}

	// signal.Body is a []any of 3 strings: bus name, previous owner, new owner.
	if len(signal.Body) != 3 {
		m.logf("[unexpected] DBus NameOwnerChanged len(Body) = %d, want 3", len(signal.Body))
		return false
	}
	if name, ok := signal.Body[0].(string); !ok || (name != dbusResolvedObject && name != dbusNetworkdObject) {
		return false
	}
	newOwner, ok := signal.Body[2].(string)
	if !ok {
		m.logf("[unexpected] DBus NameOwnerChanged.new_owner is a %T, not a string", signal.Body[2])
		return false
	}
	return newOwner != ""
}

// setConfigOverDBus updates resolved DBus config and is only called from the run goroutine.
func (m *resolvedManager) setConfigOverDBus(ctx context.Context, rManager dbus.BusObject, methods dbusMethods, config OSConfig) error {
	ctx, cancel := context.WithTimeout(ctx, reconfigTimeout)
	defer cancel()

	var linkNameservers = make([]resolvedLinkNameserver, len(config.Nameservers))
	for i, server := range config.Nameservers {
		ip := server.As16()
		if server.Is4() {
			linkNameservers[i] = resolvedLinkNameserver{
				Family:  unix.AF_INET,
				Address: ip[12:],
			}
		} else {
			linkNameservers[i] = resolvedLinkNameserver{
				Family:  unix.AF_INET6,
				Address: ip[:],
			}
		}
	}
	err := rManager.CallWithContext(
		ctx, methods.setLinkDNS, 0,
		m.ifidx, linkNameservers,
	).Store()
	if err != nil {
		return fmt.Errorf("setLinkDNS: %w", err)
	}
	linkDomains := make([]resolvedLinkDomain, 0, len(config.SearchDomains)+len(config.MatchDomains))
	seenDomains := map[dnsname.FQDN]bool{}
	for _, domain := range config.SearchDomains {
		if seenDomains[domain] {
			continue
		}
		seenDomains[domain] = true
		linkDomains = append(linkDomains, resolvedLinkDomain{
			Domain:      domain.WithTrailingDot(),
			RoutingOnly: false,
		})
	}
	for _, domain := range config.MatchDomains {
		if seenDomains[domain] {
			// Search domains act as both search and match in
			// resolved, so it's correct to skip.
			continue
		}
		seenDomains[domain] = true
		linkDomains = append(linkDomains, resolvedLinkDomain{
			Domain:      domain.WithTrailingDot(),
			RoutingOnly: true,
		})
	}
	if len(config.MatchDomains) == 0 && len(config.Nameservers) > 0 {
		// Caller requested full DNS interception, install a
		// routing-only root domain.
		linkDomains = append(linkDomains, resolvedLinkDomain{
			Domain:      ".",
			RoutingOnly: true,
		})
	}

	err = rManager.CallWithContext(
		ctx, methods.setLinkDomains, 0,
		m.ifidx, linkDomains,
	).Store()
	if err != nil && err.Error() == "Argument list too long" { // TODO: better error match
		// Issue 3188: older systemd-resolved had argument length limits.
		// Trim out the *.arpa. entries and try again.
		err = rManager.CallWithContext(
			ctx, methods.setLinkDomains, 0,
			m.ifidx, linkDomainsWithoutReverseDNS(linkDomains),
		).Store()
	}
	if err != nil {
		return fmt.Errorf("setLinkDomains: %w", err)
	}

	if call := rManager.CallWithContext(ctx, methods.setLinkDefaultRoute, 0, m.ifidx, len(config.MatchDomains) == 0); call.Err != nil {
		if dbusErr, ok := call.Err.(dbus.Error); ok && dbusErr.Name == dbus.ErrMsgUnknownMethod.Name {
			// on some older systems like Kubuntu 18.04.6 with systemd 237 method SetLinkDefaultRoute is absent,
			// but otherwise it's working good
			m.logf("[v1] failed to set SetLinkDefaultRoute: %v", call.Err)
		} else {
			return fmt.Errorf("setLinkDefaultRoute: %w", call.Err)
		}
	}

	// Some best-effort setting of things, but resolved should do the
	// right thing if these fail (e.g. a really old resolved version
	// or something).

	// Disable LLMNR, we don't do multicast.
	if call := rManager.CallWithContext(ctx, methods.setLinkLLMNR, 0, m.ifidx, "no"); call.Err != nil {
		m.logf("[v1] failed to disable LLMNR: %v", call.Err)
	}

	// Disable mdns.
	if call := rManager.CallWithContext(ctx, methods.setLinkMulticastDNS, 0, m.ifidx, "no"); call.Err != nil {
		m.logf("[v1] failed to disable mdns: %v", call.Err)
	}

	// We don't support dnssec consistently right now, force it off to
	// avoid partial failures when we split DNS internally.
	if call := rManager.CallWithContext(ctx, methods.setLinkDNSSEC, 0, m.ifidx, "no"); call.Err != nil {
		m.logf("[v1] failed to disable DNSSEC: %v", call.Err)
	}

	if call := rManager.CallWithContext(ctx, methods.setLinkDNSOverTLS, 0, m.ifidx, "no"); call.Err != nil {
		m.logf("[v1] failed to disable DoT: %v", call.Err)
	}

	if call := rManager.CallWithContext(ctx, methods.flushCaches, 0); call.Err != nil {
		m.logf("failed to flush resolved DNS cache: %v", call.Err)
	}
	return nil
}

func (m *resolvedManager) SupportsSplitDNS() bool {
	return true
}

// revertNetworkdLink is the run loop's handling of one RevertNetworkdLinkDNS
// request. It calls networkd's RevertLinkDNS only when networkd manages the
// link; otherwise it reports handled=false and changes nothing.
func revertNetworkdLink(ctx context.Context, rManager dbus.BusObject, methods dbusMethods, ifidx int, usingNetworkd bool) revertResult {
	if !usingNetworkd {
		return revertResult{}
	}
	if rManager == nil {
		return revertResult{handled: true, err: fmt.Errorf("networkd DBus does not have a connection")}
	}
	ctx, cancel := context.WithTimeout(ctx, reconfigTimeout)
	defer cancel()
	return revertResult{handled: true, err: rManager.CallWithContext(ctx, methods.revertLink, 0, ifidx).Store()}
}

// RevertNetworkdLinkDNS hands the link's DNS back to systemd-networkd when
// networkd manages the link (resolved answered LinkBusy), by calling networkd's
// RevertLinkDNS. networkd then serves the DNS servers it learned itself: static
// ones, DHCPv4/DHCPv6 leases and IPv6 router advertisements (RDNSS). It
// reports handled=false, changing nothing, when resolved manages the link.
//
// Setting an empty server list instead, as SetDNS(OSConfig{}) does, leaves
// networkd with an empty runtime override: the link has no DNS server at all
// until networkd restarts (ctrld#806).
func (m *resolvedManager) RevertNetworkdLinkDNS() (handled bool, err error) {
	res := make(chan revertResult, 1)
	select {
	case <-m.ctx.Done():
		return false, m.ctx.Err()
	case m.revertCR <- revertRequest{res: res}:
	}
	select {
	case <-m.ctx.Done():
		return false, m.ctx.Err()
	case r := <-res:
		return r.handled, r.err
	}
}

func (m *resolvedManager) GetBaseConfig() (OSConfig, error) {
	return OSConfig{}, ErrGetBaseConfigNotSupported
}

func (m *resolvedManager) Close() error {
	m.cancel() // stops the 'run' method goroutine
	return nil
}

func (m *resolvedManager) Mode() string {
	return "systemd-resolved"
}

// linkDomainsWithoutReverseDNS returns a copy of v without
// *.arpa. entries.
func linkDomainsWithoutReverseDNS(v []resolvedLinkDomain) (ret []resolvedLinkDomain) {
	for _, d := range v {
		if strings.HasSuffix(d.Domain, ".arpa.") {
			// Oh well. At least the rest will work.
			continue
		}
		ret = append(ret, d)
	}
	return ret
}
