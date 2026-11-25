package cli

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kardianos/service"

	"github.com/Control-D-Inc/ctrld/internal/controld"
	"github.com/Control-D-Inc/ctrld/internal/router"
)

// networkBoundPolicyName labels queries sent to the OS resolver because the
// endpoint is off the network of a Network Bound profile.
const networkBoundPolicyName = "Network Bound (off network)"

// interfaceDNSSuffix is one DNS suffix (search domain or connection-specific
// suffix) that the network handed to an interface.
type interfaceDNSSuffix struct {
	Interface string
	Suffix    string
}

// interfaceDNSSuffixesFn reads the DNS suffixes of the active interfaces. A
// test replaces it, because the network of the host is not a fixture.
var interfaceDNSSuffixesFn = interfaceDNSSuffixes

// networkBoundSettle is how long a new network has to show a matching suffix
// before an enforcing endpoint leaves the organization network. DHCP can
// publish the search domain a few seconds after the link comes up.
const networkBoundSettle = 10 * time.Second

// networkBoundNow is the clock of the Network Bound state. A test replaces it.
var networkBoundNow = time.Now

// networkBoundState is the Network Bound decision of the running program.
//
// When the profile is not Network Bound, the endpoint is always enforced.
// When it is, the state is sticky and changes only on evidence:
//
//   - At startup (or when Network Bound is turned on) the endpoint enforces if
//     an active interface (VPN interfaces included) carries a DNS suffix equal
//     to, or below, one of the organization's Internal Domains.
//   - Not enforcing: any check that sees a matching suffix starts enforcing.
//   - Enforcing: it stops only after a network change, when the new network
//     still shows no matching suffix networkBoundSettle later. A suffix that
//     drops out on the same network, or a failed read, changes nothing.
//
// Off the network every query goes to the OS resolver; interception stays
// installed, so only the destination changes.
type networkBoundState struct {
	mu        sync.Mutex
	enabled   bool
	domains   []string
	evaluated bool
	onNetwork bool
	matched   interfaceDNSSuffix
	// changedAt is when a network change was seen while enforcing, and is
	// zero when there is none to confirm.
	changedAt time.Time
}

// networkBoundStatus is what the control server reports.
type networkBoundStatus struct {
	Enabled   bool   `json:"enabled"`
	Enforcing bool   `json:"enforcing"`
	Interface string `json:"interface,omitempty"`
}

// networkBoundDomains returns the normalized Internal Domains used for
// detection. Every mode counts: the list is the organization's statement of
// which domains belong to its network.
func networkBoundDomains(entries []controld.SplitDNS) []string {
	domains := make([]string, 0, len(entries))
	for _, e := range entries {
		if d := normalizeInternalDomain(e.Domain); d != "" {
			domains = append(domains, d)
		}
	}
	return domains
}

// matchNetworkBoundSuffix returns the first suffix that equals, or is a
// subdomain of, one of domains.
func matchNetworkBoundSuffix(suffixes []interfaceDNSSuffix, domains []string) (interfaceDNSSuffix, bool) {
	for _, s := range suffixes {
		suffix := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Suffix)), ".")
		if suffix == "" {
			continue
		}
		for _, d := range domains {
			if suffix == d || strings.HasSuffix(suffix, "."+d) {
				return s, true
			}
		}
	}
	return interfaceDNSSuffix{}, false
}

// scutilDNSSuffixes returns the DNS suffixes of macOS resolver entries: every
// search domain, and the match domain of each per-domain resolver.
func scutilDNSSuffixes(entries []dnsResolverEntry) []interfaceDNSSuffix {
	var out []interfaceDNSSuffix
	for _, e := range entries {
		for _, d := range e.SearchDomains {
			out = append(out, interfaceDNSSuffix{Interface: e.Interface, Suffix: d})
		}
		// The built-in mDNS resolver ("domain : local") belongs to every
		// network, so it says nothing about which one this is.
		if d := strings.TrimSuffix(strings.ToLower(e.Domain), "."); d != "" && d != "local" {
			out = append(out, interfaceDNSSuffix{Interface: e.Interface, Suffix: e.Domain})
		}
	}
	return out
}

// configure applies the Network Bound setting of a resolver config. It
// reports whether Network Bound is in effect.
func (s *networkBoundState) configure(rc *controld.ResolverConfig) bool {
	enabled := rc != nil && rc.NetworkBound == 1
	var domains []string
	if enabled {
		domains = networkBoundDomains(rc.SplitDNS)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if enabled && len(domains) == 0 {
		// Nothing to detect the network by. Enforcing everywhere is the safe
		// direction: a missing list must not turn filtering off.
		mainLog.Load().Warn().Msg("Network Bound is on but the organization has no Internal Domains; enforcing on every network")
		enabled = false
	}
	if s.enabled != enabled {
		s.evaluated = false
		s.changedAt = time.Time{}
	}
	s.enabled = enabled
	s.domains = domains
	if !enabled {
		s.onNetwork, s.matched = false, interfaceDNSSuffix{}
	}
	return enabled
}

// noteNetworkChange records a network change. An enforcing endpoint then has
// to see a matching suffix on the new network to keep enforcing.
func (s *networkBoundState) noteNetworkChange() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.enabled && s.onNetwork {
		s.changedAt = networkBoundNow()
	}
}

// evaluate reads the DNS suffixes of the host and updates the decision. It
// reports whether the enforcement state changed.
func (s *networkBoundState) evaluate() bool {
	s.mu.Lock()
	enabled, domains := s.enabled, slices.Clone(s.domains)
	s.mu.Unlock()
	if !enabled {
		return false
	}
	suffixes, err := interfaceDNSSuffixesFn()
	if err != nil {
		mainLog.Load().Debug().Err(err).Msg("Network Bound: could not read interface DNS suffixes")
	}
	matched, match := matchNetworkBoundSuffix(suffixes, domains)

	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.enabled {
		return false
	}
	first := !s.evaluated
	s.evaluated = true
	switch {
	case match:
		s.matched = matched
		// A match only confirms a pending network change once the settle
		// time has passed. Right after the change the old network's suffix
		// can still be in the table (macOS, wake from sleep), so an early
		// match leaves the decision to the settle-time evaluation.
		if s.changedAt.IsZero() || networkBoundNow().Sub(s.changedAt) >= networkBoundSettle {
			s.changedAt = time.Time{}
		}
		if s.onNetwork && !first {
			return false
		}
		s.onNetwork = true
		// The interface name is not private; the domain is, so it stays at
		// debug like every other Internal Domain.
		mainLog.Load().Info().Str("interface", matched.Interface).Msg("Network Bound: on the organization network, enforcing the profile")
		mainLog.Load().Debug().Str("interface", matched.Interface).Str("suffix", matched.Suffix).Msg("Network Bound: matched Internal Domain suffix")
		return true
	case first:
		s.onNetwork = false
		mainLog.Load().Info().Msg("Network Bound: not on the organization network, using the OS resolver")
		return true
	case !s.onNetwork, err != nil:
		// Not enforcing stays so until a match; a failed read is no evidence.
		return false
	case s.changedAt.IsZero() || networkBoundNow().Sub(s.changedAt) < networkBoundSettle:
		// Same network, or a new one that may still be publishing its domain.
		return false
	default:
		s.onNetwork, s.matched, s.changedAt = false, interfaceDNSSuffix{}, time.Time{}
		mainLog.Load().Info().Msg("Network Bound: left the organization network, using the OS resolver")
		return true
	}
}

// bypass reports whether queries go to the OS resolver because the endpoint
// is off the network. Before the first evaluation the endpoint is treated as
// off the network; the evaluation runs as soon as the config is applied.
func (s *networkBoundState) bypass() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled && !s.onNetwork
}

func (s *networkBoundState) status() networkBoundStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := networkBoundStatus{Enabled: s.enabled, Enforcing: !s.enabled || s.onNetwork}
	if s.enabled && s.onNetwork {
		st.Interface = s.matched.Interface
	}
	return st
}

// applyNetworkBound configures Network Bound from rc and evaluates the
// network at once.
func (p *prog) applyNetworkBound(rc *controld.ResolverConfig) {
	// Desktop only. A router serves its LAN, and mobile apps have no access
	// to the network's DNS suffixes.
	if isMobile() || router.Name() != "" {
		return
	}
	p.networkBound.configure(rc)
	p.reevaluateNetworkBound()
}

// networkBoundNetworkChanged handles a network change: it re-evaluates at once,
// so a new organization network is enforced without delay, and again once the
// settle time has passed, so an enforcing endpoint that moved away stops.
func (p *prog) networkBoundNetworkChanged() {
	p.networkBound.noteNetworkChange()
	p.reevaluateNetworkBound()
	time.AfterFunc(networkBoundSettle+time.Second, func() {
		if !p.beginNetworkActivity() {
			return
		}
		defer p.netMonitorWG.Done()
		p.reevaluateNetworkBound()
	})
}

// networkBoundFlushOSCacheFn flushes the DNS cache of the operating system. A
// test replaces it, because it runs host tools.
var networkBoundFlushOSCacheFn = networkBoundFlushOSCache

// reevaluateNetworkBound re-reads the network and, when enforcement changes,
// purges the response cache and the OS DNS cache, so answers of the previous
// state are not served by ctrld or by the system resolver in front of it.
func (p *prog) reevaluateNetworkBound() {
	if !p.networkBound.evaluate() {
		return
	}
	if cache, _ := p.responseCache(); cache != nil {
		cache.Purge()
	}
	networkBoundFlushOSCacheFn()
}

// networkBoundRecheckInterval bounds how late a suffix change is noticed when
// no network event reports it, for example a DHCP renewal that only changes
// the domain.
const networkBoundRecheckInterval = 30 * time.Second

// networkBoundLoop re-evaluates Network Bound on a timer until the program
// stops. The evaluation is a no-op while Network Bound is off.
func (p *prog) networkBoundLoop() {
	if isMobile() || router.Name() != "" {
		return
	}
	t := time.NewTicker(networkBoundRecheckInterval)
	defer t.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-p.runAbortCh:
			return
		case <-t.C:
			// Join the shutdown fence like the network monitor callbacks.
			if !p.beginNetworkActivity() {
				return
			}
			p.reevaluateNetworkBound()
			p.netMonitorWG.Done()
		}
	}
}

// runningNetworkBound asks the running service for its Network Bound state.
// It returns nil when the service cannot answer, for example an older one.
func runningNetworkBound(s service.Service) *networkBoundStatus {
	sockDir, err := socketDir()
	if err != nil {
		return nil
	}
	cc := newSocketControlClient(context.TODO(), s, sockDir)
	if cc == nil {
		return nil
	}
	resp, err := cc.post(networkBoundPath, nil)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	st := &networkBoundStatus{}
	if err := json.NewDecoder(resp.Body).Decode(st); err != nil {
		return nil
	}
	return st
}

// networkBoundStatusMessage is the status line for a Network Bound profile,
// or "" when the profile is not Network Bound.
func networkBoundStatusMessage(st *networkBoundStatus) string {
	switch {
	case st == nil || !st.Enabled:
		return ""
	case st.Enforcing && st.Interface != "":
		return "Network Bound: on the organization network (" + st.Interface + "), profile enforced"
	case st.Enforcing:
		return "Network Bound: on the organization network, profile enforced"
	default:
		return "Network Bound: not on the organization network, using the OS resolver"
	}
}
