package cli

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Control-D-Inc/ctrld"
)

// The auto-added AD split rules route to upstream.os, and a rule match skips
// the LAN classification, so without this check every AD lookup was also sent
// to Control D's public resolver in plaintext.
func Test_isAdOSResolverLookup(t *testing.T) {
	p := &prog{adDomain: "corp.lab"}
	for _, tc := range []struct {
		name      string
		qname     string
		qtype     uint16
		upstreams []string
		want      bool
	}{
		{"AD host via OS", "DC01.corp.lab.", dns.TypeA, []string{upstreamOS}, true},
		{"DC locator SRV via OS", "_ldap._tcp.dc._msdcs.corp.lab.", dns.TypeSRV, []string{upstreamOS}, true},
		{"AD domain itself", "corp.lab.", dns.TypeA, []string{upstreamOS}, true},
		{"AD name, explicit upstream", "dc01.corp.lab.", dns.TypeA, []string{upstreamPrefix + "0"}, false},
		{"bypass rule, public name", "example.com.", dns.TypeA, []string{upstreamOS}, false},
		{"lookalike suffix", "notcorp.lab.", dns.TypeA, []string{upstreamOS}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := new(dns.Msg)
			m.SetQuestion(tc.qname, tc.qtype)
			if got := p.isAdOSResolverLookup(tc.upstreams, m); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
	if (&prog{}).isAdOSResolverLookup([]string{upstreamOS}, new(dns.Msg).SetQuestion("dc01.corp.lab.", dns.TypeA)) {
		t.Error("no AD domain must match nothing")
	}
}

// adLookupResolver records whether each resolve carried the LAN mark, which is
// what keeps osResolver off Control D's public resolver. Only the OS resolver
// answers, so an explicit upstream fails over to it.
type adLookupResolver struct {
	name string
	seen *[]adLookupResolve
}

type adLookupResolve struct {
	resolver string
	lan      bool
}

func (r adLookupResolver) Resolve(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	lan, _ := ctx.Value(ctrld.LanQueryCtxKey{}).(bool)
	*r.seen = append(*r.seen, adLookupResolve{r.name, lan})
	if r.name != osUpstreamConfig.Name {
		return nil, errors.New("upstream unreachable")
	}
	answer := new(dns.Msg)
	answer.SetReply(msg)
	return answer, nil
}

func newAdLookupProg(t *testing.T, leak bool) (*prog, *[]adLookupResolve) {
	t.Helper()
	cfg := &ctrld.Config{Upstream: map[string]*ctrld.UpstreamConfig{
		"0": {Name: "explicit resolver", Type: ctrld.ResolverTypeLegacy, Endpoint: "192.0.2.53:53", Timeout: 100},
	}}
	cfg.Service.LeakOnUpstreamFailure = &leak
	p := &prog{cfg: cfg, adDomain: "corp.lab", um: newUpstreamMonitor(cfg)}
	p.um.after = func(time.Duration, func()) {}
	p.lanLoopGuard = newLoopGuard()
	p.ptrLoopGuard = newLoopGuard()
	t.Cleanup(func() { p.querySampler.closeExpired(time.Now().Add(querySampleWindow)) })

	var seen []adLookupResolve
	origNewResolver, origRecovery := newResolverFn, queryRecoveryFn
	t.Cleanup(func() { newResolverFn, queryRecoveryFn = origNewResolver, origRecovery })
	newResolverFn = func(uc *ctrld.UpstreamConfig) (ctrld.Resolver, error) {
		return adLookupResolver{name: uc.Name, seen: &seen}, nil
	}
	queryRecoveryFn = func(*prog, RecoveryReason) {}
	return p, &seen
}

func adLookupQuery(p *prog, name string, ufr *upstreamForResult) *proxyResponse {
	msg := new(dns.Msg)
	qtype := dns.TypeA
	if strings.HasPrefix(name, "_") {
		qtype = dns.TypeSRV
	}
	msg.SetQuestion(name, qtype)
	ufr.srcAddr = "192.168.0.1:1234"
	return p.proxy(context.Background(), &proxyRequest{msg: msg, ufr: ufr})
}

func wantAdLookupResolves(t *testing.T, got []adLookupResolve, want ...adLookupResolve) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("resolves = %+v, want %+v", got, want)
	}
}

// Drive proxy() itself, so the test fails if a path stops marking the query.
func Test_proxyKeepsAdLookupsOffThePublicResolver(t *testing.T) {
	captureDebugMainLog(t)
	osName := osUpstreamConfig.Name
	for _, tc := range []struct {
		name  string
		qname string
		ufr   *upstreamForResult
		leak  bool
		want  []adLookupResolve
	}{
		{
			// The auto-added AD rule has no targets, so proxy() routes it to the OS resolver.
			name:  "auto-added AD rule",
			qname: "dc01.corp.lab.",
			ufr:   &upstreamForResult{matched: true},
			want:  []adLookupResolve{{osName, true}},
		},
		{
			name:  "DC locator SRV through an AD rule",
			qname: "_ldap._tcp.dc._msdcs.corp.lab.",
			ufr:   &upstreamForResult{matched: true},
			want:  []adLookupResolve{{osName, true}},
		},
		{
			name:  "OS rule for a public name keeps the public fallback",
			qname: "example.com.",
			ufr:   &upstreamForResult{matched: true},
			want:  []adLookupResolve{{osName, false}},
		},
		{
			name:  "explicit rule for an AD name falls back to the OS resolver",
			qname: "dc01.corp.lab.",
			ufr:   &upstreamForResult{matched: true, upstreams: []string{upstreamPrefix + "0"}},
			leak:  true,
			want:  []adLookupResolve{{"explicit resolver", false}, {osName, true}},
		},
		{
			name:  "explicit rule for a public name falls back with the public resolver",
			qname: "example.com.",
			ufr:   &upstreamForResult{matched: true, upstreams: []string{upstreamPrefix + "0"}},
			leak:  true,
			want:  []adLookupResolve{{"explicit resolver", false}, {osName, false}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, seen := newAdLookupProg(t, tc.leak)
			if res := adLookupQuery(p, tc.qname, tc.ufr); res == nil || res.answer == nil {
				t.Fatal("the proxy returned no answer")
			}
			wantAdLookupResolves(t, *seen, tc.want...)
		})
	}
}

// Off the network of a Network Bound profile every query goes to the OS
// resolver without Control D's public fallback (76.76.2.0): an Active
// Directory name as before, and every other name as well, because the
// profile is not in effect and nothing may reach Control D.
func Test_proxyNetworkBoundOffNetworkSkipsThePublicResolver(t *testing.T) {
	captureDebugMainLog(t)
	osName := osUpstreamConfig.Name
	for _, tc := range []struct {
		name    string
		qname   string
		matched bool
	}{
		{"AD host, policy matched", "dc01.corp.lab.", true},
		{"DC locator SRV, policy matched", "_ldap._tcp.dc._msdcs.corp.lab.", true},
		{"public name, policy matched", "example.com.", true},
		{"public name, no policy", "example.com.", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, seen := newAdLookupProg(t, false)
			ufr := &upstreamForResult{matched: tc.matched, networkBound: true, matchedPolicy: networkBoundPolicyName}
			if res := adLookupQuery(p, tc.qname, ufr); res == nil || res.answer == nil {
				t.Fatal("the proxy returned no answer")
			}
			wantAdLookupResolves(t, *seen, adLookupResolve{osName, true})
		})
	}
}

// The DNS-intercept recovery bypass forwards queries before any rule handling.
func Test_proxyRecoveryBypassKeepsAdLookupsOffThePublicResolver(t *testing.T) {
	captureDebugMainLog(t)
	useDNSIntercept(t)
	osName := osUpstreamConfig.Name
	for _, tc := range []struct {
		qname string
		lan   bool
	}{{"dc01.corp.lab.", true}, {"example.com.", false}} {
		t.Run(tc.qname, func(t *testing.T) {
			p, seen := newAdLookupProg(t, false)
			p.recoveryBypass.Store(true)
			if res := adLookupQuery(p, tc.qname, &upstreamForResult{upstreams: []string{upstreamPrefix + "0"}}); res == nil || res.answer == nil {
				t.Fatal("the proxy returned no answer")
			}
			wantAdLookupResolves(t, *seen, adLookupResolve{osName, tc.lan})
		})
	}
}
