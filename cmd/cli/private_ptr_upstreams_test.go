package cli

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/clientinfo"
)

// ptrTestResolver answers as its upstream is told to, and records which
// upstreams were asked.
type ptrTestResolver struct {
	name    string
	answers map[string]ptrTestAnswer
	mu      *sync.Mutex
	asked   *[]string
}

type ptrTestAnswer struct {
	rcode int
	ptr   string // answer record for a NOERROR answer
	err   bool   // the upstream does not answer
}

func (r ptrTestResolver) Resolve(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	r.mu.Lock()
	*r.asked = append(*r.asked, r.name)
	r.mu.Unlock()
	a, ok := r.answers[r.name]
	if !ok {
		a = ptrTestAnswer{rcode: dns.RcodeNameError}
	}
	if a.err {
		return nil, errors.New("upstream unreachable")
	}
	answer := new(dns.Msg)
	answer.SetRcode(msg, a.rcode)
	if a.rcode == dns.RcodeSuccess && a.ptr != "" {
		answer.Answer = []dns.RR{&dns.PTR{
			Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
			Ptr: a.ptr,
		}}
	}
	return answer, nil
}

const ptrTestLocal = "router"

// newPtrTestProg returns a prog with three remote upstreams (Control D,
// NextDNS, Cloudflare) and a LAN upstream, and an empty client table.
func newPtrTestProg(t *testing.T, answers map[string]ptrTestAnswer, local bool) (*prog, func() []string) {
	t.Helper()
	cfg := &ctrld.Config{Upstream: map[string]*ctrld.UpstreamConfig{
		"0": {Name: "controld", Type: ctrld.ResolverTypeDOH, Endpoint: "https://dns.controld.com/p2", Timeout: 100},
		"1": {Name: "nextdns", Type: ctrld.ResolverTypeDOH, Endpoint: "https://dns.nextdns.io/abc", Timeout: 100},
		"2": {Name: "cloudflare", Type: ctrld.ResolverTypeDOH, Endpoint: "https://1.1.1.1/dns-query", Timeout: 100},
		"3": {Name: ptrTestLocal, Type: ctrld.ResolverTypeLegacy, Endpoint: "10.217.83.1:53", Timeout: 100},
	}}
	leak := false
	cfg.Service.LeakOnUpstreamFailure = &leak
	discover := false
	cfg.Service.DiscoverDHCP = &discover
	cfg.Service.DiscoverARP = &discover
	cfg.Service.DiscoverMDNS = &discover
	cfg.Service.DiscoverPtr = &discover
	cfg.Service.DiscoverHosts = &discover
	p := &prog{cfg: cfg, um: newUpstreamMonitor(cfg)}
	p.um.after = func(time.Duration, func()) {}
	p.lanLoopGuard = newLoopGuard()
	p.ptrLoopGuard = newLoopGuard()
	p.ciTable = clientinfo.NewTable(cfg, "", "", nil)
	if local {
		p.localUpstreams = []string{upstreamPrefix + "3"}
	}
	t.Cleanup(func() { p.querySampler.closeExpired(time.Now().Add(querySampleWindow)) })

	var (
		mu    sync.Mutex
		asked []string
	)
	origNewResolver, origRecovery := newResolverFn, queryRecoveryFn
	t.Cleanup(func() { newResolverFn, queryRecoveryFn = origNewResolver, origRecovery })
	newResolverFn = func(uc *ctrld.UpstreamConfig) (ctrld.Resolver, error) {
		return ptrTestResolver{name: uc.Name, answers: answers, mu: &mu, asked: &asked}, nil
	}
	queryRecoveryFn = func(*prog, RecoveryReason) {}
	return p, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(asked)
	}
}

func ptrTestQuery(p *prog, name string, qtype uint16) *proxyResponse {
	msg := new(dns.Msg)
	msg.SetQuestion(name, qtype)
	ufr := &upstreamForResult{
		upstreams: []string{upstreamPrefix + "0", upstreamPrefix + "1", upstreamPrefix + "2"},
		srcAddr:   "10.217.83.10:1234",
	}
	return p.proxy(context.Background(), &proxyRequest{msg: msg, ufr: ufr})
}

// An unanswered private PTR lookup goes to the LAN stage and then to the first
// remote upstream only, not to every configured upstream (#796).
func Test_proxyPrivatePtrAsksOneRemoteUpstream(t *testing.T) {
	captureDebugMainLog(t)
	const ptrName = "252.83.217.10.in-addr.arpa."
	private := privateUpstreamConfig.Name
	for _, tc := range []struct {
		name      string
		local     bool
		answers   map[string]ptrTestAnswer
		wantRcode int
		wantPtr   string
		wantAsked []string
	}{
		{
			name:      "nobody answers, private resolver",
			wantRcode: dns.RcodeNameError,
			wantAsked: []string{private, "controld"},
		},
		{
			name:      "nobody answers, local upstream",
			local:     true,
			wantRcode: dns.RcodeNameError,
			wantAsked: []string{ptrTestLocal, "controld"},
		},
		{
			name:      "the first remote upstream does not answer",
			answers:   map[string]ptrTestAnswer{"controld": {err: true}},
			wantRcode: dns.RcodeNameError,
			wantAsked: []string{private, "controld", "nextdns"},
		},
		{
			name:      "the private resolver answers",
			answers:   map[string]ptrTestAnswer{private: {rcode: dns.RcodeSuccess, ptr: "printer.lan."}},
			wantRcode: dns.RcodeSuccess,
			wantPtr:   "printer.lan.",
			wantAsked: []string{private},
		},
		{
			name:      "the local upstream answers",
			local:     true,
			answers:   map[string]ptrTestAnswer{ptrTestLocal: {rcode: dns.RcodeSuccess, ptr: "printer.lan."}},
			wantRcode: dns.RcodeSuccess,
			wantPtr:   "printer.lan.",
			wantAsked: []string{ptrTestLocal},
		},
		{
			name:      "the private resolver fails, the first remote upstream answers",
			answers:   map[string]ptrTestAnswer{private: {rcode: dns.RcodeServerFailure}, "controld": {rcode: dns.RcodeSuccess, ptr: "printer.example."}},
			wantRcode: dns.RcodeSuccess,
			wantPtr:   "printer.example.",
			wantAsked: []string{private, "controld"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, asked := newPtrTestProg(t, tc.answers, tc.local)
			res := ptrTestQuery(p, ptrName, dns.TypePTR)
			if res == nil || res.answer == nil {
				t.Fatal("the proxy returned no answer")
			}
			if res.answer.Rcode != tc.wantRcode {
				t.Errorf("rcode = %s, want %s", dns.RcodeToString[res.answer.Rcode], dns.RcodeToString[tc.wantRcode])
			}
			if tc.wantPtr != "" {
				if len(res.answer.Answer) != 1 || res.answer.Answer[0].(*dns.PTR).Ptr != tc.wantPtr {
					t.Errorf("answer = %v, want PTR %s", res.answer.Answer, tc.wantPtr)
				}
			}
			if got := asked(); !slices.Equal(got, tc.wantAsked) {
				t.Errorf("asked %v, want %v", got, tc.wantAsked)
			}
		})
	}
}

// home.arpa (RFC 8375) is a LAN name: an unanswered lookup goes to the OS
// resolver only, like .lan, and not to the policy's upstreams.
func Test_proxyHomeArpaIsALanName(t *testing.T) {
	captureDebugMainLog(t)
	for _, name := range []string{"router.home.arpa.", "printer.lan."} {
		t.Run(name, func(t *testing.T) {
			p, asked := newPtrTestProg(t, nil, false)
			res := ptrTestQuery(p, name, dns.TypeA)
			if res == nil || res.answer == nil {
				t.Fatal("the proxy returned no answer")
			}
			if res.answer.Rcode != dns.RcodeNameError {
				t.Errorf("rcode = %s, want NXDOMAIN", dns.RcodeToString[res.answer.Rcode])
			}
			if got, want := asked(), []string{osUpstreamConfig.Name}; !slices.Equal(got, want) {
				t.Errorf("asked %v, want %v", got, want)
			}
		})
	}
}
