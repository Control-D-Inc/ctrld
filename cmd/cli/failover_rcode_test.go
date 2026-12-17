package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// failoverResolver answers as the upstream named in its table: an rcode, or a
// transport error when the upstream is not listed.
type failoverResolver struct {
	name   string
	rcodes map[string]int
	calls  *[]string
}

func (r failoverResolver) Resolve(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	*r.calls = append(*r.calls, r.name)
	rcode, ok := r.rcodes[r.name]
	if !ok {
		return nil, errors.New("context deadline exceeded")
	}
	answer := new(dns.Msg)
	answer.SetRcode(msg, rcode)
	soa, err := dns.NewRR(r.name + ". 60 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 60")
	if err != nil {
		panic(err)
	}
	answer.Ns = []dns.RR{soa}
	return answer, nil
}

// newFailoverProg returns a prog whose upstreams 0..n-1 are named "u0".."un-1",
// as on a router: no OS resolver catch-all.
func newFailoverProg(t *testing.T, n int, rcodes map[string]int) (*prog, *[]string) {
	t.Helper()
	leak := false
	cfg := &ctrld.Config{Upstream: map[string]*ctrld.UpstreamConfig{}}
	for i := range n {
		name := "u" + string(rune('0'+i))
		cfg.Upstream[string(rune('0'+i))] = &ctrld.UpstreamConfig{
			Name: name, Type: ctrld.ResolverTypeLegacy, Endpoint: "192.0.2." + string(rune('1'+i)) + ":53", Timeout: 100,
		}
	}
	cfg.Service.LeakOnUpstreamFailure = &leak
	cache, err := dnscache.NewLRUCache(16)
	if err != nil {
		t.Fatal(err)
	}
	p := &prog{cfg: cfg, um: newUpstreamMonitor(cfg), health: newQueryHealth(), cache: cache}
	// A new monitor holds back the failure counts for one second.
	for i := range n {
		p.um.clearRecovered(upstreamPrefix + string(rune('0'+i)))
	}
	p.um.after = func(time.Duration, func()) {}
	p.lanLoopGuard = newLoopGuard()
	p.ptrLoopGuard = newLoopGuard()
	t.Cleanup(func() { p.querySampler.closeExpired(time.Now().Add(querySampleWindow)) })

	var calls []string
	orig, origRecovery := newResolverFn, queryRecoveryFn
	t.Cleanup(func() { newResolverFn, queryRecoveryFn = orig, origRecovery })
	newResolverFn = func(uc *ctrld.UpstreamConfig) (ctrld.Resolver, error) {
		return failoverResolver{name: uc.Name, rcodes: rcodes, calls: &calls}, nil
	}
	queryRecoveryFn = func(*prog, RecoveryReason) {}
	return p, &calls
}

func failoverQuery(p *prog, n int, failover []int) *proxyResponse {
	msg := new(dns.Msg)
	msg.SetQuestion("static.klaviyo.com.", dns.TypeHTTPS)
	upstreams := make([]string, n)
	for i := range n {
		upstreams[i] = upstreamPrefix + string(rune('0'+i))
	}
	return p.proxy(context.Background(), &proxyRequest{
		msg:            msg,
		failoverRcodes: failover,
		ufr:            &upstreamForResult{upstreams: upstreams, srcAddr: "192.168.1.10:5353"},
	})
}

// When every upstream answers with a failover rcode, the client gets the last
// answer, not a SERVFAIL made by ctrld (issue #795). Control D answers a
// blocked HTTPS query with REFUSED, and REFUSED in failover_rcodes must not
// turn that block into an outage, or into a query to a provider that does not
// block.
func TestProxyFailoverRcodes(t *testing.T) {
	refusedServfail := []int{dns.RcodeRefused, dns.RcodeServerFailure}
	for _, tc := range []struct {
		name       string
		n          int
		rcodes     map[string]int
		failover   []int
		wantRcode  int
		wantNs     string // owner of the SOA in the authority section, if any
		wantCalls  string
		wantFailed bool // logged "all endpoints failed" and counted a failed query
		wantUpFail map[string]uint64
	}{
		{
			name:      "every upstream answers REFUSED",
			n:         2,
			rcodes:    map[string]int{"u0": dns.RcodeRefused, "u1": dns.RcodeRefused},
			failover:  refusedServfail,
			wantRcode: dns.RcodeRefused, wantNs: "u1.", wantCalls: "u0,u1",
		},
		{
			name:      "a later upstream answers",
			n:         3,
			rcodes:    map[string]int{"u0": dns.RcodeRefused, "u1": dns.RcodeRefused, "u2": dns.RcodeSuccess},
			failover:  refusedServfail,
			wantRcode: dns.RcodeSuccess, wantNs: "u2.", wantCalls: "u0,u1,u2",
		},
		{
			name:      "REFUSED, then a transport failure",
			n:         2,
			rcodes:    map[string]int{"u0": dns.RcodeRefused},
			failover:  refusedServfail,
			wantRcode: dns.RcodeRefused, wantNs: "u0.", wantCalls: "u0,u1",
			wantUpFail: map[string]uint64{upstreamPrefix + "1": 1},
		},
		{
			name:      "no failover rcodes",
			n:         2,
			rcodes:    map[string]int{"u0": dns.RcodeRefused, "u1": dns.RcodeRefused},
			wantRcode: dns.RcodeRefused, wantNs: "u0.", wantCalls: "u0",
		},
		{
			name:       "every upstream fails in transport",
			n:          2,
			rcodes:     map[string]int{},
			failover:   refusedServfail,
			wantRcode:  dns.RcodeServerFailure,
			wantCalls:  "u0,u1",
			wantFailed: true,
			wantUpFail: map[string]uint64{upstreamPrefix + "0": 1, upstreamPrefix + "1": 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureDebugMainLog(t)
			p, calls := newFailoverProg(t, tc.n, tc.rcodes)

			res := failoverQuery(p, tc.n, tc.failover)

			if res.answer == nil {
				t.Fatal("no answer")
			}
			if res.answer.Rcode != tc.wantRcode {
				t.Fatalf("rcode = %s, want %s", dns.RcodeToString[res.answer.Rcode], dns.RcodeToString[tc.wantRcode])
			}
			gotNs := ""
			if len(res.answer.Ns) > 0 {
				gotNs = res.answer.Ns[0].Header().Name
			}
			if gotNs != tc.wantNs {
				t.Fatalf("authority owner = %q, want %q", gotNs, tc.wantNs)
			}
			if got := strings.Join(*calls, ","); got != tc.wantCalls {
				t.Fatalf("upstreams asked = %s, want %s", got, tc.wantCalls)
			}
			if got := strings.Contains(logs.String(), "endpoints failed"); got != tc.wantFailed {
				t.Fatalf("logged all endpoints failed = %v, want %v", got, tc.wantFailed)
			}
			p.health.mu.Lock()
			failed := p.health.failedQueries
			p.health.mu.Unlock()
			if (failed > 0) != tc.wantFailed {
				t.Fatalf("failed client queries = %d, want failed = %v", failed, tc.wantFailed)
			}
			p.um.mu.Lock()
			for i := range tc.n {
				upstream := upstreamPrefix + string(rune('0'+i))
				if got, want := p.um.failureReq[upstream], tc.wantUpFail[upstream]; got != want {
					p.um.mu.Unlock()
					t.Fatalf("%s failure count = %d, want %d", upstream, got, want)
				}
			}
			p.um.mu.Unlock()
		})
	}
}

// The answer served after every upstream answered with a failover rcode is
// not cached: a cache hit under the last upstream's key would serve it
// without asking the earlier upstreams again, so a recovered first upstream
// would not be asked until the entry expires.
func TestProxyFailoverRcodeAnswerNotCached(t *testing.T) {
	captureDebugMainLog(t)
	rcodes := map[string]int{"u0": dns.RcodeRefused, "u1": dns.RcodeRefused}
	p, calls := newFailoverProg(t, 2, rcodes)
	failover := []int{dns.RcodeRefused}

	if res := failoverQuery(p, 2, failover); res.answer.Rcode != dns.RcodeRefused {
		t.Fatalf("first rcode = %s, want REFUSED", dns.RcodeToString[res.answer.Rcode])
	}
	rcodes["u0"] = dns.RcodeSuccess
	res := failoverQuery(p, 2, failover)
	if res.cached || res.answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("second answer: cached = %v, rcode = %s; want a fresh NOERROR", res.cached, dns.RcodeToString[res.answer.Rcode])
	}
	if got := strings.Join(*calls, ","); got != "u0,u1,u0" {
		t.Fatalf("upstreams asked = %s, want u0,u1,u0", got)
	}
}
