package cli

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// nat64TestResolver answers as a DNS64 network resolver when it is the OS
// resolver, and as Control D, which does not synthesize, otherwise. It records
// which resolvers were asked.
type nat64TestResolver struct {
	os    bool
	mu    *sync.Mutex
	asked *[]string
}

func (r nat64TestResolver) Resolve(_ context.Context, msg *dns.Msg) (*dns.Msg, error) {
	name := "upstream"
	if r.os {
		name = upstreamOS
	}
	r.mu.Lock()
	*r.asked = append(*r.asked, name)
	r.mu.Unlock()
	answer := new(dns.Msg)
	answer.SetReply(msg)
	if r.os && msg.Question[0].Qtype == dns.TypeAAAA {
		answer.Answer = append(answer.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
			AAAA: net.ParseIP("64:ff9b::c000:aa"),
		})
	}
	return answer, nil
}

// The RFC 7050 NAT64 prefix discovery lookup goes to the network's resolver,
// not to Control D, whatever the policy: only the network's DNS64 resolver
// knows the prefix, and macOS starts its CLAT on an IPv6-only network only
// when the lookup returns one. Control D answers it with no address (#752).
// The answer is not cached, so it does not outlive a move to another network.
// Every other lookup still goes to the policy's upstream.
func TestNAT64DiscoveryUsesOSResolver(t *testing.T) {
	for _, tc := range []struct {
		name    string
		qname   string
		qtype   uint16
		matched bool
		wantOS  bool
	}{
		{"discovery, default routing", "ipv4only.arpa.", dns.TypeAAAA, false, true},
		{"discovery, any case", "IPv4Only.Arpa.", dns.TypeAAAA, false, true},
		{"discovery, matched policy", "ipv4only.arpa.", dns.TypeAAAA, true, true},
		{"A lookup of the name", "ipv4only.arpa.", dns.TypeA, false, false},
		{"other name", "example.com.", dns.TypeAAAA, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureDebugMainLog(t)
			cfg := &ctrld.Config{Upstream: map[string]*ctrld.UpstreamConfig{
				"0": {Name: "control d", Type: ctrld.ResolverTypeDOH, Endpoint: "https://192.0.2.1/dns-query", Timeout: 100},
			}}
			cache, err := dnscache.NewLRUCache(16)
			if err != nil {
				t.Fatal(err)
			}
			p := &prog{cfg: cfg, um: newUpstreamMonitor(cfg), cache: cache}
			p.um.after = func(time.Duration, func()) {}
			p.lanLoopGuard = newLoopGuard()
			p.ptrLoopGuard = newLoopGuard()
			t.Cleanup(func() { p.querySampler.closeExpired(time.Now().Add(querySampleWindow)) })
			stubNetworkNameservers(t, true)
			var mu sync.Mutex
			var asked []string
			oldResolver := newResolverFn
			t.Cleanup(func() { newResolverFn = oldResolver })
			newResolverFn = func(uc *ctrld.UpstreamConfig) (ctrld.Resolver, error) {
				return nat64TestResolver{os: uc.Name == osUpstreamConfig.Name, mu: &mu, asked: &asked}, nil
			}
			msg := new(dns.Msg)
			msg.SetQuestion(tc.qname, tc.qtype)
			ufr := &upstreamForResult{upstreams: []string{upstreamPrefix + "0"}, srcAddr: "127.0.0.1:5353"}
			if tc.matched {
				ufr.matched = true
				ufr.matchedPolicy = "policy"
				ufr.matchedNetwork = "network"
				ufr.matchedRule = "rule"
			}

			res := p.proxy(context.Background(), &proxyRequest{msg: msg, ufr: ufr})

			if res.answer == nil || res.answer.Rcode != dns.RcodeSuccess {
				t.Fatalf("answer = %v, want NOERROR", res.answer)
			}
			want := "upstream"
			if tc.wantOS {
				want = upstreamOS
			}
			if len(asked) != 1 || asked[0] != want {
				t.Fatalf("asked %v, want [%s]", asked, want)
			}
			if tc.wantOS {
				if len(res.answer.Answer) != 1 {
					t.Fatalf("discovery answer = %v, want the network's AAAA", res.answer)
				}
				for _, upstream := range []string{upstreamOS, upstreamPrefix + "0"} {
					if v := cache.Get(dnscache.NewKey(msg, upstream)); v != nil {
						t.Fatalf("discovery answer cached for %s", upstream)
					}
				}
			}
		})
	}
}

// stubNetworkNameservers sets whether the OS resolver holds a nameserver of
// the network.
func stubNetworkNameservers(t *testing.T, have bool) {
	t.Helper()
	old := osResolverHasNetworkNameserversFn
	t.Cleanup(func() { osResolverHasNetworkNameserversFn = old })
	osResolverHasNetworkNameserversFn = func() bool { return have }
}

// With no nameserver of the network, the discovery lookup has no DNS64
// resolver to reach, so the network has no NAT64 prefix. ctrld answers that,
// NOERROR with no address, as Control D did before the lookup went to the
// network, instead of a SERVFAIL for every lookup (#801). Right after a
// network change the nameservers may not be read yet: the lookup then still
// goes to the OS resolver, and a failure is dropped so the host retries.
func TestNAT64DiscoveryWithoutNetworkNameservers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stale    bool
		wantSent bool
		wantDrop bool
	}{
		{"no network nameservers", false, false, false},
		{"nameservers not read since a network change", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			captureDebugMainLog(t)
			noLeak := false
			cfg := &ctrld.Config{
				Service: ctrld.ServiceConfig{LeakOnUpstreamFailure: &noLeak},
				Upstream: map[string]*ctrld.UpstreamConfig{
					"0": {Name: "control d", Type: ctrld.ResolverTypeDOH, Endpoint: "https://192.0.2.1/dns-query", Timeout: 100},
				},
			}
			p := &prog{cfg: cfg, um: newUpstreamMonitor(cfg)}
			p.um.after = func(time.Duration, func()) {}
			p.lanLoopGuard = newLoopGuard()
			p.ptrLoopGuard = newLoopGuard()
			t.Cleanup(func() { p.querySampler.closeExpired(time.Now().Add(querySampleWindow)) })
			stubNetworkNameservers(t, false)
			if tc.stale {
				p.markOSResolverStale()
			}
			var mu sync.Mutex
			var asked []string
			oldResolver := newResolverFn
			t.Cleanup(func() { newResolverFn = oldResolver })
			newResolverFn = func(uc *ctrld.UpstreamConfig) (ctrld.Resolver, error) {
				mu.Lock()
				asked = append(asked, uc.Name)
				mu.Unlock()
				return failingResolver{}, nil
			}
			msg := new(dns.Msg)
			msg.SetQuestion("ipv4only.arpa.", dns.TypeAAAA)
			ufr := &upstreamForResult{upstreams: []string{upstreamPrefix + "0"}, srcAddr: "127.0.0.1:5353"}

			res := p.proxy(context.Background(), &proxyRequest{msg: msg, ufr: ufr})

			if sent := len(asked) > 0; sent != tc.wantSent {
				t.Fatalf("asked %v, want sent = %v", asked, tc.wantSent)
			}
			if tc.wantDrop {
				if !res.drop {
					t.Fatalf("answer = %v, want the lookup dropped", res.answer)
				}
				return
			}
			if res.answer == nil || res.answer.Rcode != dns.RcodeSuccess || len(res.answer.Answer) != 0 {
				t.Fatalf("answer = %v, want NOERROR with no address", res.answer)
			}
			if !res.answer.Response || res.answer.Id != msg.Id {
				t.Fatalf("answer = %v, want a reply to the query", res.answer)
			}
		})
	}
}

// failingResolver fails every query before it is sent.
type failingResolver struct{}

func (failingResolver) Resolve(context.Context, *dns.Msg) (*dns.Msg, error) {
	return nil, errors.New("dial udp: connect: invalid argument")
}
