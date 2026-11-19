package cli

import (
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// cacheTTLAnswer returns an answer to a question for name with the given rcode.
// A NOERROR answer has one A record with TTL 300 unless empty is set. A
// negative answer has an SOA record with TTL 600 in the authority section.
func cacheTTLAnswer(name string, rcode int, empty bool) (*dns.Msg, *dns.Msg) {
	req := new(dns.Msg)
	req.SetQuestion(name, dns.TypeA)
	answer := new(dns.Msg)
	answer.SetRcode(req, rcode)
	if rcode == dns.RcodeSuccess && !empty {
		rr, _ := dns.NewRR(name + " 300 IN A 192.0.2.1")
		answer.Answer = append(answer.Answer, rr)
	}
	if rcode == dns.RcodeNameError || (rcode == dns.RcodeSuccess && empty) {
		soa, _ := dns.NewRR("example. 600 IN SOA ns.example. hostmaster.example. 1 1800 900 604800 600")
		answer.Ns = append(answer.Ns, soa)
	}
	return req, answer
}

// cnameNoDataAnswer returns a NOERROR answer to a qtype question whose answer
// section holds only a CNAME chain. For AAAA it is the NODATA shape of a CDN
// host that has A records only.
func cnameNoDataAnswer(qtype uint16) (*dns.Msg, *dns.Msg) {
	req := new(dns.Msg)
	req.SetQuestion("www.example.", qtype)
	answer := new(dns.Msg)
	answer.SetRcode(req, dns.RcodeSuccess)
	cname, _ := dns.NewRR("www.example. 300 IN CNAME cdn.example.")
	answer.Answer = append(answer.Answer, cname)
	soa, _ := dns.NewRR("example. 600 IN SOA ns.example. hostmaster.example. 1 1800 900 604800 600")
	answer.Ns = append(answer.Ns, soa)
	return req, answer
}

// cachedLifetime adds answer through addCachedResponse and returns how long
// the cache keeps it, in whole seconds.
func cachedLifetime(t *testing.T, svc ctrld.ServiceConfig, req, answer *dns.Msg) int {
	t.Helper()
	cache, err := dnscache.NewLRUCache(16)
	require.NoError(t, err)
	p := &prog{cfg: &ctrld.Config{Service: svc}, cache: cache}
	key := dnscache.NewKey(req, "upstream.0")
	before := time.Now()
	p.addCachedResponse(key, answer)
	v := cache.Get(key)
	require.NotNil(t, v, "the answer was not cached")
	return int(v.Expire.Sub(before).Round(time.Second) / time.Second)
}

// Each kind of answer, with and without cache_ttl_override, with each of the
// new options. A lifetime of 0 means the answer expires at once: a SERVFAIL
// has no record to take a TTL from. REFUSED is not a negative answer.
func TestCacheNegativeTTL(t *testing.T) {
	const (
		positive = "positive"
		nxdomain = "nxdomain"
		nodata   = "nodata"
		servfail = "servfail"
		refused  = "refused"
		cnameND  = "cname-nodata"
		cnameQ   = "cname-question"
	)
	answers := map[string]func() (*dns.Msg, *dns.Msg){
		positive: func() (*dns.Msg, *dns.Msg) { return cacheTTLAnswer("a.example.", dns.RcodeSuccess, false) },
		nxdomain: func() (*dns.Msg, *dns.Msg) { return cacheTTLAnswer("a.example.", dns.RcodeNameError, false) },
		nodata:   func() (*dns.Msg, *dns.Msg) { return cacheTTLAnswer("a.example.", dns.RcodeSuccess, true) },
		servfail: func() (*dns.Msg, *dns.Msg) { return cacheTTLAnswer("a.example.", dns.RcodeServerFailure, false) },
		refused:  func() (*dns.Msg, *dns.Msg) { return cacheTTLAnswer("a.example.", dns.RcodeRefused, false) },
		cnameND:  func() (*dns.Msg, *dns.Msg) { return cnameNoDataAnswer(dns.TypeAAAA) },
		cnameQ:   func() (*dns.Msg, *dns.Msg) { return cnameNoDataAnswer(dns.TypeCNAME) },
	}
	tests := []struct {
		name string
		svc  ctrld.ServiceConfig
		want map[string]int
	}{
		{
			name: "no options: the TTL of the answer",
			svc:  ctrld.ServiceConfig{},
			want: map[string]int{positive: 300, nxdomain: 600, nodata: 600, servfail: 0, refused: 0, cnameND: 300, cnameQ: 300},
		},
		{
			name: "override only: same as before for every answer",
			svc:  ctrld.ServiceConfig{CacheTTLOverride: 3600},
			want: map[string]int{positive: 3600, nxdomain: 3600, nodata: 3600, servfail: 3600, refused: 3600, cnameND: 3600, cnameQ: 3600},
		},
		{
			name: "override and negative",
			svc:  ctrld.ServiceConfig{CacheTTLOverride: 3600, CacheNegativeTTL: 5},
			want: map[string]int{positive: 3600, nxdomain: 5, nodata: 5, servfail: 5, refused: 3600, cnameND: 5, cnameQ: 3600},
		},
		{
			name: "override, negative and servfail",
			svc:  ctrld.ServiceConfig{CacheTTLOverride: 3600, CacheNegativeTTL: 5, CacheServfailTTL: 2},
			want: map[string]int{positive: 3600, nxdomain: 5, nodata: 5, servfail: 2, refused: 3600, cnameND: 5, cnameQ: 3600},
		},
		{
			name: "override and servfail only",
			svc:  ctrld.ServiceConfig{CacheTTLOverride: 3600, CacheServfailTTL: 2},
			want: map[string]int{positive: 3600, nxdomain: 3600, nodata: 3600, servfail: 2, refused: 3600, cnameND: 3600, cnameQ: 3600},
		},
		{
			name: "negative only",
			svc:  ctrld.ServiceConfig{CacheNegativeTTL: 5},
			want: map[string]int{positive: 300, nxdomain: 5, nodata: 5, servfail: 5, refused: 0, cnameND: 5, cnameQ: 300},
		},
		{
			name: "servfail only",
			svc:  ctrld.ServiceConfig{CacheServfailTTL: 2},
			want: map[string]int{positive: 300, nxdomain: 600, nodata: 600, servfail: 2, refused: 0, cnameND: 300, cnameQ: 300},
		},
	}
	for _, tc := range tests {
		for kind, want := range tc.want {
			t.Run(tc.name+"/"+kind, func(t *testing.T) {
				req, answer := answers[kind]()
				if got := cachedLifetime(t, tc.svc, req, answer); got != want {
					t.Fatalf("cache lifetime = %ds, want %ds", got, want)
				}
			})
		}
	}
}

// The record TTLs in the cached answer match its cache lifetime, so a client
// does not keep a negative answer longer than ctrld does.
func TestCacheNegativeTTLSetsRecordTTL(t *testing.T) {
	req, answer := cacheTTLAnswer("a.example.", dns.RcodeNameError, false)
	cachedLifetime(t, ctrld.ServiceConfig{CacheTTLOverride: 3600, CacheNegativeTTL: 5}, req, answer)
	if got := answer.Ns[0].Header().Ttl; got > 5 {
		t.Fatalf("SOA TTL = %d, want at most 5", got)
	}
}
