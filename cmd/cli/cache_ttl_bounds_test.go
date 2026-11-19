package cli

import (
	"math"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// boundsAnswer returns a question for a.example. and an answer to it with the
// given rcode. A positive answer has one A record with TTL ttl. A NXDOMAIN or
// NODATA answer has an SOA record with TTL ttl. A SERVFAIL answer is empty.
func boundsAnswer(rcode int, empty bool, ttl uint32) (*dns.Msg, *dns.Msg) {
	req := new(dns.Msg)
	req.SetQuestion("a.example.", dns.TypeA)
	answer := new(dns.Msg)
	answer.SetRcode(req, rcode)
	switch {
	case rcode == dns.RcodeSuccess && !empty:
		answer.Answer = append(answer.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   []byte{192, 0, 2, 1},
		})
	case rcode == dns.RcodeNameError, rcode == dns.RcodeSuccess && empty:
		answer.Ns = append(answer.Ns, &dns.SOA{
			Hdr:     dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
			Ns:      "ns.example.",
			Mbox:    "hostmaster.example.",
			Serial:  1,
			Refresh: 1800,
			Retry:   900,
			Expire:  604800,
			Minttl:  ttl,
		})
	}
	return req, answer
}

// cacheBounds adds answer through addCachedResponse, reads it back through
// cachedResponse, and returns how long the cache keeps it and the TTL of the
// first record served from the cache, in whole seconds (-1 if no record).
func cacheBounds(t *testing.T, svc ctrld.ServiceConfig, req, answer *dns.Msg) (lifetime, served int) {
	t.Helper()
	cache, err := dnscache.NewLRUCache(16)
	require.NoError(t, err)
	p := &prog{cfg: &ctrld.Config{Service: svc}, cache: cache}
	key := dnscache.NewKey(req, "upstream.0")
	before := time.Now()
	p.addCachedResponse(key, answer)
	v := cache.Get(key)
	require.NotNil(t, v, "the answer was not cached")
	lifetime = int(v.Expire.Sub(before).Round(time.Second) / time.Second)

	served = -1
	got, _, hit, _, _ := p.cachedResponse(req, "upstream.0", netip.Prefix{}, false, before)
	if lifetime > 0 {
		require.True(t, hit, "the cached answer was not served")
		for _, rr := range append(got.Answer, got.Ns...) {
			served = int(rr.Header().Ttl)
			break
		}
	}
	return lifetime, served
}

func TestCacheTTLBounds(t *testing.T) {
	type kind struct {
		rcode int
		empty bool
	}
	var (
		positive = kind{dns.RcodeSuccess, false}
		nxdomain = kind{dns.RcodeNameError, false}
		nodata   = kind{dns.RcodeSuccess, true}
		servfail = kind{dns.RcodeServerFailure, false}
	)
	tests := []struct {
		name string
		svc  ctrld.ServiceConfig
		kind kind
		ttl  uint32
		want int
	}{
		{"no options: own TTL", ctrld.ServiceConfig{}, positive, 30, 30},
		{"min only: raises a shorter TTL", ctrld.ServiceConfig{CacheTTLMin: 3600}, positive, 30, 3600},
		{"min only: keeps a longer TTL", ctrld.ServiceConfig{CacheTTLMin: 3600}, positive, 7200, 7200},
		{"min only: keeps an equal TTL", ctrld.ServiceConfig{CacheTTLMin: 3600}, positive, 3600, 3600},
		{"min only: raises a zero TTL", ctrld.ServiceConfig{CacheTTLMin: 60}, positive, 0, 60},
		{"max only: lowers a longer TTL", ctrld.ServiceConfig{CacheTTLMax: 600}, positive, 86400, 600},
		{"max only: keeps a shorter TTL", ctrld.ServiceConfig{CacheTTLMax: 600}, positive, 30, 30},
		{"both: in range unchanged", ctrld.ServiceConfig{CacheTTLMin: 60, CacheTTLMax: 600}, positive, 300, 300},
		{"both: below range raised", ctrld.ServiceConfig{CacheTTLMin: 60, CacheTTLMax: 600}, positive, 5, 60},
		{"both: above range lowered", ctrld.ServiceConfig{CacheTTLMin: 60, CacheTTLMax: 600}, positive, 3600, 600},
		{"min above max: max wins", ctrld.ServiceConfig{CacheTTLMin: 900, CacheTTLMax: 600}, positive, 30, 600},
		{"negative values are unset", ctrld.ServiceConfig{CacheTTLMin: -1, CacheTTLMax: -1}, positive, 30, 30},
		{"override wins over min", ctrld.ServiceConfig{CacheTTLOverride: 10, CacheTTLMin: 3600}, positive, 30, 10},
		{"override wins over max", ctrld.ServiceConfig{CacheTTLOverride: 7200, CacheTTLMax: 600}, positive, 30, 7200},
		{"min does not raise NXDOMAIN", ctrld.ServiceConfig{CacheTTLMin: 3600}, nxdomain, 30, 30},
		{"min does not raise NODATA", ctrld.ServiceConfig{CacheTTLMin: 3600}, nodata, 30, 30},
		{"min does not cache an empty SERVFAIL", ctrld.ServiceConfig{CacheTTLMin: 3600}, servfail, 0, 0},
		{"max lowers NXDOMAIN", ctrld.ServiceConfig{CacheTTLMax: 600}, nxdomain, 3600, 600},
		{"max lowers NODATA", ctrld.ServiceConfig{CacheTTLMax: 600}, nodata, 3600, 600},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, answer := boundsAnswer(tc.kind.rcode, tc.kind.empty, tc.ttl)
			lifetime, served := cacheBounds(t, tc.svc, req, answer)
			require.Equal(t, tc.want, lifetime, "cache lifetime")
			if tc.want > 0 {
				// The served TTL counts down from the lifetime; allow one second.
				require.InDelta(t, tc.want, served, 1, "TTL served from the cache")
			}
		})
	}
}

// A CNAME chain that ends in a name with no record of the asked type is NODATA
// (RFC 2308 section 2.2): cache_ttl_min must not raise it. A chain that ends in
// a record of the asked type is positive. A question for CNAME is answered by
// the CNAME itself.
func TestCacheTTLBoundsCNAME(t *testing.T) {
	cname := &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 30},
		Target: "b.example.",
	}
	soa := &dns.SOA{
		Hdr:     dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 30},
		Ns:      "ns.example.",
		Mbox:    "hostmaster.example.",
		Serial:  1,
		Refresh: 1800,
		Retry:   900,
		Expire:  604800,
		Minttl:  30,
	}
	aaaa := &dns.AAAA{
		Hdr:  dns.RR_Header{Name: "b.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 30},
		AAAA: []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
	}
	tests := []struct {
		name   string
		qtype  uint16
		answer []dns.RR
		ns     []dns.RR
		want   int
	}{
		{"CNAME to NODATA is not raised", dns.TypeAAAA, []dns.RR{cname}, []dns.RR{soa}, 30},
		{"CNAME to AAAA is raised", dns.TypeAAAA, []dns.RR{cname, aaaa}, nil, 3600},
		{"question for CNAME is raised", dns.TypeCNAME, []dns.RR{cname}, nil, 3600},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := new(dns.Msg)
			req.SetQuestion("a.example.", tc.qtype)
			answer := new(dns.Msg)
			answer.SetRcode(req, dns.RcodeSuccess)
			for _, rr := range tc.answer {
				answer.Answer = append(answer.Answer, dns.Copy(rr))
			}
			for _, rr := range tc.ns {
				answer.Ns = append(answer.Ns, dns.Copy(rr))
			}
			lifetime, _ := cacheBounds(t, ctrld.ServiceConfig{CacheTTLMin: 3600}, req, answer)
			require.Equal(t, tc.want, lifetime, "cache lifetime")
		})
	}
}

// A cache_ttl_min above the largest TTL is clamped to it instead of wrapping.
// int cannot hold such a value on a 32-bit platform.
func TestCacheTTLBoundsMinClamp(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("int cannot exceed math.MaxUint32")
	}
	big := int64(5000000000)
	_, answer := boundsAnswer(dns.RcodeSuccess, false, 30)
	require.Equal(t, uint32(math.MaxUint32), boundCacheTTL(answer, 30, int(big), 0))
	require.Equal(t, uint32(600), boundCacheTTL(answer, 30, int(big), 600))
}

// The VPN DNS split-routing path in proxy() caches through
// addVPNDNSCachedResponse, not addCachedResponse. cache_ttl_min and
// cache_ttl_max apply there too, after the 60 s limit on a negative answer
// (MR !1160 review).
func TestCacheTTLBoundsVPNDNS(t *testing.T) {
	upstreams := []string{"upstream.0", "upstream.1"}
	tests := []struct {
		name     string
		svc      ctrld.ServiceConfig
		rcode    int
		empty    bool
		aTTL     uint32
		soaTTL   uint32
		wantLife int
	}{
		{name: "max lowers a positive answer", svc: ctrld.ServiceConfig{CacheTTLMax: 600}, rcode: dns.RcodeSuccess, aTTL: 86400, wantLife: 600},
		{name: "min raises a positive answer", svc: ctrld.ServiceConfig{CacheTTLMin: 300}, rcode: dns.RcodeSuccess, aTTL: 20, wantLife: 300},
		{name: "min above max: max wins", svc: ctrld.ServiceConfig{CacheTTLMin: 900, CacheTTLMax: 600}, rcode: dns.RcodeSuccess, aTTL: 20, wantLife: 600},
		{name: "min does not raise NXDOMAIN", svc: ctrld.ServiceConfig{CacheTTLMin: 3600}, rcode: dns.RcodeNameError, soaTTL: 30, wantLife: 30},
		{name: "min does not raise NODATA past the 60 s limit", svc: ctrld.ServiceConfig{CacheTTLMin: 3600}, rcode: dns.RcodeSuccess, empty: true, soaTTL: 3600, wantLife: 60},
		{name: "max lowers the 60 s limit on NXDOMAIN", svc: ctrld.ServiceConfig{CacheTTLMax: 10}, rcode: dns.RcodeNameError, soaTTL: 3600, wantLife: 10},
		{name: "max lowers the 60 s default of SERVFAIL", svc: ctrld.ServiceConfig{CacheTTLMax: 10}, rcode: dns.RcodeServerFailure, wantLife: 10},
		{name: "override wins over max", svc: ctrld.ServiceConfig{CacheTTLOverride: 7200, CacheTTLMax: 600}, rcode: dns.RcodeSuccess, aTTL: 30, wantLife: 7200},
		{name: "cache_negative_ttl wins over max", svc: ctrld.ServiceConfig{CacheNegativeTTL: 900, CacheTTLMax: 600}, rcode: dns.RcodeNameError, soaTTL: 3600, wantLife: 900},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cache, err := dnscache.NewLRUCache(16)
			require.NoError(t, err)
			p := &prog{cfg: &ctrld.Config{Service: tc.svc}, cache: cache}
			req, answer := vpnDNSAnswer(tc.rcode, tc.empty, tc.aTTL, tc.soaTTL)

			before := time.Now()
			p.addVPNDNSCachedResponse(cache, req, upstreams, answer)

			for _, upstream := range upstreams {
				v := cache.Get(dnscache.NewKey(req, upstream))
				require.NotNil(t, v, "no cache entry for %s", upstream)
				got := int(v.Expire.Sub(before).Round(time.Second) / time.Second)
				require.Equal(t, tc.wantLife, got, "cache lifetime for %s", upstream)
			}
			hit, _, ok, _, _ := p.cachedResponse(req, upstreams[0], netip.Prefix{}, false, before)
			require.True(t, ok, "no cache hit")
			for _, ttl := range upstreamTTLs(hit) {
				require.InDelta(t, tc.wantLife, int(ttl), 1, "record TTL on a cache hit")
			}
		})
	}
}

// cache_negative_ttl and cache_servfail_ttl set the lifetime of the answers
// they match, so the bounds do not apply to those answers. A positive answer
// still takes the bounds.
func TestCacheTTLBoundsWithNegativeTTL(t *testing.T) {
	svc := ctrld.ServiceConfig{CacheNegativeTTL: 5, CacheTTLMin: 300, CacheTTLMax: 600}
	req, answer := boundsAnswer(dns.RcodeNameError, false, 3600)
	lifetime, _ := cacheBounds(t, svc, req, answer)
	require.Equal(t, 5, lifetime, "NXDOMAIN takes cache_negative_ttl")

	req, answer = boundsAnswer(dns.RcodeSuccess, false, 30)
	lifetime, _ = cacheBounds(t, svc, req, answer)
	require.Equal(t, 300, lifetime, "positive answer takes cache_ttl_min")
}
