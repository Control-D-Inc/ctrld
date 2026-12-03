package cli

import (
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// vpnDNSAnswer returns a question for host.corp.example and an answer to it
// with the given rcode. A NOERROR answer has one A record with TTL aTTL unless
// empty is set. A negative answer has an SOA record with TTL and MINIMUM soaTTL
// in the authority section, as an Active Directory zone has by default (3600).
func vpnDNSAnswer(rcode int, empty bool, aTTL, soaTTL uint32) (*dns.Msg, *dns.Msg) {
	req := new(dns.Msg)
	req.SetQuestion("host.corp.example.", dns.TypeA)
	answer := new(dns.Msg)
	answer.SetRcode(req, rcode)
	if rcode == dns.RcodeSuccess && !empty {
		answer.Answer = append(answer.Answer, ttlTestA("host.corp.example.", aTTL))
	}
	if rcode == dns.RcodeNameError || (rcode == dns.RcodeSuccess && empty) {
		answer.Ns = append(answer.Ns, ttlTestSOA("corp.example.", soaTTL, soaTTL))
	}
	return req, answer
}

// An answer from a VPN DNS server is cached by addVPNDNSCachedResponse, the
// call proxy() makes on the VPN DNS split-routing path. The cache_* options
// apply to it as they do to every other answer. Without them a negative answer
// is cached for at most 60 s, not for its SOA TTL: the cache is not purged when
// a VPN connects or disconnects, so an NXDOMAIN seen while the VPN was coming
// up would otherwise stay for an hour (MR !1159 review).
func TestAddVPNDNSCachedResponseLifetime(t *testing.T) {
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
		{name: "NXDOMAIN with a 1 h SOA is capped at 60 s", rcode: dns.RcodeNameError, soaTTL: 3600, wantLife: 60},
		{name: "NODATA with a 1 h SOA is capped at 60 s", rcode: dns.RcodeSuccess, empty: true, soaTTL: 3600, wantLife: 60},
		{name: "NXDOMAIN with a short SOA keeps it", rcode: dns.RcodeNameError, soaTTL: 30, wantLife: 30},
		{name: "SERVFAIL without records takes 60 s", rcode: dns.RcodeServerFailure, wantLife: 60},
		{name: "positive answer keeps its long TTL", rcode: dns.RcodeSuccess, aTTL: 3600, wantLife: 3600},
		{name: "positive answer keeps its short TTL", rcode: dns.RcodeSuccess, aTTL: 20, wantLife: 20},
		{
			name:  "cache_negative_ttl applies to NXDOMAIN",
			svc:   ctrld.ServiceConfig{CacheNegativeTTL: 5},
			rcode: dns.RcodeNameError, soaTTL: 3600, wantLife: 5,
		},
		{
			name:  "cache_negative_ttl may be longer than 60 s",
			svc:   ctrld.ServiceConfig{CacheNegativeTTL: 900},
			rcode: dns.RcodeNameError, soaTTL: 3600, wantLife: 900,
		},
		{
			name:  "cache_servfail_ttl applies to SERVFAIL",
			svc:   ctrld.ServiceConfig{CacheServfailTTL: 2, CacheNegativeTTL: 5},
			rcode: dns.RcodeServerFailure, wantLife: 2,
		},
		{
			name:  "cache_ttl_override applies to a positive answer",
			svc:   ctrld.ServiceConfig{CacheTTLOverride: 30},
			rcode: dns.RcodeSuccess, aTTL: 3600, wantLife: 30,
		},
		{
			name:  "cache_ttl_override applies to a negative answer without cache_negative_ttl",
			svc:   ctrld.ServiceConfig{CacheTTLOverride: 300},
			rcode: dns.RcodeNameError, soaTTL: 3600, wantLife: 300,
		},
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
				assert.Equal(t, tc.wantLife, got, "cache lifetime for %s", upstream)
			}

			// The reply sent now must not tell the client to keep the answer
			// longer than ctrld does.
			for _, ttl := range upstreamTTLs(answer) {
				assert.LessOrEqual(t, ttl, uint32(tc.wantLife), "record TTL in the first reply")
			}

			// A cache hit serves the same lifetime.
			hit, _, ok, _, _ := p.cachedResponse(req, upstreams[0], netip.Prefix{}, false, time.Now())
			require.True(t, ok, "no cache hit")
			assert.Equal(t, tc.rcode, hit.Rcode)
			for _, ttl := range upstreamTTLs(hit) {
				assert.LessOrEqual(t, ttl, uint32(tc.wantLife), "record TTL on a cache hit")
			}
		})
	}
}
