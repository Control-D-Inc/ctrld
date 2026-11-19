package cli

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Control-D-Inc/ctrld/internal/dnscache"
	"github.com/Control-D-Inc/ctrld/testhelper"
)

func ttlTestProg(t *testing.T, override int) *prog {
	t.Helper()
	cfg := testhelper.SampleConfig(t)
	cfg.Service.CacheTTLOverride = override
	cache, err := dnscache.NewLRUCache(16)
	require.NoError(t, err)
	return &prog{cfg: cfg, cache: cache}
}

func ttlTestCNAME(name, target string, ttl uint32) dns.RR {
	return &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl}, Target: target}
}

func ttlTestA(name string, ttl uint32) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP("192.0.2.1")}
}

func ttlTestSOA(zone string, ttl, minttl uint32) dns.RR {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:      "ns." + zone,
		Mbox:    "hostmaster." + zone,
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  minttl,
	}
}

// upstreamTTLs returns the TTL of every record in msg that the cache rewrites,
// in section order.
func upstreamTTLs(msg *dns.Msg) []uint32 {
	var ttls []uint32
	for _, rr := range msg.Answer {
		ttls = append(ttls, rr.Header().Ttl)
	}
	for _, rr := range msg.Ns {
		ttls = append(ttls, rr.Header().Ttl)
	}
	for _, rr := range msg.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			ttls = append(ttls, rr.Header().Ttl)
		}
	}
	return ttls
}

// TestAddCachedResponseUsesSmallestTTL checks that, with no cache_ttl_override,
// the cache lifetime is the smallest record TTL and that no record sent to a
// client, on the first reply or on a cache hit, has a TTL longer than the
// upstream gave it (issue #669).
func TestAddCachedResponseUsesSmallestTTL(t *testing.T) {
	const upstream = "upstream.0"
	tests := []struct {
		name     string
		qtype    uint16
		build    func(req *dns.Msg) *dns.Msg
		wantLife uint32
	}{
		{
			name:  "CNAME chain with a longer alias TTL",
			qtype: dns.TypeA,
			build: func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				m.SetReply(req)
				m.Answer = []dns.RR{
					ttlTestCNAME("gateway.example.", "gateway.cdn.example.", 43200),
					ttlTestA("gateway.cdn.example.", 120),
				}
				return m
			},
			wantLife: 120,
		},
		{
			name:  "multi-step CNAME chain with the smallest TTL in the middle",
			qtype: dns.TypeA,
			build: func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				m.SetReply(req)
				m.Answer = []dns.RR{
					ttlTestCNAME("gateway.example.", "edge.example.net.", 3600),
					ttlTestCNAME("edge.example.net.", "pop.example.org.", 30),
					ttlTestA("pop.example.org.", 300),
				}
				return m
			},
			wantLife: 30,
		},
		{
			name:  "additional record with a shorter TTL",
			qtype: dns.TypeA,
			build: func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				m.SetReply(req)
				m.Answer = []dns.RR{ttlTestA("gateway.example.", 600)}
				m.Extra = []dns.RR{ttlTestA("ns.example.", 45)}
				m.SetEdns0(1232, false)
				return m
			},
			wantLife: 45,
		},
		{
			name:  "NXDOMAIN uses the SOA MINIMUM when it is smaller than the SOA TTL",
			qtype: dns.TypeA,
			build: func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				m.SetRcode(req, dns.RcodeNameError)
				m.Ns = []dns.RR{ttlTestSOA("example.", 3600, 300)}
				return m
			},
			wantLife: 300,
		},
		{
			name:  "NODATA uses the SOA TTL when it is smaller than the SOA MINIMUM",
			qtype: dns.TypeAAAA,
			build: func(req *dns.Msg) *dns.Msg {
				m := new(dns.Msg)
				m.SetReply(req)
				m.Ns = []dns.RR{ttlTestSOA("example.", 60, 900)}
				return m
			},
			wantLife: 60,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := ttlTestProg(t, 0)
			req := new(dns.Msg)
			req.SetQuestion("gateway.example.", tc.qtype)
			answer := tc.build(req)
			upstreamTTL := upstreamTTLs(answer)
			cnameTTLs := 0
			for _, rr := range answer.Answer {
				if _, ok := rr.(*dns.CNAME); ok {
					cnameTTLs++
				}
			}

			before := time.Now()
			p.addCachedResponse(dnscache.NewKey(req, upstream), answer)

			got := p.cache.Get(dnscache.NewKey(req, upstream))
			require.NotNil(t, got)
			life := got.Expire.Sub(before)
			assert.LessOrEqual(t, life, time.Duration(tc.wantLife)*time.Second+time.Second)
			assert.Greater(t, life, time.Duration(tc.wantLife)*time.Second-2*time.Second)

			for i, ttl := range upstreamTTLs(answer) {
				assert.LessOrEqual(t, ttl, upstreamTTL[i], "first reply record %d", i)
				assert.LessOrEqual(t, ttl, tc.wantLife, "first reply record %d", i)
			}

			hit, _, ok, _, _ := p.cachedResponse(req, upstream, dns64WellKnownPrefix, false, time.Now())
			require.True(t, ok)
			for i, ttl := range upstreamTTLs(hit) {
				assert.LessOrEqual(t, ttl, upstreamTTL[i], "cache hit record %d", i)
				assert.LessOrEqual(t, ttl, tc.wantLife, "cache hit record %d", i)
			}
			if opt := hit.IsEdns0(); answer.IsEdns0() != nil {
				assert.NotNil(t, opt, "the OPT record is kept")
			}
		})
	}
}

// TestAddCachedResponseDNS64UsesSmallestTTL checks the DNS64 synthesized
// entry, which is cached under its own key, with the same rule.
func TestAddCachedResponseDNS64UsesSmallestTTL(t *testing.T) {
	const upstream = "upstream.0"
	p := ttlTestProg(t, 0)
	req := mkAAAAReq("legacy.example")
	synthesized := new(dns.Msg)
	synthesized.SetReply(req)
	synthesized.Answer = []dns.RR{
		ttlTestCNAME(req.Question[0].Name, "legacy.cdn.example.", 43200),
		&dns.AAAA{Hdr: dns.RR_Header{Name: "legacy.cdn.example.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120}, AAAA: net.ParseIP("64:ff9b::c000:201")},
	}

	before := time.Now()
	key := dns64CacheKey(req, upstream, dns64WellKnownPrefix)
	p.addCachedResponse(key, synthesized)

	got := p.cache.Get(key)
	require.NotNil(t, got)
	assert.LessOrEqual(t, got.Expire.Sub(before), 121*time.Second)

	hit, _, ok, dns64Hit, _ := p.cachedResponse(req, upstream, dns64WellKnownPrefix, true, time.Now())
	require.True(t, ok)
	require.True(t, dns64Hit)
	for _, rr := range hit.Answer {
		assert.LessOrEqual(t, rr.Header().Ttl, uint32(120))
	}
}

// TestAddCachedResponseOverrideUnchanged checks that a positive
// cache_ttl_override still sets the lifetime and every record TTL.
func TestAddCachedResponseOverrideUnchanged(t *testing.T) {
	const upstream = "upstream.0"
	p := ttlTestProg(t, 30)
	req := new(dns.Msg)
	req.SetQuestion("gateway.example.", dns.TypeA)
	answer := new(dns.Msg)
	answer.SetReply(req)
	answer.Answer = []dns.RR{
		ttlTestCNAME("gateway.example.", "gateway.cdn.example.", 43200),
		ttlTestA("gateway.cdn.example.", 120),
	}

	before := time.Now()
	p.addCachedResponse(dnscache.NewKey(req, upstream), answer)

	got := p.cache.Get(dnscache.NewKey(req, upstream))
	require.NotNil(t, got)
	life := got.Expire.Sub(before)
	assert.LessOrEqual(t, life, 31*time.Second)
	assert.Greater(t, life, 28*time.Second)
	for _, rr := range answer.Answer {
		assert.LessOrEqual(t, rr.Header().Ttl, uint32(30))
		assert.GreaterOrEqual(t, rr.Header().Ttl, uint32(29))
	}
}

func TestMinTTLFromMsg(t *testing.T) {
	empty := new(dns.Msg)
	ttl, ok := minTTLFromMsg(empty)
	assert.False(t, ok)
	assert.Zero(t, ttl)
	assert.Zero(t, ttlFromMsg(empty))

	optOnly := new(dns.Msg)
	optOnly.SetEdns0(1232, false)
	_, ok = minTTLFromMsg(optOnly)
	assert.False(t, ok, "the OPT record does not give a TTL")

	zero := new(dns.Msg)
	zero.Answer = []dns.RR{ttlTestCNAME("a.example.", "b.example.", 300), ttlTestA("b.example.", 0)}
	ttl, ok = minTTLFromMsg(zero)
	assert.True(t, ok)
	assert.Zero(t, ttl)

	// The SOA MINIMUM bounds a negative answer only.
	positive := new(dns.Msg)
	positive.Answer = []dns.RR{ttlTestA("a.example.", 600)}
	positive.Ns = []dns.RR{ttlTestSOA("example.", 900, 10)}
	ttl, ok = minTTLFromMsg(positive)
	assert.True(t, ok)
	assert.Equal(t, uint32(600), ttl)
}
