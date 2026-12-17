package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/controld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
	ctrldnet "github.com/Control-D-Inc/ctrld/internal/net"
	"github.com/Control-D-Inc/ctrld/internal/router"
)

const (
	staleTTL = 60 * time.Second
	localTTL = 3600 * time.Second
	// zpaDNSEchoDomain is Zscaler Client Connector's fixed public health-check
	// name. Client Connector must see the answer to it arrive on its own DNS
	// path before it will synthesize addresses for Private Access applications.
	zpaDNSEchoDomain = "dnsechotest.zscaler.com"
	// zpaDNSEchoPolicyName is reported as the matched policy when the built-in
	// ZPA DNS echo bypass routes a query, so log lines name the reason.
	zpaDNSEchoPolicyName = "Built-in ZPA DNS echo bypass"
	// noRuleMatched is the matchedRule placeholder used when no listener domain
	// rule matched the query. It is compared, not only logged: the built-in ZPA
	// echo bypass yields to an explicit domain rule for the same name.
	noRuleMatched = "no rule"
	// EDNS0_OPTION_MAC is dnsmasq EDNS0 code for adding mac option.
	// https://thekelleys.org.uk/gitweb/?p=dnsmasq.git;a=blob;f=src/dns-protocol.h;h=76ac66a8c28317e9c121a74ab5fd0e20f6237dc8;hb=HEAD#l81
	// This is also dns.EDNS0LOCALSTART, but define our own constant here for clarification.
	EDNS0_OPTION_MAC = 0xFDE9

	// selfUninstallMaxQueries is the number of REFUSED answers that the device
	// check lets pass. It starts on the first REFUSED answer after more than
	// this number.
	selfUninstallMaxQueries = 32
)

// zpaDNSEchoBypassEnabled limits the built-in ZPA DNS echo bypass to macOS,
// the only platform where pf interception is known to break Zscaler Private
// Access. Tests override it.
var zpaDNSEchoBypassEnabled = runtime.GOOS == "darwin"

// zpaDNSEchoBypassActive reports whether the built-in Zscaler DNS echo bypass
// applies. Like every other VPN accommodation it is skipped in
// --intercept-mode hard, where the operator has asked for all DNS to go
// through ctrld with no split routing.
func zpaDNSEchoBypassActive() bool {
	return zpaDNSEchoBypassEnabled && dnsIntercept && !hardIntercept
}

var osUpstreamConfig = &ctrld.UpstreamConfig{
	Name:    "OS resolver",
	Type:    ctrld.ResolverTypeOS,
	Timeout: 3000,
}

var privateUpstreamConfig = &ctrld.UpstreamConfig{
	Name:    "Private resolver",
	Type:    ctrld.ResolverTypePrivate,
	Timeout: 2000,
}

var localUpstreamConfig = &ctrld.UpstreamConfig{
	Name:    "Local resolver",
	Type:    ctrld.ResolverTypeLocal,
	Timeout: 2000,
}

// proxyRequest contains data for proxying a DNS query to upstream.
type proxyRequest struct {
	msg            *dns.Msg
	ci             *ctrld.ClientInfo
	failoverRcodes []int
	ufr            *upstreamForResult
}

// proxyResponse contains data for proxying a DNS response from upstream.
type proxyResponse struct {
	answer     *dns.Msg
	cached     bool
	clientInfo bool
	upstream   string
	// drop asks the server to send no reply, so the client retries; answer
	// is nil then.
	drop bool
}

// upstreamForResult represents the result of processing rules for a request.
type upstreamForResult struct {
	upstreams      []string
	matchedPolicy  string
	matchedNetwork string
	matchedRule    string
	matched        bool
	srcAddr        string
	// zpaDNSEcho reports that the built-in Zscaler DNS echo bypass chose the
	// upstreams. proxy() keeps this query out of the response cache so Client
	// Connector's health check reaches the OS resolver on every poll.
	zpaDNSEcho bool
	// networkBound reports that the endpoint is off the network of a Network
	// Bound profile, so every query goes to the OS resolver.
	networkBound bool
}

// responseCache returns the response cache, or nil when caching is off, with
// the serve-stale setting. A reload replaces the cache and p.cfg while the
// listeners keep serving, so the read takes p.mu.
func (p *prog) responseCache() (cache dnscache.Cacher, serveStale bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cfg != nil {
		serveStale = p.cfg.Service.CacheServeStale
	}
	return p.cache, serveStale
}

// purgeCacheFor purges the response cache when domain is one of the cache
// flush domains, and reports whether it did. A reload replaces the cache and
// the flush domains, so the read takes p.mu.
func (p *prog) purgeCacheFor(domain string) bool {
	p.mu.Lock()
	_, flush := p.cacheFlushDomainsMap[domain]
	cache := p.cache
	p.mu.Unlock()
	if !flush || cache == nil {
		return false
	}
	cache.Purge()
	return true
}

func (p *prog) addCachedResponse(key dnscache.Key, answer *dns.Msg) {
	ttl := ttlFromMsg(answer)
	now := time.Now()
	expired := now.Add(time.Duration(ttl) * time.Second)
	p.mu.Lock()
	cache, cachedTTL, ttlMin, ttlMax := p.cache, 0, 0, 0
	if p.cfg != nil {
		cachedTTL = cacheLifetime(&p.cfg.Service, answer)
		ttlMin, ttlMax = p.cfg.Service.CacheTTLMin, p.cfg.Service.CacheTTLMax
	}
	p.mu.Unlock()
	if cache == nil {
		return
	}
	if cachedTTL > 0 {
		expired = now.Add(time.Duration(cachedTTL) * time.Second)
	} else if bounded := boundCacheTTL(answer, ttl, ttlMin, ttlMax); bounded != ttl {
		expired = now.Add(time.Duration(bounded) * time.Second)
	}
	setCachedAnswerTTL(answer, now, expired)
	stripMacOption(answer)
	cache.Add(key, dnscache.NewValue(answer, expired))
}

// cacheLifetime returns the configured cache lifetime of answer in seconds, or
// 0 when the TTL of the answer applies. A negative answer (NXDOMAIN, or NOERROR
// with no record of the asked type) takes cache_negative_ttl, and SERVFAIL takes
// cache_servfail_ttl, then cache_negative_ttl. An answer whose option is not
// set, and every positive answer, takes cache_ttl_override.
func cacheLifetime(svc *ctrld.ServiceConfig, answer *dns.Msg) int {
	if svc == nil || answer == nil {
		return 0
	}
	switch {
	case answer.Rcode == dns.RcodeServerFailure:
		if svc.CacheServfailTTL > 0 {
			return svc.CacheServfailTTL
		}
		if svc.CacheNegativeTTL > 0 {
			return svc.CacheNegativeTTL
		}
	case answer.Rcode == dns.RcodeNameError,
		answer.Rcode == dns.RcodeSuccess && isNoData(answer):
		if svc.CacheNegativeTTL > 0 {
			return svc.CacheNegativeTTL
		}
	}
	return svc.CacheTTLOverride
}

// vpnDNSDefaultTTL is the cache lifetime of a VPN DNS answer with no record
// TTL, and the longest a negative VPN DNS answer is cached when no cache_*
// option sets its lifetime (see vpnDNSCacheLifetime).
const vpnDNSDefaultTTL = 60 * time.Second

// addVPNDNSCachedResponse caches answer, from a VPN DNS server, under the
// cache key of every upstream, for vpnDNSCacheLifetime. Like addCachedResponse,
// it sets the record TTLs to that lifetime, so the reply sent now does not
// carry a TTL longer than ctrld keeps the answer.
func (p *prog) addVPNDNSCachedResponse(cache dnscache.Cacher, req *dns.Msg, upstreams []string, answer *dns.Msg) {
	now := time.Now()
	expire := now.Add(p.vpnDNSCacheLifetime(answer))
	setCachedAnswerTTL(answer, now, expire)
	stripMacOption(answer)
	for _, upstream := range upstreams {
		cache.Add(dnscache.NewKey(req, upstream), dnscache.NewValue(answer, expire))
	}
}

// vpnDNSCacheLifetime returns how long an answer from a VPN DNS server is
// cached. cache_negative_ttl, cache_servfail_ttl and cache_ttl_override apply
// as they do to any other answer (see cacheLifetime). Without them the answer
// is cached for its smallest record TTL, or vpnDNSDefaultTTL if it has no
// record with a TTL, bounded by cache_ttl_min and cache_ttl_max (see
// boundCacheTTL).
//
// A negative answer without a configured lifetime is cached for at most
// vpnDNSDefaultTTL. Its SOA TTL is often an hour on corporate (Active
// Directory) zones, the cache is not purged when a VPN connects or
// disconnects, and an NXDOMAIN from a VPN DNS server is often transient: the
// VPN is still bringing up its routes, or the host was just registered.
func (p *prog) vpnDNSCacheLifetime(answer *dns.Msg) time.Duration {
	p.mu.Lock()
	configured, ttlMin, ttlMax := 0, 0, 0
	if p.cfg != nil {
		configured = cacheLifetime(&p.cfg.Service, answer)
		ttlMin, ttlMax = p.cfg.Service.CacheTTLMin, p.cfg.Service.CacheTTLMax
	}
	p.mu.Unlock()
	if configured > 0 {
		return time.Duration(configured) * time.Second
	}
	ttl := vpnDNSDefaultTTL
	if v, ok := minTTLFromMsg(answer); ok {
		ttl = time.Duration(v) * time.Second
	}
	if isNegativeAnswer(answer) && ttl > vpnDNSDefaultTTL {
		ttl = vpnDNSDefaultTTL
	}
	secs := boundCacheTTL(answer, uint32(ttl/time.Second), ttlMin, ttlMax)
	// boundCacheTTL leaves an answer with no record alone, but here such an
	// answer still gets vpnDNSDefaultTTL, which cache_ttl_max also bounds.
	if ttlMax > 0 && int64(secs) > int64(ttlMax) {
		secs = uint32(ttlMax)
	}
	return time.Duration(secs) * time.Second
}

// isNegativeAnswer reports whether answer is an NXDOMAIN, a NODATA (see
// isNoData) or a SERVFAIL, the answers that cacheLifetime gives
// cache_negative_ttl or cache_servfail_ttl.
func isNegativeAnswer(answer *dns.Msg) bool {
	switch answer.Rcode {
	case dns.RcodeNameError, dns.RcodeServerFailure:
		return true
	case dns.RcodeSuccess:
		return isNoData(answer)
	}
	return false
}

// isNoData reports whether a NOERROR answer has no record of the asked type
// (RFC 2308 section 2.2): an empty answer section, or only a CNAME chain to a
// name without that type. A CNAME or ANY question is answered by any record.
func isNoData(answer *dns.Msg) bool {
	if len(answer.Question) == 0 {
		return len(answer.Answer) == 0
	}
	qtype := answer.Question[0].Qtype
	if qtype == dns.TypeCNAME || qtype == dns.TypeANY {
		return len(answer.Answer) == 0
	}
	for _, rr := range answer.Answer {
		if rr.Header().Rrtype == qtype {
			return false
		}
	}
	return true
}

// boundCacheTTL applies cache_ttl_min and cache_ttl_max to ttl, the lifetime
// that answer takes from its own records. A value of 0 or less leaves that bound
// unset. cache_ttl_max applies to every answer with a record. cache_ttl_min
// applies only to a positive answer (NOERROR, and not NODATA, see isNoData), so
// that it does not keep a NXDOMAIN, NODATA or SERVFAIL for longer. When both
// are set and cache_ttl_min is larger, cache_ttl_max wins.
func boundCacheTTL(answer *dns.Msg, ttl uint32, ttlMin, ttlMax int) uint32 {
	if answer == nil || len(answer.Answer)+len(answer.Ns) == 0 {
		return ttl
	}
	positive := answer.Rcode == dns.RcodeSuccess && !isNoData(answer)
	if ttlMin > 0 && positive && int64(ttl) < int64(ttlMin) {
		ttl = uint32(min(int64(ttlMin), math.MaxUint32))
	}
	if ttlMax > 0 && int64(ttl) > int64(ttlMax) {
		ttl = uint32(ttlMax)
	}
	return ttl
}

func (p *prog) cachedResponse(req *dns.Msg, upstream string, dns64Prefix netip.Prefix, dns64Active bool, now time.Time) (answer, stale *dns.Msg, hit, dns64Hit, dns64Bypass bool) {
	cache, _ := p.responseCache()
	if cache == nil {
		return nil, nil, false, false, false
	}
	if dns64Active && dns64RequestAllowed(req) {
		if cachedValue := cache.Get(dns64CacheKey(req, upstream, dns64Prefix)); cachedValue != nil {
			answer = cachedValue.Msg.Copy()
			ctrld.SetCacheReply(answer, req, answer.Rcode)
			if cachedValue.Expire.After(now) {
				setCachedAnswerTTL(answer, now, cachedValue.Expire)
				return answer, nil, true, true, false
			}
			stale = answer
		}
	}

	cachedValue := cache.Get(dnscache.NewKey(req, upstream))
	if cachedValue == nil {
		return nil, stale, false, false, false
	}
	answer = cachedValue.Msg.Copy()
	ctrld.SetCacheReply(answer, req, answer.Rcode)
	if cachedValue.Expire.After(now) {
		if dns64Eligible(req, answer) && dns64Active {
			if stale == nil {
				stale = answer
			}
			return nil, stale, false, false, true
		}
		setCachedAnswerTTL(answer, now, cachedValue.Expire)
		return answer, stale, true, false, false
	}
	if stale == nil {
		stale = answer
	}
	return nil, stale, false, false, false
}

// listenerConfig returns the key and the config of the listener that the DNS
// server of listenerNum serves, as its handler reads them for each query. A
// reload replaces p.cfg under p.mu while the listener keeps serving, so the
// read takes p.mu too. On mobile, a reload can give the server the listener
// of another key, and the key selects the default upstream.
func (p *prog) listenerConfig(listenerNum string) (string, *ctrld.ListenerConfig) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := configKey(listenerNum, p.servedAs)
	return key, p.cfg.Listener[key]
}

// clientIDPref returns the client ID preference of the service config. The
// DNS handler reads it for each query while a reload can replace p.cfg, so the
// read takes p.mu.
func (p *prog) clientIDPref() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg.Service.ClientIDPref
}

func (p *prog) serveDNS(listenerNum string) error {
	// A reload can replace p.cfg while the listeners start, so read the config
	// that the listeners use under p.mu, once.
	p.mu.Lock()
	listenerConfig := p.cfg.Listener[listenerNum]
	interceptMode := p.cfg.Service.InterceptMode
	p.mu.Unlock()
	// make sure ip is allocated
	if allocErr := p.allocateIP(listenerConfig.IP); allocErr != nil {
		mainLog.Load().Error().Err(allocErr).Str("ip", listenerConfig.IP).Msg("serveUDP: failed to allocate listen ip")
		return allocErr
	}

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		w = udpSizeResponseWriter{ResponseWriter: w, request: m}
		// Before the semaphore: a returned query of ctrld's own must be answered
		// even when every slot is held by the queries waiting for it.
		if p.handleSelfQuery(w, m) {
			return
		}
		p.sema.acquire()
		defer p.sema.release()
		if len(m.Question) == 0 {
			answer := new(dns.Msg)
			answer.SetRcode(m, dns.RcodeFormatError)
			_ = w.WriteMsg(answer)
			return
		}
		listenerKey, listenerConfig := p.listenerConfig(listenerNum)
		reqId := requestID()
		ctx := context.WithValue(context.Background(), ctrld.ReqIdCtxKey{}, reqId)
		if listenerConfig == nil {
			ctrld.Log(ctx, p.querySampler.event(sampleClassNoListenerConfig, ""), "no config for [listener.%s], answering SERVFAIL", listenerKey)
			p.health.countQuery()
			p.health.countFailedQuery()
			answer := new(dns.Msg)
			answer.SetRcode(m, dns.RcodeServerFailure)
			_ = w.WriteMsg(answer)
			return
		}
		if refuseWanClient(listenerConfig.AllowWanClients, w.RemoteAddr(), w.LocalAddr()) {
			ctrld.Log(ctx, mainLog.Load().Debug(), "query refused, listener does not allow WAN clients: %s", w.RemoteAddr().String())
			answer := new(dns.Msg)
			answer.SetRcode(m, dns.RcodeRefused)
			_ = w.WriteMsg(answer)
			return
		}
		go p.detectLoop(m)
		q := m.Question[0]
		domain := canonicalName(q.Name)
		switch {
		case domain == "":
			answer := new(dns.Msg)
			answer.SetRcode(m, dns.RcodeFormatError)
			_ = w.WriteMsg(answer)
			return
		case domain == selfCheckInternalTestDomain:
			answer := resolveInternalDomainTestQuery(ctx, domain, m)
			_ = w.WriteMsg(answer)
			return
		}

		// Interception probe: if we're expecting a probe query and this matches,
		// signal the prober and respond NXDOMAIN. Used by both macOS pf probes
		// (_pf-probe-*) and Windows NRPT probes (_nrpt-probe-*) to verify that
		// DNS interception is actually routing queries to ctrld's listener.
		if p.signalInterceptProbe(domain) {
			answer := new(dns.Msg)
			answer.SetRcode(m, dns.RcodeNameError) // NXDOMAIN
			_ = w.WriteMsg(answer)
			return
		}

		if p.purgeCacheFor(domain) {
			ctrld.Log(ctx, mainLog.Load().Debug(), "received query %q, local cache is purged", domain)
		}
		remoteIP, _, _ := net.SplitHostPort(w.RemoteAddr().String())
		ci := p.getClientInfo(remoteIP, m)
		ci.ClientIDPref = p.clientIDPref()
		stripClientSubnet(m)
		remoteAddr := spoofRemoteAddr(w.RemoteAddr(), ci)
		fmtSrcToDest := fmtRemoteToLocal(listenerKey, ci.Hostname, remoteAddr.String())
		t := time.Now()
		ctrld.Log(ctx, mainLog.Load().Info(), "QUERY: %s: %s %s", fmtSrcToDest, dns.TypeToString[q.Qtype], domain)
		ur := p.upstreamFor(ctx, listenerKey, listenerConfig, remoteAddr, ci.Mac, domain)

		labelValues := make([]string, 0, len(statsQueriesCountLabels))
		labelValues = append(labelValues, net.JoinHostPort(listenerConfig.IP, strconv.Itoa(listenerConfig.Port)))
		labelValues = append(labelValues, ci.IP)
		labelValues = append(labelValues, ci.Mac)
		labelValues = append(labelValues, ci.Hostname)

		var answer *dns.Msg
		if !ur.matched && listenerConfig.Restricted {
			ctrld.Log(ctx, mainLog.Load().Info(), "query refused, %s does not match any network policy", remoteAddr.String())
			answer = new(dns.Msg)
			answer.SetRcode(m, dns.RcodeRefused)
			labelValues = append(labelValues, "") // no upstream
		} else {
			var failoverRcode []int
			if listenerConfig.Policy != nil {
				failoverRcode = listenerConfig.Policy.FailoverRcodeNumbers
			}
			pr := p.proxy(ctx, &proxyRequest{
				msg:            m,
				ci:             ci,
				failoverRcodes: failoverRcode,
				ufr:            ur,
			})
			if pr.drop {
				p.health.countQuery()
				return
			}
			p.countAnswerForDeviceCheck(pr.answer)

			answer = pr.answer
			rtt := time.Since(t)
			ctrld.Log(ctx, mainLog.Load().Debug(), "received response of %d bytes in %s", answer.Len(), rtt)
			upstream := pr.upstream
			switch {
			case pr.cached:
				upstream = "cache"
			case pr.clientInfo:
				upstream = "client_info_table"
			}
			labelValues = append(labelValues, upstream)
		}
		labelValues = append(labelValues, dns.TypeToString[q.Qtype])
		labelValues = append(labelValues, dns.RcodeToString[answer.Rcode])
		// The grade of the window must not depend on the goroutine below.
		p.health.countQuery()
		go func() {
			p.WithLabelValuesInc(statsQueriesCount, labelValues...)
			p.WithLabelValuesInc(statsClientQueriesCount, []string{ci.IP, ci.Mac, ci.Hostname}...)
			p.forceFetchingAPI(domain)
		}()
		if err := w.WriteMsg(answer); err != nil {
			ctrld.Log(ctx, p.querySampler.event(sampleClassSendResponseFailed, "").Err(err), "serveDNS: failed to send DNS response to client")
		}
	})

	g, ctx := errgroup.WithContext(context.Background())
	for _, proto := range []string{"udp", "tcp"} {
		proto := proto
		if needLocalIPv6Listener(interceptMode) {
			g.Go(func() error {
				s, errCh := runDNSServer(net.JoinHostPort("::1", strconv.Itoa(listenerConfig.Port)), proto, handler)
				defer s.Shutdown()
				select {
				case <-p.stopCh:
				case <-p.runAbortCh:
				case <-ctx.Done():
				case err := <-errCh:
					// Local ipv6 listener should not terminate ctrld.
					// It's a workaround for a quirk on Windows.
					mainLog.Load().Warn().Err(err).Msg("local ipv6 listener failed")
				}
				return nil
			})
		}
		// When we spawn a listener on 127.0.0.1, also spawn listeners on the RFC1918 addresses of the machine
		// if explicitly set via setting rfc1918 flag, so ctrld could receive queries from LAN clients.
		if needRFC1918Listeners(listenerConfig) {
			g.Go(func() error {
				for _, addr := range ctrld.Rfc1918Addresses() {
					func() {
						listenAddr := net.JoinHostPort(addr, strconv.Itoa(listenerConfig.Port))
						s, errCh := runDNSServer(listenAddr, proto, handler)
						defer s.Shutdown()
						select {
						case <-p.stopCh:
						case <-p.runAbortCh:
						case <-ctx.Done():
						case err := <-errCh:
							// RFC1918 listener should not terminate ctrld.
							// It's a workaround for a quirk on system with systemd-resolved.
							mainLog.Load().Warn().Err(err).Msgf("could not listen on %s: %s", proto, listenAddr)
						}
					}()
				}
				return nil
			})
		}
		g.Go(func() error {
			addr := net.JoinHostPort(listenerConfig.IP, strconv.Itoa(listenerConfig.Port))
			s, errCh := runDNSServer(addr, proto, handler)
			defer s.Shutdown()

			select {
			case p.started <- struct{}{}:
			case <-p.stopCh:
				return nil
			case <-p.runAbortCh:
				return nil
			case <-ctx.Done():
				return nil
			}

			select {
			case <-p.stopCh:
			case <-p.runAbortCh:
			case <-ctx.Done():
			case err := <-errCh:
				return err
			}
			return nil
		})
	}
	return g.Wait()
}

// upstreamFor returns the list of upstreams for resolving the given domain,
// matching by policies defined in the listener config. The second return value
// reports whether the domain matches the policy.
//
// Though domain policy has higher priority than network policy, it is still
// processed later, because policy logging want to know whether a network rule
// is disregarded in favor of the domain level rule.
func (p *prog) upstreamFor(ctx context.Context, defaultUpstreamNum string, lc *ctrld.ListenerConfig, addr net.Addr, srcMac, domain string) (res *upstreamForResult) {
	upstreams := []string{upstreamPrefix + defaultUpstreamNum}
	matchedPolicy := "no policy"
	matchedNetwork := "no network"
	matchedRule := noRuleMatched
	matched := false
	zpaDNSEcho := false
	res = &upstreamForResult{srcAddr: addr.String()}

	defer func() {
		// Network Bound profile, off the organization network: the profile is
		// not in effect, so the query goes to the network's own resolvers.
		// proxy() keeps it off Control D's public fallback (76.76.2.0). This
		// runs after policy evaluation and leaves `matched` alone, because
		// serveDNS also reads it as the source authorization of a Restricted
		// listener.
		//
		// Control D's verify domain is ctrld's own check that the Control D
		// upstream answers, not a lookup of the user's. It keeps going to
		// Control D: the start self-check resolves it through the listener,
		// and the OS resolver answers it with no address, so off the network
		// every `ctrld start` failed its self-check (exit 53) and rolled the
		// install back.
		if p.networkBound.bypass() && !ctrld.IsControlDVerifyDomain(domain) {
			res.upstreams = nil
			res.matched = matched
			res.matchedPolicy = networkBoundPolicyName
			res.matchedNetwork = matchedNetwork
			res.matchedRule = matchedRule
			res.networkBound = true
			return
		}
		// Zscaler Private Access: under macOS Intercept Mode, pf routes Client
		// Connector's health-check query for zpaDNSEchoDomain into ctrld, which
		// answers it from the Control D upstream. Client Connector never sees the
		// answer on its own DNS path, so it keeps Private Access disabled.
		//
		// Route only that one exact name the way a Control D "bypass" rule does:
		// an empty upstream list, which proxy() resolves through upstream.os —
		// the system resolver set, which under Intercept Mode still includes
		// Client Connector's own DNS servers. Matching on the name alone covers
		// every record type, the same as a bypass rule.
		//
		// This runs after policy evaluation, and never touches `matched`. That
		// flag is also the source authorization bit: serveDNS refuses a query on
		// a Restricted listener when it is false, so forcing it true here would
		// let an unauthorized client resolve this name through such a listener.
		//
		// The scope is one fixed public health-check name: every other domain,
		// including all Private Access application domains, stays intercepted and
		// filtered by Control D. --intercept-mode hard opts out, the same as it
		// opts out of VPN DNS split routing.
		if zpaDNSEchoBypassActive() && canonicalName(domain) == zpaDNSEchoDomain {
			switch {
			case matchedRule == noRuleMatched:
				// The listener policy says nothing about this name, so the
				// built-in route decides. Network- and MAC-policy targets route
				// every name from a source and so state nothing about this one:
				// override them, and the default upstream, and label the result
				// so logs name the reason.
				upstreams = nil
				matchedPolicy = zpaDNSEchoPolicyName
				matchedRule = zpaDNSEchoDomain
				zpaDNSEcho = true
			case len(upstreams) == 0:
				// An explicit domain rule already selects the OS path: a rule
				// with empty targets, which is how a Control D profile's bypass
				// list reaches us (see the cfg.Listener rules built from
				// resolverConfig.Exclude). That is the documented pre-fix
				// workaround for this very bug, so keep the operator's own
				// labels but still classify it as the health check — otherwise
				// anyone who keeps the workaround after upgrading would route
				// correctly and then have the answer served from our cache,
				// losing the reconnect fix.
				zpaDNSEcho = true
			default:
				// Any other explicit domain rule is a deliberate non-OS route
				// for this exact name. That is operator intent, and the
				// supported way to opt out without leaving Intercept Mode, so
				// leave the policy's decision untouched.
			}
		}
		res.upstreams = upstreams
		res.matched = matched
		res.matchedPolicy = matchedPolicy
		res.matchedNetwork = matchedNetwork
		res.matchedRule = matchedRule
		res.zpaDNSEcho = zpaDNSEcho
	}()

	if lc.Policy == nil {
		return
	}

	do := func(policyUpstreams []string) {
		upstreams = append([]string(nil), policyUpstreams...)
	}

	var networkTargets []string
	var sourceIP net.IP
	switch addr := addr.(type) {
	case *net.UDPAddr:
		sourceIP = addr.IP
	case *net.TCPAddr:
		sourceIP = addr.IP
	}

	p.mu.Lock()
	networks := p.cfg.Network
	p.mu.Unlock()
networkRules:
	for _, rule := range lc.Policy.Networks {
		for source, targets := range rule {
			networkNum := strings.TrimPrefix(source, "network.")
			nc := networks[networkNum]
			if nc == nil {
				continue
			}
			for _, ipNet := range nc.IPNets {
				if ipNet.Contains(sourceIP) {
					matchedPolicy = lc.Policy.Name
					matchedNetwork = source
					networkTargets = targets
					matched = true
					break networkRules
				}
			}
		}
	}

macRules:
	for _, rule := range lc.Policy.Macs {
		for source, targets := range rule {
			if source != "" && (strings.EqualFold(source, srcMac) || wildcardMatches(strings.ToLower(source), strings.ToLower(srcMac))) {
				matchedPolicy = lc.Policy.Name
				matchedNetwork = source
				networkTargets = targets
				matched = true
				break macRules
			}
		}
	}

	for _, rule := range lc.Policy.Rules {
		// There's only one entry per rule, config validation ensures this.
		for source, targets := range rule {
			if source == domain || wildcardMatches(source, domain) {
				matchedPolicy = lc.Policy.Name
				if len(networkTargets) > 0 {
					matchedNetwork += " (unenforced)"
				}
				matchedRule = source
				do(targets)
				matched = true
				return
			}
		}
	}

	if matched {
		do(networkTargets)
	}

	return
}

func (p *prog) proxyPrivatePtrLookup(ctx context.Context, msg *dns.Msg) *dns.Msg {
	cDomainName := msg.Question[0].Name
	locked := p.ptrLoopGuard.TryLock(cDomainName)
	defer p.ptrLoopGuard.Unlock(cDomainName)
	if !locked {
		return nil
	}
	ip := ipFromARPA(cDomainName)
	if name := p.ciTable.LookupHostname(ip.String(), ""); name != "" {
		answer := new(dns.Msg)
		answer.SetReply(msg)
		answer.Compress = true
		answer.Answer = []dns.RR{&dns.PTR{
			Hdr: dns.RR_Header{
				Name:   msg.Question[0].Name,
				Rrtype: dns.TypePTR,
				Class:  dns.ClassINET,
			},
			Ptr: dns.Fqdn(name),
		}}
		ctrld.Log(ctx, mainLog.Load().Info(), "private PTR lookup, using client info table")
		ctrld.Log(ctx, mainLog.Load().Debug(), "client info: %v", ctrld.ClientInfo{
			Mac:      p.ciTable.LookupMac(ip.String()),
			IP:       ip.String(),
			Hostname: name,
		})
		return answer
	}
	return nil
}

func (p *prog) proxyLanHostnameQuery(ctx context.Context, msg *dns.Msg) *dns.Msg {
	q := msg.Question[0]
	hostname := strings.TrimSuffix(q.Name, ".")
	locked := p.lanLoopGuard.TryLock(hostname)
	defer p.lanLoopGuard.Unlock(hostname)
	if !locked {
		return nil
	}
	if ip := p.ciTable.LookupIPByHostname(hostname, q.Qtype == dns.TypeAAAA); ip != nil {
		answer := new(dns.Msg)
		answer.SetReply(msg)
		answer.Compress = true
		switch {
		case ip.Is4():
			answer.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{
					Name:   msg.Question[0].Name,
					Rrtype: dns.TypeA,
					Class:  dns.ClassINET,
					Ttl:    uint32(localTTL.Seconds()),
				},
				A: ip.AsSlice(),
			}}
		case ip.Is6():
			answer.Answer = []dns.RR{&dns.AAAA{
				Hdr: dns.RR_Header{
					Name:   msg.Question[0].Name,
					Rrtype: dns.TypeAAAA,
					Class:  dns.ClassINET,
					Ttl:    uint32(localTTL.Seconds()),
				},
				AAAA: ip.AsSlice(),
			}}
		}
		ctrld.Log(ctx, mainLog.Load().Info(), "lan hostname lookup, using client info table")
		ctrld.Log(ctx, mainLog.Load().Debug(), "client info: %v", ctrld.ClientInfo{
			Mac:      p.ciTable.LookupMac(ip.String()),
			IP:       ip.String(),
			Hostname: hostname,
		})
		return answer
	}
	return nil
}

func (p *prog) proxy(ctx context.Context, req *proxyRequest) *proxyResponse {
	// DNS intercept recovery bypass: forward all queries to OS/DHCP resolver.
	// This runs when upstreams are unreachable (e.g., captive portal network)
	// and allows the network's DNS to handle authentication pages.
	//
	// An Internal Domain with explicit resolvers does not take part. The bypass
	// exists because general DNS is broken, which says nothing about the
	// administrator's own resolvers: they may well be reachable, and they are
	// to be tried first. Such a query continues to the normal flow, where it
	// reaches its configured resolvers first. In "explicit resolver only" mode
	// it fails if none answer; otherwise it falls back to the VPN resolvers and
	// the network's LAN nameservers, never to the public nameservers the bypass
	// may use.
	//
	// Nor does a query that only upstreams set with os_fallback = false serve:
	// such an upstream is never to be replaced by the OS resolver, so the query
	// goes to it and gets SERVFAIL if it does not answer.
	if dnsIntercept && p.recoveryBypass.Load() && !p.internalDomainExplicitUpstreams(req.ufr.upstreams) && !p.noOSFallbackUpstreams(req.ufr.upstreams) {
		ctrld.Log(ctx, mainLog.Load().Debug(), "Recovery bypass active: forwarding to OS resolver")
		// The bypass runs before rule handling, so an Active Directory name
		// needs its LAN mark here too, or it races the domain controller
		// against Control D's public resolver in plaintext.
		bypassCtx := ctx
		if p.isAdDomainLookup(req.msg) {
			bypassCtx = ctrld.LanQueryCtx(ctx)
			ctrld.Log(ctx, mainLog.Load().Debug(), "active directory domain lookup, skipping public DNS")
		}
		resolver, err := newResolverFn(osUpstreamConfig)
		if err == nil {
			resolveCtx, cancel := osUpstreamConfig.Context(bypassCtx)
			defer cancel()
			answer, _ := resolver.Resolve(resolveCtx, req.msg)
			if answer != nil {
				return &proxyResponse{answer: answer}
			}
		}
		ctrld.Log(ctx, mainLog.Load().Debug(), "OS resolver failed during recovery bypass")
		// Fall through to normal flow as last resort
	}

	var staleAnswer *dns.Msg
	upstreams := req.ufr.upstreams
	cache, serveStale := p.responseCache()
	serveStaleCache := cache != nil && serveStale
	upstreamConfigs := p.upstreamConfigsFromUpstreamNumbers(upstreams)

	// Inverse queries must not be cached:
	// https://www.rfc-editor.org/rfc/rfc1035#section-7.4
	//
	// Neither must the Zscaler health check. Its whole purpose is to be observed
	// arriving on Client Connector's own DNS path, so it has to reach the OS
	// resolver on every poll — a locally served answer looks like a successful
	// lookup to us and like silence to Client Connector. This matters most on
	// reconnect: an answer cached while ZPA was disconnected would otherwise
	// outlive InitializeOsResolver() and keep Private Access disabled until the
	// entry's TTL (or Service.CacheTTLOverride) expired.
	//
	// Nor must the NAT64 prefix discovery lookup: its answer belongs to the
	// network the host is on, and a cached one would outlive a move to another
	// network.
	nat64Discovery := isNAT64DiscoveryQuery(req.msg)
	cacheable := cache != nil && req.msg.Question[0].Qtype != dns.TypePTR && !req.ufr.zpaDNSEcho && !nat64Discovery
	if req.ufr.zpaDNSEcho || nat64Discovery {
		serveStaleCache = false
	}

	if len(upstreamConfigs) == 0 {
		upstreamConfigs = []*ctrld.UpstreamConfig{osUpstreamConfig}
		upstreams = []string{upstreamOS}
		// For OS resolver, local addresses are ignored to prevent possible looping.
		// However, on Active Directory Domain Controller, where it has local DNS server
		// running and listening on local addresses, these local addresses must be used
		// as nameservers, so queries for ADDC could be resolved as expected.
		if adDomain, hasLocalDNS := p.activeDirectory(); hasLocalDNS && isAdDomain(adDomain, req.msg) {
			ctrld.Log(ctx, mainLog.Load().Debug(),
				"AD domain query detected for %s in domain %s, using local DNS server",
				req.msg.Question[0].Name, adDomain)
			upstreamConfigs = []*ctrld.UpstreamConfig{localUpstreamConfig}
			upstreams = []string{upstreamOSLocal}
		}
	}

	res := &proxyResponse{}

	// LAN/PTR lookup flow:
	//
	// 1. If there's matching rule, follow it.
	// 2. Try from client info table.
	// 3. Try private resolver.
	// 4. Try remote upstream.
	isLanOrPtrQuery := false
	// lanStage is how many upstreams at the head of the list are the LAN
	// stage of a LAN/PTR lookup. A negative answer there moves on to the next
	// upstream; past it, the first remote upstream's answer is served, so an
	// unanswered private PTR does not go to every remote upstream (#796).
	lanStage := 0
	// lanHostnameQuery marks a LAN hostname lookup that may take the NetBIOS/mDNS
	// fallback when the OS resolver answers NXDOMAIN (issue #674).
	lanHostnameQuery := false
	if req.ufr.networkBound {
		// Off the network of a Network Bound profile nothing goes to Control
		// D: the OS resolver must not add its public fallback (76.76.2.0),
		// which a home router that hands out only its own address would
		// otherwise trigger for every query, in plaintext. The mark also
		// covers Active Directory names. The LAN classification below still
		// runs, so PTR and LAN hostname lookups keep their own handling.
		ctx = ctrld.LanQueryCtx(ctx)
		// Nor may a Control D address that a network handed out, such as an
		// office router's 76.76.2.22, still in the list after the move (#779).
		ctx = ctrld.NoControlDQueryCtx(ctx)
		ctrld.Log(ctx, mainLog.Load().Debug(), "%s -> %v", req.ufr.matchedPolicy, upstreams)
	}
	if nat64Discovery {
		// The host learns the NAT64 prefix from the network's DNS64 resolver
		// (RFC 7050), and Control D does not synthesize. Answered by Control
		// D, the lookup returns no address and macOS does not start its CLAT
		// on an IPv6-only network.
		upstreams = []string{upstreamOS}
		upstreamConfigs = []*ctrld.UpstreamConfig{osUpstreamConfig}
		ctx = ctrld.LanQueryCtx(ctx)
		// With no nameserver of the network to ask, there is no DNS64
		// resolver, so the network has no NAT64 prefix: answer that, as
		// Control D did before the lookup went to the network (#801). A
		// SERVFAIL would log a failure for every lookup, and some clients
		// treat it as a DNS outage. Right after a network change the
		// nameservers may not be read yet; the lookup then fails as before,
		// and the stale-resolver handling below drops it so the host retries.
		if !osResolverHasNetworkNameserversFn() && !p.osResolverStale() {
			ctrld.Log(ctx, mainLog.Load().Debug(), "NAT64 prefix discovery lookup, no network nameservers; answering no NAT64 prefix")
			answer := new(dns.Msg)
			answer.SetReply(req.msg)
			answer.RecursionAvailable = true
			res.answer = answer
			return res
		}
		ctrld.Log(ctx, mainLog.Load().Debug(), "NAT64 prefix discovery lookup, using upstreams: %v", upstreams)
	} else if req.ufr.matched && !req.ufr.networkBound {
		ctrld.Log(ctx, mainLog.Load().Debug(), "%s, %s, %s -> %v", req.ufr.matchedPolicy, req.ufr.matchedNetwork, req.ufr.matchedRule, upstreams)
		// A rule sending an Active Directory name to the OS resolver (the
		// auto-added AD split rule, or an operator's equivalent) is a LAN
		// lookup: keep it off Control D's public resolver, which osResolver
		// otherwise races against the domain controller in plaintext.
		if p.isAdOSResolverLookup(upstreams, req.msg) {
			ctx = ctrld.LanQueryCtx(ctx)
			ctrld.Log(ctx, mainLog.Load().Debug(), "active directory domain lookup, skipping public DNS")
		}
	} else {
		switch {
		case req.ufr.zpaDNSEcho:
			// Reached when no policy matched the source, so the branch above did
			// not log the bypass. Named explicitly rather than falling into the
			// "no explicit policy matched" default.
			ctrld.Log(ctx, mainLog.Load().Debug(), "%s, %s -> %v", req.ufr.matchedPolicy, req.ufr.matchedRule, upstreams)
		case isSrvLanLookup(req.msg):
			upstreams = []string{upstreamOS}
			upstreamConfigs = []*ctrld.UpstreamConfig{osUpstreamConfig}
			ctx = ctrld.LanQueryCtx(ctx)
			ctrld.Log(ctx, mainLog.Load().Debug(), "SRV record lookup, using upstreams: %v", upstreams)
		case isPrivatePtrLookup(req.msg):
			isLanOrPtrQuery = true
			if answer := p.proxyPrivatePtrLookup(ctx, req.msg); answer != nil {
				res.answer = answer
				res.clientInfo = true
				return res
			}
			remote := len(upstreams)
			upstreams, upstreamConfigs = p.upstreamsAndUpstreamConfigForPtr(upstreams, upstreamConfigs)
			lanStage = len(upstreams) - remote
			ctx = ctrld.LanQueryCtx(ctx)
			ctrld.Log(ctx, mainLog.Load().Debug(), "private PTR lookup, using upstreams: %v", upstreams)
		case isLanHostnameQuery(req.msg):
			isLanOrPtrQuery = true
			lanHostnameQuery = true
			if answer := p.proxyLanHostnameQuery(ctx, req.msg); answer != nil {
				res.answer = answer
				res.clientInfo = true
				return res
			}
			upstreams = []string{upstreamOS}
			upstreamConfigs = []*ctrld.UpstreamConfig{osUpstreamConfig}
			lanStage = len(upstreams)
			ctx = ctrld.LanQueryCtx(ctx)
			ctrld.Log(ctx, mainLog.Load().Debug(), "lan hostname lookup, using upstreams: %v", upstreams)
		case req.ufr.networkBound:
			// Logged above.
		default:
			ctrld.Log(ctx, mainLog.Load().Debug(), "no explicit policy matched, using default routing -> %v", upstreams)
		}
	}

	if cacheable {
		dns64Prefix, dns64Active := netip.Prefix{}, false
		if req.msg.Question[0].Qtype == dns.TypeAAAA {
			dns64Prefix, dns64Active = p.activeDNS64Prefix()
		}
		for _, upstream := range upstreams {
			answer, stale, hit, dns64Hit, dns64Bypass := p.cachedResponse(req.msg, upstream, dns64Prefix, dns64Active, time.Now())
			if stale != nil {
				staleAnswer = stale
			}
			if dns64Bypass {
				ctrld.Log(ctx, mainLog.Load().Debug(), "dns64: bypassing cached empty-AAAA answer for synthesis")
			}
			if !hit {
				continue
			}
			if dns64Hit {
				ctrld.Log(ctx, mainLog.Load().Debug(), "dns64: hit cached response variant")
			} else {
				ctrld.Log(ctx, mainLog.Load().Debug(), "hit cached response")
			}
			p.health.countCacheHit()
			res.answer = answer
			res.cached = true
			return res
		}
	}

	// vpnRouteUnreachable: see vpn_route_outage.go.
	vpnRouteUnreachable := false
	// VPN DNS split routing (only in dns-intercept mode).
	//
	// An Internal Domain with explicit resolvers is skipped here: the
	// administrator named the resolvers for that suffix, and VPN suffixes
	// are auto-detected, so handing the query to a VPN DNS server first would
	// override an explicit selection with a discovered one. In fallback mode
	// the VPN DNS servers are asked later, once the configured resolvers have
	// not resolved the name.
	//
	// Internal Domains in OS-resolver mode are not skipped, they ask for the
	// endpoint's default resolution, which under intercept mode includes
	// the VPN's own resolver.
	if dnsIntercept && p.vpnDNS != nil && len(req.msg.Question) > 0 && !p.internalDomainExplicitUpstreams(upstreams) {
		domain := req.msg.Question[0].Name
		if vpnServers := p.vpnDNS.UpstreamForDomain(domain); len(vpnServers) > 0 {
			ctrld.Log(ctx, mainLog.Load().Debug(), "VPN DNS route matched for domain %s, using servers: %v", domain, vpnServers)

			var gotTransportFailure bool
			for _, server := range vpnServers {
				upstreamConfig := p.vpnDNS.upstreamConfigFor(server)
				ctrld.Log(ctx, mainLog.Load().Debug(), "Querying VPN DNS server: %s", server)

				dnsResolver, err := ctrld.NewResolver(upstreamConfig)
				if err != nil {
					ctrld.Log(ctx, mainLog.Load().Error().Err(err), "failed to create VPN DNS resolver")
					continue
				}
				resolveCtx, cancel := upstreamConfig.Context(ctx)
				answer, err := dnsResolver.Resolve(resolveCtx, req.msg)
				cancel()
				if answer != nil {
					p.vpnDNS.VPNDNSReachable()
					ctrld.Log(ctx, mainLog.Load().Debug(), "VPN DNS query successful")
					if cacheable {
						p.addVPNDNSCachedResponse(cache, req.msg, upstreams, answer)
					}
					return &proxyResponse{answer: answer}
				}
				gotTransportFailure = true
				ctrld.Log(ctx, mainLog.Load().Debug().Err(err), "VPN DNS server %s failed", server)
			}

			// Explicit VPN DNS routes are authoritative for their suffix. If all
			// routed servers fail at the transport layer while Windows is serving
			// retained VPN DNS state, fail closed instead of leaking VPN/internal
			// names to normal upstreams.
			if gotTransportFailure && p.vpnDNS.ShouldFailClosedAfterVPNDNSTransportFailure(domain, vpnServers) {
				ctrld.Log(ctx, mainLog.Load().Debug(),
					"All VPN DNS servers had transport failures for %s; returning SERVFAIL while retained VPN DNS state is active", domain)
				p.countFailedClientQuery(upstreams)
				answer := new(dns.Msg)
				answer.SetRcode(req.msg, dns.RcodeServerFailure)
				return &proxyResponse{answer: answer}
			}

			ctrld.Log(ctx, mainLog.Load().Debug(), "All VPN DNS servers failed, falling back to normal upstreams")
			vpnRouteUnreachable = gotTransportFailure && holdVPNRouteNegativeFn()
		}
	}

	// Domain-less VPN DNS fallback: when a query is going to upstream.os via a
	// split-rule (matched policy) and we have VPN DNS servers with no associated
	// domains, try those servers for this query. This handles cases like F5 VPN
	// where the VPN doesn't advertise DNS search domains but its DNS servers
	// know the internal zones referenced by split-rules (e.g., *.provisur.local).
	// These servers are NOT used for general OS resolver queries to avoid
	// polluting captive portal / DHCP flows.
	if dnsIntercept && p.vpnDNS != nil && req.ufr.matched &&
		len(upstreams) > 0 && upstreams[0] == upstreamOS &&
		len(req.msg.Question) > 0 {
		if dlServers := p.vpnDNS.DomainlessServers(); len(dlServers) > 0 {
			domain := req.msg.Question[0].Name
			ctrld.Log(ctx, mainLog.Load().Debug(),
				"Split-rule query %s going to upstream.os, trying %d domain-less VPN DNS servers first: %v",
				domain, len(dlServers), dlServers)

			var gotDNSAnswer bool
			var gotTransportFailure bool
			for _, server := range dlServers {
				upstreamCfg := p.vpnDNS.upstreamConfigFor(server)
				ctrld.Log(ctx, mainLog.Load().Debug(), "Querying domain-less VPN DNS server: %s", server)

				dnsResolver, err := ctrld.NewResolver(upstreamCfg)
				if err != nil {
					ctrld.Log(ctx, mainLog.Load().Error().Err(err), "failed to create domain-less VPN DNS resolver")
					continue
				}
				resolveCtx, cancel := upstreamCfg.Context(ctx)
				answer, err := dnsResolver.Resolve(resolveCtx, req.msg)
				cancel()
				if answer != nil {
					gotDNSAnswer = true
					p.vpnDNS.VPNDNSReachable()
				}
				if answer != nil && answer.Rcode == dns.RcodeSuccess {
					ctrld.Log(ctx, mainLog.Load().Debug(),
						"Domain-less VPN DNS server %s answered %s successfully", server, domain)
					return &proxyResponse{answer: answer}
				}
				if answer != nil {
					ctrld.Log(ctx, mainLog.Load().Debug(),
						"Domain-less VPN DNS server %s returned %s for %s, trying next",
						server, dns.RcodeToString[answer.Rcode], domain)
				} else {
					gotTransportFailure = true
					ctrld.Log(ctx, mainLog.Load().Debug().Err(err),
						"Domain-less VPN DNS server %s failed for %s", server, domain)
				}
			}

			// If every domainless VPN DNS attempt failed before receiving a DNS
			// packet while Windows is serving retained VPN DNS state, fail closed
			// instead of asking LAN/public DNS about internal split-rule names and
			// caching false negatives. Reachable negative DNS responses still fall
			// through to the old OS fallback behavior below.
			if !gotDNSAnswer && gotTransportFailure && p.vpnDNS.ShouldFailClosedAfterVPNDNSTransportFailure(domain, dlServers) {
				ctrld.Log(ctx, mainLog.Load().Debug(),
					"All domain-less VPN DNS servers had transport failures for %s; returning SERVFAIL while retained VPN DNS state is active", domain)
				p.countFailedClientQuery(upstreams)
				answer := new(dns.Msg)
				answer.SetRcode(req.msg, dns.RcodeServerFailure)
				return &proxyResponse{answer: answer}
			}

			ctrld.Log(ctx, mainLog.Load().Debug(),
				"All domain-less VPN DNS servers failed for %s, falling back to OS resolver", domain)
		}
	}

	resolve1 := func(upstream string, upstreamConfig *ctrld.UpstreamConfig, msg *dns.Msg) (*dns.Msg, error) {
		ctrld.Log(ctx, mainLog.Load().Debug(), "sending query to %s: %s", upstream, upstreamConfig.Name)
		dnsResolver, err := newResolverFn(upstreamConfig)
		if err != nil {
			ctrld.Log(ctx, mainLog.Load().Error().Err(err), "failed to create resolver")
			return nil, err
		}
		resolveCtx, cancel := upstreamConfig.Context(ctx)
		defer cancel()
		return dnsResolver.Resolve(resolveCtx, msg)
	}
	resolve := func(upstream string, upstreamConfig *ctrld.UpstreamConfig, msg *dns.Msg) *dns.Msg {
		// See os_resolver_stale.go. Not a failure of the OS resolver, so the
		// monitor does not count it.
		if upstream == upstreamOS && p.holdStaleOSResolver() {
			ctrld.Log(ctx, mainLog.Load().Debug(), "OS resolver nameservers predate the network change; not sending the query to them")
			return nil
		}
		if upstreamConfig.UpstreamSendClientInfo() && req.ci != nil {
			ctrld.Log(ctx, mainLog.Load().Debug(), "including client info with the request")
			ctx = context.WithValue(ctx, ctrld.ClientInfoCtxKey{}, req.ci)
		}
		answer, err := resolve1(upstream, upstreamConfig, msg)

		// reset is not used here, because it also stops the failure count for
		// one second, and the failures already in flight must still count.
		if answer != nil {
			p.upstreamMonitorNow().noteSuccess(upstream)
			return answer
		}

		// A failing minute must not push the state events out of the retained log.
		// A transport error names the endpoint it failed to reach, which for a
		// generated Internal Domain upstream is the organization's private
		// resolver address. Report the classification through the sampler and
		// keep the address-bearing error at debug.
		if isGeneratedInternalDomainUpstream(upstreamConfig) {
			ctrld.Log(ctx, mainLog.Load().Debug().Err(err), "failed to resolve query")
			ctrld.Log(ctx, p.querySampler.event(sampleClassInternalDomain, upstream).Str("failure", internalDomainFailureReason(err)),
				"failed to resolve query using an Internal Domain resolver")
		} else {
			ctrld.Log(ctx, p.querySampler.event(sampleClassResolveFailed, upstream).Err(err), "failed to resolve query")
		}

		// increase failure count when there is no answer
		// rehardless of what kind of error we get
		p.upstreamMonitorNow().increaseFailureCount(upstream)

		if err != nil {
			// For timeout error (i.e: context deadline exceed), re-bootstrap.
			// One slow answer does not mean the connection is broken, so the
			// other queries already on it are left to finish.
			var e net.Error
			if errors.As(err, &e) && e.Timeout() {
				upstreamConfig.ReBootstrapAfterTimeout()
			}
			// Turn IPv6 off only when an IPv6 dial failed. An IPv4 failure
			// says nothing about IPv6, and on an IPv6-only network it would
			// switch off the only family that works (#752, #642).
			if ctrld.HasIPv6() && errIPv6NetworkError(err) {
				ctrld.DisableIPv6()
			}
		}

		return nil
	}
	// An Internal Domain in explicit-with-network-fallback mode moves on from a
	// configured resolver that answers SERVFAIL or NXDOMAIN, as it does from
	// one that does not answer. internalNegative keeps the best of those
	// answers, so a name nobody resolves gets a real negative answer.
	internalFallback := p.internalDomainFallbackUpstreams(upstreams)
	var internalNegative *dns.Msg
	// serveAnswer serves answer from upstreams[n]. store is false for an answer
	// that must not be served from the cache in place of asking the
	// upstreams again.
	serveAnswer := func(n int, upstreamConfig *ctrld.UpstreamConfig, answer *dns.Msg, store bool) *proxyResponse {
		// The NXDOMAIN is where Windows would have tried NetBIOS and mDNS,
		// had Intercept mode's NRPT rule not stopped it (issue #674).
		if lanHostnameQuery && answer.Rcode == dns.RcodeNameError && upstreams[n] == upstreamOS {
			if fallback := p.lanNameFallbackAnswer(ctx, req.msg); fallback != nil {
				answer = fallback
			}
		}

		if vpnRouteUnreachable && isNegativeAnswer(answer) {
			return p.holdVPNRouteNegative(ctx, req, upstreams, upstreams[n], answer)
		}

		// set compression, as it is not set by default when unpacking
		answer.Compress = true

		if cacheable && store {
			p.addCachedResponse(dnscache.NewKey(req.msg, upstreams[n]), answer)
			ctrld.Log(ctx, mainLog.Load().Debug(), "add cached response")
		}
		hostname := ""
		if req.ci != nil {
			hostname = req.ci.Hostname
		}
		// DNS64 synthesis for IPv6-only networks without CLAT: applied to the
		// policy-approved answer only, using the same upstream for the companion
		// A resolution. No-op unless the network state requires it.
		var synthesizedPrefix netip.Prefix
		answer, synthesizedPrefix = p.maybeDNS64(ctx, req.msg, answer, func(aReq *dns.Msg) *dns.Msg {
			key := dnscache.NewKey(aReq, upstreams[n])
			if cacheable {
				if cachedValue := cache.Get(key); cachedValue != nil {
					now := time.Now()
					if cachedValue.Expire.After(now) {
						cached := cachedValue.Msg.Copy()
						ctrld.SetCacheReply(cached, aReq, cached.Rcode)
						setCachedAnswerTTL(cached, now, cachedValue.Expire)
						return cached
					}
				}
			}
			resolved := resolve(upstreams[n], upstreamConfig, aReq)
			if cacheable && resolved != nil && sameQuestion(aReq, resolved) {
				p.addCachedResponse(key, resolved)
			}
			return resolved
		})
		if cacheable && synthesizedPrefix.IsValid() {
			p.addCachedResponse(dns64CacheKey(req.msg, upstreams[n], synthesizedPrefix), answer)
			ctrld.Log(ctx, mainLog.Load().Debug(), "dns64: add cached response variant")
		}
		ctrld.Log(ctx, mainLog.Load().Info(), "REPLY: %s -> %s (%s): %s", upstreams[n], req.ufr.srcAddr, hostname, dns.RcodeToString[answer.Rcode])
		res.answer = answer
		res.upstream = upstreamConfig.Endpoint
		return res
	}
	// tryUpstreams returns nil when no upstream produced an answer to serve.
	tryUpstreams := func() *proxyResponse {
		// failoverAnswer is the last answer passed over for a failover rcode.
		// When no later upstream answers, it is served: it is a real answer
		// (a Control D block can be REFUSED), not an outage (issue #795).
		var failoverAnswer *dns.Msg
		failoverN := -1
		for n, upstreamConfig := range upstreamConfigs {
			if upstreamConfig == nil {
				continue
			}
			logger := mainLog.Load().Debug().
				Str("upstream", upstreamConfig.String()).
				Str("query", req.msg.Question[0].Name).
				Bool("is_ad_query", p.isAdDomainQuery(req.msg)).
				Bool("is_lan_query", isLanOrPtrQuery)

			if p.isLoop(upstreamConfig) {
				ctrld.Log(ctx, logger, "DNS loop detected")
				continue
			}
			// A fallback-mode Internal Domain resolver that the monitor reports as
			// down is not waited on: off the organization network every query
			// would otherwise pay its timeout before the network fallback runs.
			// Nothing else marks a generated resolver up again, so skipping it
			// starts a background re-check that does.
			if internalFallback && p.upstreamMonitorNow().isDown(upstreams[n]) {
				ctrld.Log(ctx, mainLog.Load().Debug(), "internal domain resolver %s is down, skipping it", upstreams[n])
				p.internalDomainProbes.probe(p.upstreamMonitorNow(), upstreams[n], upstreamConfig, req.msg)
				continue
			}
			answer := resolve(upstreams[n], upstreamConfig, req.msg)
			if answer == nil {
				if serveStaleCache && staleAnswer != nil {
					ctrld.Log(ctx, mainLog.Load().Debug(), "serving stale cached response")
					p.health.countCacheHit()
					now := time.Now()
					setCachedAnswerTTL(staleAnswer, now, now.Add(staleTTL))
					res.answer = staleAnswer
					res.cached = true
					return res
				}
				continue
			}
			// Reject an answer whose question does not match the request before it
			// can be served or cached. A mismatched question means the upstream
			// answered a different name/type than asked; caching it would poison
			// the shared cache with wrong-domain records for the requested name.
			// See github.com/Control-D-Inc/ctrld/issues/322.
			if !sameQuestion(req.msg, answer) {
				ctrld.Log(ctx, mainLog.Load().Debug(),
					"discarding answer from %s: question mismatch (asked %q, got %q)",
					upstreams[n], questionString(req.msg), questionString(answer))
				continue
			}
			// A LAN/PTR lookup moves on from a negative answer of the LAN stage
			// (private resolver, local upstreams) to the next upstream. The
			// first remote upstream's answer is served: a public resolver does
			// not know a private address, so asking the others only sends the
			// LAN address to more third parties (#796). The last upstream's
			// answer is always served instead of saying all upstreams failed.
			if answer.Rcode != dns.RcodeSuccess && isLanOrPtrQuery && n < lanStage && n != len(upstreamConfigs)-1 {
				ctrld.Log(ctx, mainLog.Load().Debug(), "no response from %s, process to next upstream", upstreams[n])
				continue
			}
			if answer.Rcode != dns.RcodeSuccess && len(upstreamConfigs) > 1 && containRcode(req.failoverRcodes, answer.Rcode) {
				ctrld.Log(ctx, mainLog.Load().Debug(), "failover rcode matched, process to next upstream")
				failoverAnswer, failoverN = answer, n
				continue
			}
			if internalFallback && internalDomainFallbackRcode(answer.Rcode) {
				ctrld.Log(ctx, mainLog.Load().Debug(), "internal domain resolver %s answered %s, trying next resolver",
					upstreams[n], dns.RcodeToString[answer.Rcode])
				internalNegative = betterInternalDomainNegative(internalNegative, answer)
				continue
			}
			return serveAnswer(n, upstreamConfigs[n], answer, true)
		}
		// An Internal Domain in fallback mode keeps its own network fallback.
		// The answer is not cached: under the last upstream's key, a cache
		// hit would serve it without asking the earlier upstreams again.
		if failoverAnswer != nil && !internalFallback {
			ctrld.Log(ctx, mainLog.Load().Debug(), "every upstream answered with a failover rcode; serving the last answer from %s", upstreams[failoverN])
			return serveAnswer(failoverN, upstreamConfigs[failoverN], failoverAnswer, false)
		}
		return nil
	}
	// See fresh_connection.go: after a sleep, renew the connections before
	// the query rides them.
	p.renewConnectionsIfSlept(ctx)
	connEpoch := p.networkEpoch.Load()
	if r := tryUpstreams(); r != nil {
		return r
	}
	// A query that ran on connections the network left behind gets one more
	// pass. It can take as long as the first, timeouts included, before the
	// fallback: that is the price of not sending the query in plaintext, and
	// it is paid only by the queries already in flight when the network
	// changed or the host slept.
	if p.retryOnFreshConnection(ctx, upstreams, upstreamConfigs, connEpoch) {
		if r := tryUpstreams(); r != nil {
			return r
		}
	}
	if internalFallback {
		ctrld.Log(ctx, mainLog.Load().Debug(), "internal domain resolvers did not resolve the query; trying network resolvers")
		answer, negative := p.resolveInternalDomainOnNetwork(ctx, req.msg)
		if answer != nil {
			// The network's answer stands in for the organization resolver
			// while it is out of reach, so neither the host nor ctrld keeps it
			// past that: the TTL is capped, and ctrld does not cache it. A
			// cached copy would sit under the organization resolver's cache key
			// and be served after the resolver is reachable again.
			capInternalDomainNetworkTTL(answer)
			answer.Compress = true
			hostname := ""
			if req.ci != nil {
				hostname = req.ci.Hostname
			}
			ctrld.Log(ctx, mainLog.Load().Info(), "REPLY: internal domain network fallback -> %s (%s): %s", req.ufr.srcAddr, hostname, dns.RcodeToString[answer.Rcode])
			res.answer = answer
			return res
		}
		if negative = betterInternalDomainNegative(internalNegative, negative); negative != nil {
			ctrld.Log(ctx, mainLog.Load().Debug(), "no resolver resolved the internal domain; returning %s", dns.RcodeToString[negative.Rcode])
			// See capInternalDomainNetworkTTL: the host must not keep this
			// answer once the organization resolver is reachable again.
			capInternalDomainNetworkTTL(negative)
			negative.Compress = true
			res.answer = negative
			return res
		}
	}
	ctrld.Log(ctx, p.querySampler.event(sampleClassAllEndpointsFailed, ""), "all %v endpoints failed", journalUpstreamNames(upstreams))
	// The OS resolver failed this query, as the only upstream or as the
	// catch-all below.
	osResolverFailed := len(upstreams) > 0 && upstreams[0] == upstreamOS

	// An Internal Domain with explicit resolvers never takes the OS-resolver
	// catch-all below: it can reach public nameservers, ctrld's own fallback
	// included, which no mode selects for a private name. Fallback mode has
	// already tried the VPN resolvers and the network's LAN nameservers above.
	// The recovery flow exists for the loss of general DNS, not for one
	// unavailable internal server, so it is not started either.
	//
	// The same holds for a query that only upstreams set with
	// os_fallback = false serve (see noOSFallbackUpstreams).
	if p.internalDomainExplicitUpstreams(upstreams) {
		ctrld.Log(ctx, mainLog.Load().Debug(), "internal domain resolvers unreachable; not using the OS resolver catch all")
	} else if p.noOSFallbackUpstreams(upstreams) {
		ctrld.Log(ctx, mainLog.Load().Debug(), "upstreams set with os_fallback = false unreachable; not using the OS resolver catch all")
	} else if p.leakOnUpstreamFailure() {
		if p.upstreamMonitorNow().countHealthy(upstreams) == 0 {
			p.recoveryCancelMu.Lock()
			if p.recoveryCancel == nil {
				var reason RecoveryReason
				if upstreams[0] == upstreamOS {
					reason = RecoveryReasonOSFailure

				} else {
					reason = RecoveryReasonRegularFailure
				}
				mainLog.Load().Debug().Msgf("Selected upstreams unavailable; requesting recovery with reason: %v", reason)
				go queryRecoveryFn(p, reason)
			} else {
				mainLog.Load().Debug().Msg("Recovery already in progress; skipping duplicate trigger from down detection")
			}
			p.recoveryCancelMu.Unlock()
		} else {
			mainLog.Load().Debug().Msg("One upstream is down but at least one is healthy; skipping recovery trigger")
		}

		// attempt query to OS resolver while as a retry catch all
		// we dont want this to happen if leakOnUpstreamFailure is false
		if upstreams[0] != upstreamOS {
			ctrld.Log(ctx, mainLog.Load().Debug(), "attempting query to OS resolver as a retry catch all")
			// An Active Directory name that falls back from its explicit
			// upstream still must not reach Control D's public resolver.
			if p.isAdDomainLookup(req.msg) {
				ctx = ctrld.LanQueryCtx(ctx)
				ctrld.Log(ctx, mainLog.Load().Debug(), "active directory domain lookup, skipping public DNS")
			}
			answer := resolve(upstreamOS, osUpstreamConfig, req.msg)
			if answer != nil && vpnRouteUnreachable && isNegativeAnswer(answer) {
				return p.holdVPNRouteNegative(ctx, req, upstreams, upstreamOS, answer)
			}
			if answer != nil {
				ctrld.Log(ctx, mainLog.Load().Debug(), "OS resolver retry query successful")
				res.answer = answer
				res.upstream = osUpstreamConfig.Endpoint
				return res
			}
			ctrld.Log(ctx, mainLog.Load().Debug(), "OS resolver retry query failed")
			osResolverFailed = true
		}
	}

	if osResolverFailed && isNAT64DiscoveryQuery(req.msg) && p.osResolverStale() {
		// See os_resolver_stale.go: a SERVFAIL here would end the host's
		// NAT64 prefix discovery, and it comes from the previous network's
		// nameservers. Without an answer the host retries.
		ctrld.Log(ctx, mainLog.Load().Info(), "OS resolver nameservers predate the network change; not answering %s so the host retries", dns64WellKnownName)
		p.countFailedClientQuery(upstreams)
		res.drop = true
		return res
	}

	if vpnRouteUnreachable {
		return p.holdVPNRouteNegative(ctx, req, upstreams, "", nil)
	}

	p.countFailedClientQuery(upstreams)
	answer := new(dns.Msg)
	answer.SetRcode(req.msg, dns.RcodeServerFailure)
	res.answer = answer
	return res
}

// countFailedClientQuery grades one client query that ended without an answer.
// A query that only Internal Domain resolvers serve stays out of the grade: an
// endpoint away from the organization network never reaches them, and that is
// not an outage of the query path.
func (p *prog) countFailedClientQuery(upstreams []string) {
	if p.internalDomainExplicitUpstreams(upstreams) {
		return
	}
	p.health.countFailedQuery()
}

func (p *prog) upstreamsAndUpstreamConfigForPtr(upstreams []string, upstreamConfigs []*ctrld.UpstreamConfig) ([]string, []*ctrld.UpstreamConfig) {
	p.mu.Lock()
	localUpstreams := p.localUpstreams
	p.mu.Unlock()
	if len(localUpstreams) > 0 {
		tmp := make([]string, 0, len(localUpstreams)+len(upstreams))
		tmp = append(tmp, localUpstreams...)
		tmp = append(tmp, upstreams...)
		return tmp, p.upstreamConfigsFromUpstreamNumbers(tmp)
	}
	return append([]string{upstreamOS}, upstreams...), append([]*ctrld.UpstreamConfig{privateUpstreamConfig}, upstreamConfigs...)
}

// upstreamConfigs returns the upstreams of the running config. A reload
// replaces p.cfg while the listeners keep serving, so the read takes p.mu. The
// map is not changed once it is published.
func (p *prog) upstreamConfigs() map[string]*ctrld.UpstreamConfig {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cfg == nil {
		return nil
	}
	return p.cfg.Upstream
}

func (p *prog) upstreamConfigsFromUpstreamNumbers(upstreams []string) []*ctrld.UpstreamConfig {
	configs := p.upstreamConfigs()
	upstreamConfigs := make([]*ctrld.UpstreamConfig, 0, len(upstreams))
	for _, upstream := range upstreams {
		upstreamNum := strings.TrimPrefix(upstream, upstreamPrefix)
		upstreamConfigs = append(upstreamConfigs, configs[upstreamNum])
	}
	return upstreamConfigs
}

func (p *prog) isAdDomainQuery(msg *dns.Msg) bool {
	adDomain, _ := p.activeDirectory()
	return isAdDomain(adDomain, msg)
}

// isAdDomain reports whether the question of msg is in the Active Directory
// domain adDomain.
func isAdDomain(adDomain string, msg *dns.Msg) bool {
	if adDomain == "" {
		return false
	}
	cDomainName := canonicalName(msg.Question[0].Name)
	return dns.IsSubDomain(adDomain, cDomainName)
}

// activeDirectory returns the Active Directory domain and whether a local DNS
// server runs. A reload sets them while the listeners keep serving, so the
// read takes p.mu.
func (p *prog) activeDirectory() (domain string, hasLocalDNS bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.adDomain, p.hasLocalDNS
}

// canonicalName returns a canonical name from an FQDN, preserving the root zone ".".
func canonicalName(fqdn string) string {
	q := strings.TrimSpace(fqdn)
	if q == "." {
		return q
	}
	q = strings.TrimSuffix(q, ".")
	// https://datatracker.ietf.org/doc/html/rfc4343
	q = strings.ToLower(q)

	return q
}

// wildcardMatches reports whether string str matches the wildcard pattern in case-insensitive manner.
func wildcardMatches(wildcard, str string) bool {
	// Wildcard match.
	wildCardParts := strings.Split(strings.ToLower(wildcard), "*")
	if len(wildCardParts) != 2 {
		return false
	}

	str = strings.ToLower(str)
	switch {
	case len(wildCardParts[0]) > 0 && len(wildCardParts[1]) > 0:
		// Domain must match both prefix and suffix.
		return strings.HasPrefix(str, wildCardParts[0]) && strings.HasSuffix(str, wildCardParts[1])

	case len(wildCardParts[1]) > 0:
		// Only suffix must match.
		return strings.HasSuffix(str, wildCardParts[1])

	case len(wildCardParts[0]) > 0:
		// Only prefix must match.
		return strings.HasPrefix(str, wildCardParts[0])
	}

	return false
}

func fmtRemoteToLocal(listenerNum, hostname, remote string) string {
	return fmt.Sprintf("%s (%s) -> listener.%s", remote, hostname, listenerNum)
}

func requestID() string {
	b := make([]byte, 3) // 6 chars
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func containRcode(rcodes []int, rcode int) bool {
	for i := range rcodes {
		if rcodes[i] == rcode {
			return true
		}
	}
	return false
}

// sameQuestion reports whether the upstream answer echoes the request's
// question. A well-behaved resolver always copies the question section from
// the query (RFC 1035 section 4.1.2); names are compared case-insensitively
// because DNS names are case-insensitive. A mismatch means the upstream
// answered a different name/type than asked - malformed or malicious - and the
// answer must not be served or cached, or it would poison the shared cache with
// wrong-domain records. See github.com/Control-D-Inc/ctrld/issues/322.
func sameQuestion(req, answer *dns.Msg) bool {
	if req == nil || answer == nil {
		return false
	}
	if len(req.Question) == 0 || len(answer.Question) == 0 {
		return false
	}
	rq, aq := req.Question[0], answer.Question[0]
	return rq.Qtype == aq.Qtype && rq.Qclass == aq.Qclass && strings.EqualFold(rq.Name, aq.Name)
}

// questionString renders a message's first question as "name/type" for logging.
func questionString(msg *dns.Msg) string {
	if msg == nil || len(msg.Question) == 0 {
		return "<none>"
	}
	q := msg.Question[0]
	return q.Name + "/" + dns.TypeToString[q.Qtype]
}

func setCachedAnswerTTL(answer *dns.Msg, now, expiredTime time.Time) {
	ttlSecs := expiredTime.Sub(now).Seconds()
	if ttlSecs < 0 {
		return
	}

	ttl := uint32(ttlSecs)
	for _, rr := range answer.Answer {
		rr.Header().Ttl = ttl
	}
	for _, rr := range answer.Ns {
		rr.Header().Ttl = ttl
	}
	for _, rr := range answer.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			rr.Header().Ttl = ttl
		}
	}
}

// ttlFromMsg returns the cache lifetime of msg in seconds: the smallest TTL of
// the records that setCachedAnswerTTL rewrites, so that no record is served
// with a TTL longer than the upstream gave it. In a CNAME chain the alias TTL
// is often much longer than the TTL of the address records. For a negative
// answer the SOA MINIMUM field also bounds the lifetime (RFC 2308 section 5).
// It returns 0 if msg has no such record.
func ttlFromMsg(msg *dns.Msg) uint32 {
	ttl, _ := minTTLFromMsg(msg)
	return ttl
}

// minTTLFromMsg is ttlFromMsg, and also reports whether msg has a record that
// gives a TTL.
func minTTLFromMsg(msg *dns.Msg) (uint32, bool) {
	var ttl uint32
	found := false
	use := func(v uint32) {
		if !found || v < ttl {
			ttl = v
		}
		found = true
	}
	for _, rr := range msg.Answer {
		use(rr.Header().Ttl)
	}
	for _, rr := range msg.Ns {
		use(rr.Header().Ttl)
		if soa, ok := rr.(*dns.SOA); ok && len(msg.Answer) == 0 {
			use(soa.Minttl)
		}
	}
	for _, rr := range msg.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			use(rr.Header().Ttl)
		}
	}
	return ttl, found
}

func needLocalIPv6Listener(interceptMode string) bool {
	if !ctrldnet.SupportsIPv6ListenLocal() {
		mainLog.Load().Debug().Msg("IPv6 listener: not needed — SupportsIPv6ListenLocal() is false")
		return false
	}
	// On Windows, there's no easy way for disabling/removing IPv6 DNS resolver, so we check whether we can
	// listen on ::1, then spawn a listener for receiving DNS requests.
	if runtime.GOOS == "windows" {
		mainLog.Load().Debug().Msg("IPv6 listener: enabled (Windows)")
		return true
	}
	// macOS: IPv6 DNS is blocked at the pf level (not intercepted). The [::1] listener
	// is not needed — macOS falls back to IPv4 DNS automatically. See #507 and
	// docs/pf-dns-intercept.md for why IPv6 interception on macOS is not feasible
	// (sendmsg EINVAL from ::1 to global unicast, nat-on-lo0 doesn't fire for route-to).
	if runtime.GOOS == "darwin" {
		mainLog.Load().Debug().Msg("IPv6 listener: not needed (macOS — IPv6 DNS blocked at pf, fallback to IPv4)")
		return false
	}
	mainLog.Load().Debug().Str("os", runtime.GOOS).Str("interceptMode", interceptMode).Msg("IPv6 listener: not needed")
	return false
}

// ipAndMacFromMsg extracts IP and MAC information included in a DNS message, if any.
func ipAndMacFromMsg(msg *dns.Msg) (string, string) {
	ip, mac := "", ""
	if opt := msg.IsEdns0(); opt != nil {
		for _, s := range opt.Option {
			switch e := s.(type) {
			case *dns.EDNS0_LOCAL:
				if e.Code == EDNS0_OPTION_MAC {
					mac = net.HardwareAddr(e.Data).String()
				}
			case *dns.EDNS0_SUBNET:
				if len(e.Address) > 0 && !e.Address.IsLoopback() {
					ip = e.Address.String()
				}
			}
		}
	}
	return ip, mac
}

// stripMacOption removes the dnsmasq MAC option (EDNS0_OPTION_MAC) from the
// OPT record of msg. ctrld forwards the option of the client to the upstream,
// and an upstream can echo it back. The echoed option names the client that
// asked first, so it must not reach another client from the cache, nor go
// back to any client: dnsmasq adds the option for the upstream only.
func stripMacOption(msg *dns.Msg) {
	opt := msg.IsEdns0()
	if opt == nil {
		return
	}
	opts := opt.Option[:0:0]
	for _, o := range opt.Option {
		if e, ok := o.(*dns.EDNS0_LOCAL); ok && e.Code == EDNS0_OPTION_MAC {
			continue
		}
		opts = append(opts, o)
	}
	if len(opts) != len(opt.Option) {
		opt.Option = opts
	}
}

// clientReply returns answer as it is sent to the client that sent request.
// The reply carries no MAC option (see stripMacOption), and no OPT record if
// the request had none (RFC 6891 §7): a cached answer keeps the OPT record of
// the query that filled the cache. answer is not modified; a copy is returned
// when a change is needed.
func clientReply(request, answer *dns.Msg) *dns.Msg {
	opt := answer.IsEdns0()
	if opt == nil {
		return answer
	}
	if request.IsEdns0() == nil {
		reply := answer.Copy()
		extra := reply.Extra[:0:0]
		for _, rr := range reply.Extra {
			if _, ok := rr.(*dns.OPT); ok {
				continue
			}
			extra = append(extra, rr)
		}
		reply.Extra = extra
		return reply
	}
	for _, o := range opt.Option {
		if e, ok := o.(*dns.EDNS0_LOCAL); ok && e.Code == EDNS0_OPTION_MAC {
			reply := answer.Copy()
			stripMacOption(reply)
			return reply
		}
	}
	return answer
}

// stripClientSubnet removes EDNS0_SUBNET from DNS message if the IP is RFC1918 or loopback address,
// passing them to upstream is pointless, these cannot be used by anything on the WAN.
func stripClientSubnet(msg *dns.Msg) {
	if opt := msg.IsEdns0(); opt != nil {
		opts := make([]dns.EDNS0, 0, len(opt.Option))
		for _, s := range opt.Option {
			if e, ok := s.(*dns.EDNS0_SUBNET); ok && (e.Address.IsPrivate() || e.Address.IsLoopback()) {
				continue
			}
			opts = append(opts, s)
		}
		if len(opts) != len(opt.Option) {
			opt.Option = opts
		}
	}
}

func spoofRemoteAddr(addr net.Addr, ci *ctrld.ClientInfo) net.Addr {
	if ci != nil && ci.IP != "" {
		switch addr := addr.(type) {
		case *net.UDPAddr:
			udpAddr := &net.UDPAddr{
				IP:   net.ParseIP(ci.IP),
				Port: addr.Port,
				Zone: addr.Zone,
			}
			return udpAddr
		case *net.TCPAddr:
			udpAddr := &net.TCPAddr{
				IP:   net.ParseIP(ci.IP),
				Port: addr.Port,
				Zone: addr.Zone,
			}
			return udpAddr
		}
	}
	return addr
}

// runDNSServer starts a DNS server for given address and network,
// with the given handler. It ensures the server has started listening.
// Any error will be reported to the caller via returned channel.
//
// It's the caller responsibility to call Shutdown to close the server.
func runDNSServer(addr, network string, handler dns.Handler) (*dns.Server, <-chan error) {
	s := &dns.Server{
		Addr:    addr,
		Net:     network,
		Handler: handler,
	}

	startedCh := make(chan struct{})
	s.NotifyStartedFunc = func() { sync.OnceFunc(func() { close(startedCh) })() }

	errCh := make(chan error, 1)
	go func() {
		defer close(errCh)
		if err := s.ListenAndServe(); err != nil {
			s.NotifyStartedFunc()
			mainLog.Load().Error().Err(err).Msgf("could not listen and serve on: %s", s.Addr)
			errCh <- err
		}
	}()
	<-startedCh
	return s, errCh
}

func (p *prog) getClientInfo(remoteIP string, msg *dns.Msg) *ctrld.ClientInfo {
	ci := &ctrld.ClientInfo{}
	if p.appCallback != nil {
		ci.IP = p.appCallback.LanIp()
		ci.Mac = p.appCallback.MacAddress()
		ci.Hostname = p.appCallback.HostName()
		ci.Self = true
		return ci
	}
	ci.IP, ci.Mac = ipAndMacFromMsg(msg)
	switch {
	case ci.IP != "" && ci.Mac != "":
		// Nothing to do.
	case ci.IP == "" && ci.Mac != "":
		// Have MAC, no IP.
		ci.IP = p.ciTable.LookupIP(ci.Mac)
	case ci.IP == "" && ci.Mac == "":
		// Have nothing, use remote IP then lookup MAC.
		ci.IP = remoteIP
		fallthrough
	case ci.IP != "" && ci.Mac == "":
		// Have IP, no MAC.
		ci.Mac = p.ciTable.LookupMac(ci.IP)
	}

	// If MAC is still empty here, that mean the requests are made from virtual interface,
	// like VPN/Wireguard clients, so we use ci.IP as hostname to distinguish those clients.
	if ci.Mac == "" {
		if hostname := p.ciTable.LookupHostname(ci.IP, ""); hostname != "" {
			ci.Hostname = hostname
		} else {
			// Only use IP as hostname for IPv4 clients.
			// For Android devices, when it joins the network, it uses ctrld to resolve
			// its private DNS once and never reaches ctrld again. For each time, it uses
			// a different IPv6 address, which causes hundreds/thousands different client
			// IDs created for the same device, which is pointless.
			//
			// TODO(cuonglm): investigate whether this can be a false positive for other clients?
			if !ctrldnet.IsIPv6(ci.IP) {
				ci.Hostname = ci.IP
				p.ciTable.StoreVPNClient(ci)
			}
		}
	} else {
		ci.Hostname = p.ciTable.LookupHostname(ci.IP, ci.Mac)
	}

	if ci.IP == "" {
		mainLog.Load().Debug().Msgf("client info entry with empty IP address: %v", ci)
	} else {
		ci.Self = p.queryFromSelf(ci.IP)
	}

	// In DNS intercept mode, ALL queries are from the local machine — pf/WFP
	// intercepts outbound DNS and redirects to ctrld. The source IP may be a
	// virtual interface (Tailscale, VPN) that has no ARP/MAC entry, causing
	// missing x-cd-mac, x-cd-host, and x-cd-os headers. Force Self=true and
	// populate from the primary physical interface info.
	if dnsIntercept && !ci.Self {
		ci.Self = true
	}

	// If this is a query from self, but ci.IP is not loopback IP,
	// try using hostname mapping for lookback IP if presents.
	if ci.Self {
		if name := p.ciTable.LocalHostname(); name != "" {
			ci.Hostname = name
		}
		// If MAC is still empty (e.g., query arrived via virtual interface IP
		// like Tailscale), fall back to the loopback MAC mapping which addSelf()
		// populates from the primary physical interface.
		if ci.Mac == "" {
			if mac := p.ciTable.LookupMac("127.0.0.1"); mac != "" {
				ci.Mac = mac
			}
		}
	}
	p.spoofLoopbackIpInClientInfo(ci)
	return ci
}

// spoofLoopbackIpInClientInfo replaces loopback IPs in client info.
//
// - Preference IPv4.
// - Preference RFC1918.
func (p *prog) spoofLoopbackIpInClientInfo(ci *ctrld.ClientInfo) {
	if ip := net.ParseIP(ci.IP); ip == nil || !ip.IsLoopback() {
		return
	}
	if ip := p.ciTable.LookupRFC1918IPv4(ci.Mac); ip != "" {
		ci.IP = ip
	}
}

// countAnswerForDeviceCheck counts a REFUSED answer for the device check
// after refused lookups. The check asks the API whether the device was
// deleted, and it starts only when all of these are true:
//
// - There is only 1 ControlD upstream in-use.
// - More than selfUninstallMaxQueries REFUSED answers came before this one.
// - No other check runs or waits for its cool-off.
//
// The DNS handler calls this for each answer, so it must never wait. A check
// holds selfUninstallMu for its whole fetch, so this does not take the lock.
func (p *prog) countAnswerForDeviceCheck(answer *dns.Msg) {
	if !p.canSelfUninstall.Load() || answer == nil || answer.Rcode != dns.RcodeRefused {
		return
	}
	if p.checkingSelfUninstall.Load() {
		return
	}
	refusedBefore := p.refusedQueryCount.Add(1) - 1
	if refusedBefore <= selfUninstallMaxQueries {
		return
	}
	// Many answers can pass the count at the same time. Only one starts
	// the check.
	if !p.checkingSelfUninstall.CompareAndSwap(false, true) {
		return
	}
	go p.checkDeviceStatus()
}

// checkDeviceStatus is the device check. It holds selfUninstallMu from start
// to end, so endDeviceCheck waits for it.
func (p *prog) checkDeviceStatus() {
	p.selfUninstallMu.Lock()
	defer p.selfUninstallMu.Unlock()
	if p.deviceCheckEnded {
		return
	}
	logger := mainLog.Load().With().Str("mode", "self-uninstall").Logger()
	p.reportDeviceStatus(p.fetchDeviceStatus(), logger)
}

// reportDeviceStatus acts on the answer of the device check. The caller holds
// selfUninstallMu. A stop during the fetch or just after it ends the run of
// this check. The app can then start the next run, so the answer must not
// reach it.
func (p *prog) reportDeviceStatus(err error, logger zerolog.Logger) {
	if stopRequested(p.stopCh) || stopRequested(p.runAbortCh) {
		logger.Debug().Msg("run stopped, dropping the device status check")
		return
	}
	logger.Debug().Msg("maximum number of refused queries reached, checking device status")
	selfUninstallCheck(err, p, logger)

	if err != nil {
		logResolverConfigFetchFailure(&logger, err)
	}
	// Cool-of period to prevent abusing the API.
	go p.selfUninstallCoolOfPeriod()
}

// fetchDeviceStatus fetches the resolver config to learn whether the device
// still exists. When the run stops first, it cancels the fetch and returns
// context.Canceled. The fetch runs on its own goroutine, so a fetch that
// ignores the cancel cannot keep the run from ending.
func (p *prog) fetchDeviceStatus() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Read the globals here: the goroutine can outlive the run, and the next
	// run writes them.
	fetch, dev := fetchResolverConfig, cdDev
	req := &controld.ResolverConfigRequest{RawUID: cdUID, Version: rootCmd.Version}
	fetched := make(chan error, 1)
	go func() {
		req.Metadata = ctrld.SystemMetadataRuntime(ctx)
		_, err := fetch(ctx, req, dev)
		fetched <- err
	}()
	select {
	case err := <-fetched:
		return err
	case <-p.stopCh:
	case <-p.runAbortCh:
	}
	return context.Canceled
}

// deviceCheckWaitWarning is how long endDeviceCheck waits before it logs that
// the stop waits for the device check.
var deviceCheckWaitWarning = shutdownTimeout

// endDeviceCheck waits for a device check in progress and stops new ones, so
// that no Exit of this run reaches the app after the run ended. finishRun
// closes runAbortCh first, so a check that reads the stop after this point
// does not act. A check that already acts holds selfUninstallMu until it
// returns, so taking the lock waits for it.
//
// Only mobile waits, because there the app can start the next run in the same
// process. On desktop, finishRun ends the process, so nothing has to wait. A
// check that found a deleted device only starts the uninstall and returns.
func (p *prog) endDeviceCheck() {
	if !isMobile() {
		return
	}
	// The usual cause of a long wait is an app Exit callback that waits for
	// the run to end. Without this line, the app sees only a slow stop.
	slow := time.AfterFunc(deviceCheckWaitWarning, func() {
		mainLog.Load().Warn().Msg("the stop waits for the device check: the Exit callback of the app must not wait for the run to end")
	})
	defer slow.Stop()
	p.selfUninstallMu.Lock()
	defer p.selfUninstallMu.Unlock()
	p.deviceCheckEnded = true
}

// deviceCheckCoolOff is how long the next device check waits after one ran,
// so that ctrld does not flood the API.
const deviceCheckCoolOff = 30 * time.Minute

// selfUninstallCoolOfPeriod waits for deviceCheckCoolOff, or for the
// coolOff of the prog when a test set it, before
// calling API again for checking ControlD device status.
// It ends with the run, so the prog of an ended mobile run does not stay in
// memory for that time.
func (p *prog) selfUninstallCoolOfPeriod() {
	wait := deviceCheckCoolOff
	if p.coolOff > 0 {
		wait = p.coolOff
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
	case <-p.stopCh:
		return
	case <-p.runAbortCh:
		return
	}
	// Reset the count first, so that no answer counts toward the next check
	// before the reset.
	p.refusedQueryCount.Store(0)
	p.checkingSelfUninstall.Store(false)
}

// forceFetchingAPI sends signal to force syncing API config if run in cd mode,
// and the domain == "cdUID.verify.controld.com"
func (p *prog) forceFetchingAPI(domain string) {
	if !p.beginNetworkActivity() {
		return
	}
	defer p.netMonitorWG.Done()
	if cdUID == "" {
		return
	}
	resolverID, parent, _ := strings.Cut(domain, ".")
	if resolverID != cdUID {
		return
	}
	switch {
	case cdDev && parent == "verify.controld.dev":
		// match ControlD dev
	case parent == "verify.controld.com":
		// match ControlD
	default:
		return
	}
	_ = p.apiForceReloadGroup.DoChan("force_sync_api", func() (interface{}, error) {
		if !p.beginNetworkActivity() {
			return nil, nil
		}
		defer p.netMonitorWG.Done()
		shutdown := p.networkActivityDone()
		select {
		case <-shutdown:
			return nil, nil
		case p.apiForceReloadCh <- struct{}{}:
		case <-p.stopCh:
			return nil, nil
		case <-p.runAbortCh:
			return nil, nil
		}
		// Wait here to prevent abusing API if we are flooded.
		p.mu.Lock()
		wait := timeDurationOrDefault(p.cfg.Service.ForceRefetchWaitTime, 30) * time.Second
		p.mu.Unlock()
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-shutdown:
		case <-p.stopCh:
		case <-p.runAbortCh:
		}
		return nil, nil
	})
}

// timeDurationOrDefault returns time duration value from n if not nil.
// Otherwise, it returns time duration value defaultN.
func timeDurationOrDefault(n *int, defaultN int) time.Duration {
	if n != nil && *n > 0 {
		return time.Duration(*n)
	}
	return time.Duration(defaultN)
}

// queryFromSelf reports whether the input IP is from device running ctrld.
func (p *prog) queryFromSelf(ip string) bool {
	if val, ok := p.queryFromSelfMap.Load(ip); ok {
		return val.(bool)
	}
	netIP, err := netip.ParseAddr(ip)
	if err != nil {
		mainLog.Load().Debug().Err(err).Msgf("could not parse IP: %q", ip)
		return false
	}

	regularIPs, loopbackIPs, err := netmon.LocalAddresses()
	if err != nil {
		mainLog.Load().Warn().Err(err).Msg("could not get local addresses")
		return false
	}
	for _, localIP := range slices.Concat(regularIPs, loopbackIPs) {
		if localIP.Compare(netIP) == 0 {
			p.queryFromSelfMap.Store(ip, true)
			return true
		}
	}
	p.queryFromSelfMap.Store(ip, false)
	return false
}

// needRFC1918Listeners reports whether ctrld need to spawn listener for RFC 1918 addresses.
// This is helpful for non-desktop platforms to receive queries from LAN clients.
func needRFC1918Listeners(lc *ctrld.ListenerConfig) bool {
	return rfc1918 && lc.IP == "127.0.0.1" && lc.Port == 53
}

// ipFromARPA parses a FQDN arpa domain and return the IP address if valid.
func ipFromARPA(arpa string) net.IP {
	if arpa, ok := strings.CutSuffix(arpa, ".in-addr.arpa."); ok {
		if ptrIP := net.ParseIP(arpa); ptrIP != nil {
			return net.IP{ptrIP[15], ptrIP[14], ptrIP[13], ptrIP[12]}
		}
	}
	if arpa, ok := strings.CutSuffix(arpa, ".ip6.arpa."); ok {
		l := net.IPv6len * 2
		base := 16
		ip := make(net.IP, net.IPv6len)
		for i := 0; i < l && arpa != ""; i++ {
			idx := strings.LastIndexByte(arpa, '.')
			off := idx + 1
			if idx == -1 {
				idx = 0
				off = 0
			} else if idx == len(arpa)-1 {
				return nil
			}
			n, err := strconv.ParseUint(arpa[off:], base, 8)
			if err != nil {
				return nil
			}
			b := byte(n)
			ii := i / 2
			if i&1 == 1 {
				b |= ip[ii] << 4
			}
			ip[ii] = b
			arpa = arpa[:idx]
		}
		return ip
	}
	return nil
}

// isPrivatePtrLookup reports whether DNS message is an PTR query for LAN/CGNAT network.
func isPrivatePtrLookup(m *dns.Msg) bool {
	if m == nil || len(m.Question) == 0 {
		return false
	}
	q := m.Question[0]
	if ip := ipFromARPA(q.Name); ip != nil {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			return addr.IsPrivate() ||
				addr.IsLoopback() ||
				addr.IsLinkLocalUnicast() ||
				tsaddr.CGNATRange().Contains(addr) ||
				isServiceContinuityAddr(addr)
		}
	}
	return false
}

// isLanHostnameQuery reports whether DNS message is an A/AAAA query with LAN hostname.
func isLanHostnameQuery(m *dns.Msg) bool {
	if m == nil || len(m.Question) == 0 {
		return false
	}
	q := m.Question[0]
	switch q.Qtype {
	case dns.TypeA, dns.TypeAAAA:
	default:
		return false
	}
	return isLanHostname(q.Name)
}

// isSrvLanLookup reports whether DNS message is an SRV query of a LAN hostname.
func isSrvLanLookup(m *dns.Msg) bool {
	if m == nil || len(m.Question) == 0 {
		return false
	}
	q := m.Question[0]
	return q.Qtype == dns.TypeSRV && isLanHostname(q.Name)
}

// isLanHostname reports whether name is a LAN hostname. home.arpa is the
// RFC 8375 domain for home networks: it has meaning only on the local network,
// and the public DNS answers NXDOMAIN for it.
func isLanHostname(name string) bool {
	name = strings.TrimSuffix(name, ".")
	return !strings.Contains(name, ".") ||
		strings.HasSuffix(name, ".domain") ||
		strings.HasSuffix(name, ".lan") ||
		strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".home.arpa")
}

// ipv4ServiceContinuityPrefix is the RFC 7335 IPv4 Service Continuity Prefix
// (192.0.0.0/29), used by the CLAT in 464XLAT/DS-Lite transition setups. On such
// networks (common on IPv6-only cellular carriers and iPhone hotspots) the local
// machine's DNS queries reach ctrld with a source in this range (e.g. 192.0.0.2),
// so they must be treated as local, not WAN. Go's netip.IsPrivate does not cover
// this range — the same reason the CGNAT range is special-cased below. See #552.
var ipv4ServiceContinuityPrefix = netip.MustParsePrefix("192.0.0.0/29")

// isServiceContinuityAddr reports whether ip is in the RFC 7335 IPv4 Service
// Continuity Prefix (464XLAT/DS-Lite CLAT).
func isServiceContinuityAddr(ip netip.Addr) bool {
	return ipv4ServiceContinuityPrefix.Contains(ip)
}

// isWanClient reports whether the input is a WAN address.
func isWanClient(na net.Addr) bool {
	var ip netip.Addr
	if ap, err := netip.ParseAddrPort(na.String()); err == nil {
		ip = ap.Addr()
	}
	return !ip.IsLoopback() &&
		!ip.IsPrivate() &&
		!ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() &&
		!tsaddr.CGNATRange().Contains(ip) &&
		!isServiceContinuityAddr(ip)
}

// refuseWanClient reports whether a query from remote, received on the
// listener socket local, must be refused because it comes from a WAN address.
func refuseWanClient(allowWanClients bool, remote, local net.Addr) bool {
	return !allowWanClients && isWanClient(remote) && !isLoopbackListener(local)
}

// isLoopbackListener reports whether the query arrived on a loopback address
// (127.0.0.0/8 or [::1]). Other hosts cannot send packets to a loopback
// address, so a query there always comes from this machine. Its source can
// still be a public address: pf on macOS keeps the original source IP when it
// redirects intercepted DNS to the listener, so on a network that hands out
// public IPv4 (some campus and enterprise networks) the machine's own lookups
// arrive from that address. The WAN check is for listeners other hosts can
// reach, so it does not apply here.
func isLoopbackListener(na net.Addr) bool {
	if ap, err := netip.ParseAddrPort(na.String()); err == nil {
		return ap.Addr().Unmap().IsLoopback()
	}
	return false
}

// resolveInternalDomainTestQuery resolves internal test domain query, returning the answer to the caller.
func resolveInternalDomainTestQuery(ctx context.Context, domain string, m *dns.Msg) *dns.Msg {
	ctrld.Log(ctx, mainLog.Load().Debug(), "internal domain test query")

	q := m.Question[0]
	answer := new(dns.Msg)
	rrStr := fmt.Sprintf("%s A %s", domain, net.IPv4zero)
	if q.Qtype == dns.TypeAAAA {
		rrStr = fmt.Sprintf("%s AAAA %s", domain, net.IPv6zero)
	}
	rr, err := dns.NewRR(rrStr)
	if err == nil {
		answer.Answer = append(answer.Answer, rr)
	}
	answer.SetReply(m)
	return answer
}

// FlushDNSCache flushes the DNS cache on macOS.
func FlushDNSCache() error {
	// if not macOS, return
	if runtime.GOOS != "darwin" {
		return nil
	}

	// Flush the DNS cache via mDNSResponder.
	// This is typically needed on modern macOS systems.
	if out, err := exec.Command("killall", "-HUP", "mDNSResponder").CombinedOutput(); err != nil {
		return fmt.Errorf("failed to flush mDNSResponder: %w, output: %s", err, string(out))
	}

	// Optionally, flush the directory services cache.
	if out, err := exec.Command("dscacheutil", "-flushcache").CombinedOutput(); err != nil {
		return fmt.Errorf("failed to flush dscacheutil: %w, output: %s", err, string(out))
	}

	return nil
}

// networkChangeCallback fences even callbacks already dispatched by netmon
// when Close begins. The monitor does not track those callback goroutines.
func (p *prog) networkChangeCallback(fn networkChangeFunc) networkChangeFunc {
	return func(delta *networkChangeDelta) {
		if !p.beginNetworkActivity() {
			return
		}
		defer p.netMonitorWG.Done()
		fn(delta)
	}
}

// monitorNetworkChanges starts monitoring for network interface changes.
func (p *prog) monitorNetworkChanges() error {
	mon, err := newNetworkChangeMonitorFn(func(format string, args ...any) {
		// Always fetch the latest logger (and inject the prefix).
		mainLog.Load().Printf("netmon: "+format, args...)
	})
	if err != nil {
		return fmt.Errorf("creating network monitor: %w", err)
	}
	mon.RegisterChangeCallback(p.networkChangeCallback(func(delta *networkChangeDelta) {
		major := mon.IsMajorChangeFrom(delta.Old, delta.New)
		p.handleNetworkChange(delta, major)
		// After the network handling, so a new link's suffixes are in place.
		if major || delta.TimeJumped {
			p.networkBoundNetworkChanged()
		} else {
			p.reevaluateNetworkBound()
		}
	}))
	if routes, ok := mon.(routeChangeNotifier); ok {
		routes.RegisterRouteChangeCallback(p.scheduleTunnelResolverRecheck)
	}
	if !p.setNetMonitor(mon) {
		_ = mon.Close()
		mainLog.Load().Debug().Msg("network monitor discarded, ctrld is stopping")
		return nil
	}
	mon.Start()
	mainLog.Load().Debug().Msg("Network monitor started")
	return nil
}

// handleNetworkChange is the network monitor callback, kept separate for synthetic deltas.
func (p *prog) handleNetworkChange(delta *networkChangeDelta, isMajorChange bool) {
	// netmon v1.74.0 dispatches callbacks concurrently and caches only major
	// snapshots. Minor events refer to that cache through Old. The synthetic
	// delta.Major flag after a time jump does not change the cache.
	p.networkSourceMu.Lock()
	currentState := networkChangeCurrentStateFn(delta)
	current := networkSnapshotCurrent(delta, isMajorChange, currentState)
	if delta.TimeJumped {
		// A late callback still tells that the host woke, but the network of
		// the wake is the one that netmon holds now.
		wakeState := delta.New
		if !current {
			wakeState = currentState
		}
		p.noteHostWoke("netmon", 0, wakeState)
	}
	// Only a current callback becomes the baseline of the next diff. A late
	// callback that a newer snapshot replaced would hide the changes between
	// the callback before it and the callback after it.
	before := p.deltaBeforeState(delta, currentState, current, isMajorChange)
	changes := diffNetworkDelta(before, delta.New)
	if current && hasAddOrRemove(changes) {
		refreshInterfaceMeta()
	}
	// The noise test runs before any other work, because the point of the class
	// is that a storm starts no pfctl and no scutil process.
	if current && noiseDelta(before, delta.New, delta.TimeJumped, changes) {
		p.networkSourceMu.Unlock()
		p.noteNoiseDelta(changes)
		return
	}
	// A superseded snapshot never becomes a transition, so it takes no ID and
	// reports zero.
	var transitionID uint64
	changed := false
	changedInterface := ""
	sourceSnapshotAvailable := false
	before4, before6 := ctrld.GetDefaultLocalIPv4(), ctrld.GetDefaultLocalIPv6()
	after4, after6 := before4, before6
	// The newer callback of this epoch carries the same interface changes, so
	// this outcome reports at debug and stays out of the journal.
	outcome := transitionOutcomeSnapshotSuperseded
	defer func() {
		stateBefore, stateAfter := networkStateOrEmpty(before), networkStateOrEmpty(delta.New)
		networkTransitionEvent(outcome).Uint64("transition_id", transitionID).
			Bool("is_major_change", isMajorChange).Bool("changed", changed).
			Str("interface", changedInterface).
			Strs("changed_interfaces", changedInterfaceNames(changes)).
			Bool("time_jumped", delta.TimeJumped).
			Str("default_route_before", stateBefore.DefaultRouteInterface).
			Str("default_route_after", stateAfter.DefaultRouteInterface).
			Bool("have_v4_before", stateBefore.HaveV4).Bool("have_v4_after", stateAfter.HaveV4).
			Bool("have_v6_before", stateBefore.HaveV6).Bool("have_v6_after", stateAfter.HaveV6).
			Str("source_ipv4_before", before4.String()).Str("source_ipv6_before", before6.String()).
			Str("source_ipv4_after", after4.String()).
			Str("source_ipv6_after", after6.String()).
			Bool("source_snapshot_available", sourceSnapshotAvailable).Str("outcome", outcome).
			Msg(networkTransitionMessage)
	}()
	if !current {
		p.networkSourceMu.Unlock()
		return
	}
	p.flushNoiseSummary()
	outcome = transitionOutcomeIgnored
	transitionID = p.networkTransitionGen.Add(1)
	sourceState := delta.New
	// A late major callback and reordered minor callbacks share one cache
	// epoch. For these cases, source validity comes from the OS, not ordering.
	if delta.Monitor != nil && (!isMajorChange || (p.networkSourceEpoch == currentState && p.networkSourceState != currentState)) {
		fresh, err := readNetworkSourceStateFn()
		if err != nil || fresh == nil {
			if !p.networkSourceReadFailed {
				mainLog.Load().Warn().Uint64("transition_id", transitionID).
					Msg("Network source snapshot unavailable; source writes deferred")
			}
			p.networkSourceReadFailed = true
			sourceState = nil
		} else {
			snapshot := *fresh
			snapshot.DefaultRouteInterface = currentState.DefaultRouteInterface
			sourceState = &snapshot
			if p.networkSourceReadFailed {
				mainLog.Load().Warn().Uint64("transition_id", transitionID).Msg("Network source snapshot available again")
			}
			p.networkSourceReadFailed = false
		}
	}
	p.networkSourceState, p.networkSourceEpoch = sourceState, currentState
	sourceSnapshotAvailable = sourceState != nil
	validateDefaultLocalIPsFromDelta(sourceState, transitionID)
	after4, after6 = ctrld.GetDefaultLocalIPv4(), ctrld.GetDefaultLocalIPv6()
	// The network of this callback belongs to the epoch that the lines above
	// store. A store after the unlock can overwrite the network of a newer
	// callback. The header render reads the hardware ports, so it runs after
	// the unlock and starts no process under the lock.
	p.lastNetworkState.Store(currentState)
	// HasIPv6 reads the flag that this callback stores, so one monitor serves
	// the whole process.
	ctrld.SetIPv6Available(currentState.HaveV6)
	p.networkSourceMu.Unlock()
	p.refreshLogHeader()
	describeInterfaceChanges(changes, interfaceMetaFor)
	logInterfaceChanges(transitionID, changes)
	// Before the outcome is decided: a VPN tunnel is not a valid interface, so
	// its arrival ends as an ignored change, and the first lookup through it
	// can arrive within seconds (see resetDownInternalDomainFallbackUpstreams).
	if networkGainedReach(changes) {
		p.resetDownInternalDomainFallbackUpstreams(internalDomainResetInterface)
	}

	p.handleDNS64NetworkChange(delta, isMajorChange)
	p.markOSResolverStaleOnLoss(delta)
	validIfaces := networkChangeValidInterfacesFn()

	activeInterfaceExists := false
	var changeIPs []netip.Prefix
	// Check each valid interface for changes
	for ifaceName := range validIfaces {
		oldIface, oldExists := delta.Old.Interface[ifaceName]
		newIface, newExists := delta.New.Interface[ifaceName]
		if !newExists {
			continue
		}

		oldIPs := delta.Old.InterfaceIPs[ifaceName]
		newIPs := delta.New.InterfaceIPs[ifaceName]

		// if a valid interface did not exist in old
		// check that its up and has usable IPs
		if !oldExists {
			// The interface is new (was not present in the old state).
			usableNewIPs := filterUsableIPs(newIPs)
			if newIface.IsUp() && len(usableNewIPs) > 0 {
				// The new interface is the active one, or the change ends as
				// no_active_interface and nothing reconciles.
				activeInterfaceExists = true
				changed = true
				changeIPs = usableNewIPs
				changedInterface = ifaceName
				mainLog.Load().Debug().
					Str("interface", ifaceName).
					Interface("new_ips", usableNewIPs).
					Msg("Interface newly appeared (was not present in old state)")
				break
			}
			continue
		}

		// Filter new IPs to only those that are usable.
		usableNewIPs := filterUsableIPs(newIPs)

		// Check if interface is up and has usable IPs.
		if newIface.IsUp() && len(usableNewIPs) > 0 {
			activeInterfaceExists = true
		}

		// Compare interface states and IPs (interfaceIPsEqual will itself filter the IPs).
		if !interfaceStatesEqual(&oldIface, &newIface) || !interfaceIPsEqual(oldIPs, newIPs) {
			if newIface.IsUp() && len(usableNewIPs) > 0 {
				changed = true
				changeIPs = usableNewIPs
				changedInterface = ifaceName
				mainLog.Load().Debug().
					Str("interface", ifaceName).
					Interface("old_ips", oldIPs).
					Interface("new_ips", usableNewIPs).
					Msg("Interface state or IPs changed")
				break
			}
		}
	}

	// if the default route changed, set changed to true
	if delta.New.DefaultRouteInterface != delta.Old.DefaultRouteInterface {
		changed = true
		mainLog.Load().Debug().Msgf("Default route changed from %s to %s", delta.Old.DefaultRouteInterface, delta.New.DefaultRouteInterface)
	}

	if !changed {
		mainLog.Load().Debug().Msg("Ignoring interface change - no valid interfaces affected")
		// The change is ignored, but a link that was in use went down: its
		// nameservers must not stay in the OS resolver (#779).
		if lostUsableLink(before, delta.New, validIfaces) {
			linkDownOSResolverReadFn(p)
		}
		// Minor interface changes can still accompany pf/WFP or VPN DNS changes.
		// On macOS, bound the immediate full reconciliation so link-local-only
		// notification storms do not run pfctl/scutil work for every event.
		// Windows keeps the existing immediate behavior. Tunnel changes always
		// bypass the macOS limit, and delayed checks provide a trailing refresh.
		if dnsIntercept && p.dnsInterceptState != nil {
			networkChangeIgnoredInterceptFn(p, delta, time.Now())
		}
		return
	}

	if !activeInterfaceExists {
		outcome = "no_active_interface"
		mainLog.Load().Debug().Msg("No active interfaces found, skipping reinitialization")
		return
	}

	// An ignored event must not cancel this accepted transition. Only a newer
	// accepted transition can replace its source commit or debounced recovery.
	p.networkSourceMu.Lock()
	if p.networkAcceptedGen.Load() > transitionID {
		p.networkSourceMu.Unlock()
		outcome = "superseded"
		return
	}
	p.networkAcceptedGen.Store(transitionID)
	p.networkSourceMu.Unlock()

	// Before the re-bootstrap, so no query meets the previous network's
	// nameservers unmarked. Routers run no recovery, as below.
	if router.Name() == "" {
		networkChangeReadOSResolverFn(p)
	}

	mainLog.Load().Debug().Msg("Link state changed, re-bootstrapping")
	p.renewUpstreamConnections()

	// Get IPs from default route interface in new state
	selfIP := networkChangeDefaultRouteIPFn()

	// Ensure that selfIP is an IPv4 address.
	// If defaultRouteIP mistakenly returns an IPv6 (such as a ULA), clear it
	if ip := net.ParseIP(selfIP); ip != nil && ip.To4() == nil {
		mainLog.Load().Debug().Msgf("defaultRouteIP returned a non-IPv4 address: %s, ignoring it", selfIP)
		selfIP = ""
	}
	// Route discovery can lag the delta; do not reintroduce an invalid source.
	if ip := net.ParseIP(selfIP); ip != nil && sourceInvalidReason(delta.New, ip) != "" {
		selfIP = ""
	}
	var ipv6 string

	if delta.New.DefaultRouteInterface != "" {
		mainLog.Load().Debug().Msgf("default route interface: %s, IPs: %v", delta.New.DefaultRouteInterface, delta.New.InterfaceIPs[delta.New.DefaultRouteInterface])
		for _, ip := range delta.New.InterfaceIPs[delta.New.DefaultRouteInterface] {
			if sourceInvalidReason(delta.New, net.ParseIP(ip.Addr().String())) != "" {
				continue
			}
			ipAddr, _ := netip.ParsePrefix(ip.String())
			addr := ipAddr.Addr()
			if selfIP == "" && addr.Is4() {
				mainLog.Load().Debug().Msgf("checking IP: %s", addr.String())
				if !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
					selfIP = addr.String()
				}
			}
			if addr.Is6() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
				ipv6 = addr.String()
			}
		}
	} else {
		// If no default route interface is set yet, use the changed IPs
		mainLog.Load().Debug().Msgf("no default route interface found, using changed IPs: %v", changeIPs)
		for _, ip := range changeIPs {
			ipAddr, _ := netip.ParsePrefix(ip.String())
			addr := ipAddr.Addr()
			if selfIP == "" && addr.Is4() {
				mainLog.Load().Debug().Msgf("checking IP: %s", addr.String())
				if !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
					selfIP = addr.String()
				}
			}
			if addr.Is6() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast() {
				ipv6 = addr.String()
			}
		}
	}

	// An ignored event can change source validity without replacing recovery.
	// Recheck addresses against the newest state after blocking route lookup.
	p.networkSourceMu.Lock()
	if p.networkAcceptedGen.Load() != transitionID {
		p.networkSourceMu.Unlock()
		outcome = "superseded"
		return
	}
	latestState := p.sourceCommitState(delta)
	sourceSnapshotAvailable = latestState != nil
	validateDefaultLocalIPsFromDelta(latestState, transitionID)
	// Only keep candidate addresses that still exist on an up interface.
	if ip := net.ParseIP(selfIP); ip != nil && ip.To4() != nil && latestState != nil && sourceInvalidReason(latestState, ip) == "" {
		ctrld.SetDefaultLocalIPv4(ip)
		if !isMobile() && p.ciTable != nil {
			p.ciTable.SetSelfIP(selfIP)
		}
	}
	if ip := net.ParseIP(ipv6); ip != nil && latestState != nil && sourceInvalidReason(latestState, ip) == "" {
		ctrld.SetDefaultLocalIPv6(ip)
	}
	after4, after6 = ctrld.GetDefaultLocalIPv4(), ctrld.GetDefaultLocalIPv6()
	p.networkSourceMu.Unlock()
	mainLog.Load().Debug().Msgf("Set default local IPv4: %s, IPv6: %s", selfIP, ipv6)

	outcome = "accepted"
	networkChangeReconcileFn(p, transitionID)
	p.logNetworkSnapshot("transition")
	if p.dnsConfig != nil {
		p.dnsConfig.noteActivity(networkEventsNowFn())
	}
}

// reconcileNetworkChange is the first DNS/PF mutation boundary after source updates.
func (p *prog) reconcileNetworkChange(transitionID uint64) {
	// we only trigger recovery flow for network changes on non router devices
	if router.Name() == "" {
		p.debounceRecovery(transitionID)
	}

	// After network changes, verify our pf anchor is still active and
	// refresh VPN DNS state. Order matters: tunnel checks first (may rebuild
	// anchor), then VPN DNS refresh (updates exemptions in anchor), then
	// delayed re-checks for async VPN teardown.
	if dnsIntercept && p.dnsInterceptState != nil {
		if !p.pfStabilizing.Load() {
			p.ensurePFAnchorActive()
		}
		// Check tunnel interfaces unconditionally — it decides internally
		// whether to enter stabilization or rebuild immediately.
		p.checkTunnelInterfaceChanges()
		// Refresh VPN DNS routes — runs after tunnel checks so the anchor
		// rebuild includes current VPN DNS exemptions.
		if p.vpnDNS != nil {
			p.vpnDNS.Refresh(true)
		}
		// Schedule delayed re-checks to catch async VPN teardown changes.
		p.scheduleDelayedRechecks()
	}
}

// handleDNSInterceptIgnoredNetworkChange runs the DNS-intercept work for a
// network delta that did not affect a usable interface. Keeping this path in a
// method lets tests exercise the callback wiring with synthetic deltas.
func (p *prog) handleDNSInterceptIgnoredNetworkChange(delta *networkChangeDelta, now time.Time) {
	reconcileNow := false
	// Stabilization owns PF repair. Do not consume the next leading-edge slot
	// until an ignored delta can actually perform the corresponding PF check.
	if !p.pfStabilizing.Load() {
		reconcileNow = p.dnsInterceptIgnoredChangeReconcileDue(now)
		if reconcileNow {
			p.ensurePFAnchorActive()
		}
	}

	// Check tunnel interfaces unconditionally — it decides internally whether
	// to enter stabilization or rebuild immediately.
	tunnelChanged := p.checkTunnelInterfaceChanges()
	// Schedule delayed re-checks to catch async VPN teardown changes. These also
	// refresh the OS resolver and VPN DNS routes.
	p.scheduleDelayedRechecks()

	// Detect interface appearance/disappearance — hypervisors (Parallels,
	// VMware, VirtualBox) reload pf when creating/destroying virtual network
	// interfaces, which can corrupt pf's internal translation state. The rdr
	// rules survive in text form (watchdog says "intact") but stop evaluating.
	// Spawn an async monitor that probes pf interception with backoff and forces
	// a full pf reload if broken.
	if delta.Old != nil {
		changedAction := "removed"
		changedIface := interfaceOnlyIn(delta.Old.Interface, delta.New.Interface)
		if changedIface == "" {
			changedAction = "added"
			changedIface = interfaceOnlyIn(delta.New.Interface, delta.Old.Interface)
		}
		if changedIface != "" {
			journal(mainLog.Load().Info()).Str("interface", changedIface).
				Str("class", interfaceMetaFor(changedIface).Class).
				Str("action", changedAction).
				Msg("DNS intercept: interface appeared/disappeared — starting interception probe monitor")
			go p.pfInterceptMonitor()
		}
	}

	// Refresh VPN DNS immediately for real tunnel changes even when the periodic
	// ignored-change reconciliation is currently rate-limited - but not while
	// stabilization owns pf. A refresh rebuilds the anchor, and these deltas arrive
	// exactly when a VPN is bringing its own ruleset up, which is the collision
	// stabilization is there to prevent. checkTunnelInterfaceChanges keeps the
	// observation pending, so the transition is retried rather than dropped.
	if p.vpnDNS != nil && (reconcileNow || tunnelChanged) && !p.pfStabilizing.Load() {
		p.vpnDNS.Refresh(true)
	}
}

// interfaceOnlyIn names one interface that have holds and lack does not. The
// loopback stays out, because it never appears and never goes away.
func interfaceOnlyIn(have, lack map[string]netmon.Interface) string {
	for name := range have {
		if name == "lo0" {
			continue
		}
		if _, exists := lack[name]; !exists {
			return name
		}
	}
	return ""
}

// interfaceStatesEqual compares two interface states
func interfaceStatesEqual(a, b *netmon.Interface) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.IsUp() == b.IsUp()
}

// filterUsableIPs is a helper that returns only "usable" IP prefixes,
// filtering out link-local, loopback, multicast, unspecified, broadcast, or CGNAT addresses.
func filterUsableIPs(prefixes []netip.Prefix) []netip.Prefix {
	var usable []netip.Prefix
	for _, p := range prefixes {
		addr := p.Addr()
		if addr.IsLinkLocalUnicast() ||
			addr.IsLoopback() ||
			addr.IsMulticast() ||
			addr.IsUnspecified() ||
			addr.IsLinkLocalMulticast() ||
			(addr.Is4() && addr.String() == "255.255.255.255") ||
			tsaddr.CGNATRange().Contains(addr) {
			continue
		}
		usable = append(usable, p)
	}
	return usable
}

// Modified interfaceIPsEqual compares only the usable (non-link local, non-loopback, etc.) IP addresses.
func interfaceIPsEqual(a, b []netip.Prefix) bool {
	aUsable := filterUsableIPs(a)
	bUsable := filterUsableIPs(b)
	if len(aUsable) != len(bUsable) {
		return false
	}

	aMap := make(map[string]bool)
	for _, ip := range aUsable {
		aMap[ip.String()] = true
	}
	for _, ip := range bUsable {
		if !aMap[ip.String()] {
			return false
		}
	}
	return true
}

var errOsHealthcheckSuppressed = errors.New("upstream os health check suppressed")

// upstreamFailureLog keeps one error line for each upstream of one recovery
// pass. The pass retries every two seconds until the upstream answers, and the
// first line already names the fault, so the failures that follow it go to
// debug.
type upstreamFailureLog struct{ reported bool }

// report logs one failed check of upstream.
func (l *upstreamFailureLog) report(upstream string, uc *ctrld.UpstreamConfig, err error, duration time.Duration) {
	level := mainLog.Load().Error
	if l.reported {
		level = mainLog.Load().Debug
	}
	l.reported = true
	logUpstreamProbeFailure(upstream, uc, err, level, "Upstream check failed after %v", duration)
}

// checkUpstreamOnce sends a test query to the specified upstream.
// Returns nil if the upstream responds successfully.
func (p *prog) checkUpstreamOnce(upstream string, uc *ctrld.UpstreamConfig, failures *upstreamFailureLog) error {
	mainLog.Load().Debug().Msgf("Starting check for upstream: %s", upstream)

	resolver, err := ctrld.NewResolver(uc)
	if err != nil {
		logUpstreamProbeFailure(upstream, uc, err, mainLog.Load().Error, "Failed to create resolver")
		return err
	}

	timeout := 1000 * time.Millisecond
	if uc.Timeout > 0 {
		timeout = time.Millisecond * time.Duration(uc.Timeout)
	}
	mainLog.Load().Debug().Msgf("Timeout for upstream %s: %s", upstream, timeout)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	uc.ReBootstrap()
	mainLog.Load().Debug().Msgf("Rebootstrapping resolver for upstream: %s", upstream)

	start := time.Now()
	msg := uc.VerifyMsg()
	_, err = resolver.Resolve(ctx, msg)
	duration := time.Since(start)

	if err != nil {
		// Demote upstream.os check failures to debug while WFP loopback
		// protect is active: an external WFP block filter is interfering
		// with plain DNS so repeated failures here are expected. Other
		// upstreams keep error level so real outages stay visible.
		if upstream == upstreamOS && p.osHealthcheckSuppressed() {
			mainLog.Load().Debug().Err(err).Msgf("Upstream %s check failed after %v (WFP loopback protect active)", upstream, duration)
			return errOsHealthcheckSuppressed
		}
		// A no-route/network-unreachable failure means the endpoint's address
		// family is available locally but unroutable (e.g. an IPv6 DoH endpoint
		// while IPv6 is up but has no route). These repeat until the route
		// returns and are handled by bounded backoff in the recovery loop, so
		// keep them at debug to avoid sustained error-log spam.
		if ctrldnet.IsUnreachable(err) {
			mainLog.Load().Debug().Err(err).Msgf("Upstream %s check failed after %v (network unreachable)", upstream, duration)
			return err
		}
		failures.report(upstream, uc, err, duration)
		return err
	}
	mainLog.Load().Debug().Msgf("Upstream %s responded successfully in %v", upstream, duration)
	return nil
}

// recoveryDebounceWindow is the time to wait after the last network change
// before triggering handleRecovery. This coalesces rapid consecutive network
// changes (e.g., hotspot→LAN causing en1 drop + en0 pickup + en1 re-pickup)
// into a single recovery pass, avoiding the cancel-and-restart race that
// leaves DoH transports in a stale state.
const recoveryDebounceWindow = 500 * time.Millisecond

// recoveryResolverReason names this flow in the OS resolver events, so a
// reader tells a resolver read of the recovery from every other read.
const recoveryResolverReason = "recovery"

// debounceRecovery schedules a handleRecovery(NetworkChange) call after a debounce
// window. If called again before the window expires, the timer is reset so that
// recovery runs once with the final network state. All other state updates (IP,
// pf anchor, VPN DNS, tunnel checks) run immediately — only the recovery flow
// with its upstream probing and DHCP bypass logic is debounced.
func (p *prog) debounceRecovery(transitionID uint64) {
	p.networkSourceMu.Lock()
	defer p.networkSourceMu.Unlock()
	if p.networkAcceptedGen.Load() != transitionID {
		return
	}
	p.recoveryDebounceMu.Lock()
	defer p.recoveryDebounceMu.Unlock()
	if p.networkActivityClosed() {
		return
	}

	if p.recoveryDebounceTimer != nil {
		p.recoveryDebounceTimer.Stop()
		mainLog.Load().Debug().Msg("Recovery debounce: resetting timer (rapid network change)")
	}
	p.recoveryDebounceTimer = time.AfterFunc(recoveryDebounceWindow, func() {
		if !p.beginNetworkActivity() {
			return
		}
		defer p.netMonitorWG.Done()
		p.networkSourceMu.Lock()
		if p.networkAcceptedGen.Load() != transitionID {
			p.networkSourceMu.Unlock()
			return
		}
		p.recoveryDebounceMu.Lock()
		p.recoveryDebounceTimer = nil
		p.recoveryDebounceMu.Unlock()
		p.networkSourceMu.Unlock()
		handleRecoveryForTransitionFn(p, RecoveryReasonNetworkChange, transitionID)
	})
	mainLog.Load().Debug().Msg("Recovery debounce: scheduled (500ms window)")
}

// endRecovery closes one recovery pass. Support reads the end event and the
// snapshot that follows it to learn what the recovery left behind.
func (p *prog) endRecovery(diagnostic *recoveryDiagnostic, outcome, targetBefore string) {
	// A superseded pass changed nothing that it owns any more. Its successor
	// owns the loopback target and the bypass flag, so reading them here would
	// report the state of the successor.
	if outcome == recoveryOutcomeSuperseded {
		diagnostic.interceptTargetAction = interceptTargetActionUnchanged
		diagnostic.bypassActive = false
	} else {
		diagnostic.interceptTargetAction = interceptTargetAction(targetBefore, p.interceptTargetSnapshot())
		diagnostic.bypassActive = p.recoveryBypass.Load()
	}
	diagnostic.end(outcome)
	p.logNetworkSnapshot("recovery_end")
	// The resolver table of the host settles after the recovery, so the poll
	// stays fast until it does.
	if p.dnsConfig != nil {
		p.dnsConfig.noteActivity(networkEventsNowFn())
	}
}

// The actions that one recovery takes on the loopback DNS target.
const (
	interceptTargetActionUnchanged = "unchanged"
	interceptTargetActionRemoved   = "removed"
	interceptTargetActionSet       = "set"
)

// interceptTargetAction names what one recovery did to the loopback DNS
// target. The target value alone does not say whether this pass wrote it.
func interceptTargetAction(before, after string) string {
	switch {
	case before == after:
		return interceptTargetActionUnchanged
	case after == "":
		return interceptTargetActionRemoved
	default:
		return interceptTargetActionSet
	}
}

// handleRecovery performs a unified recovery by removing DNS settings,
// canceling existing recovery checks for network changes, but coalescing duplicate
// upstream failure recoveries, waiting for recovery to complete (using a cancellable context without timeout),
// and then re-applying the DNS settings. On iOS the app owns the DNS settings,
// so the recovery only waits for the upstream.
func (p *prog) handleRecovery(reason RecoveryReason) {
	p.handleRecoveryForTransition(reason, 0)
}

func (p *prog) handleRecoveryForTransition(reason RecoveryReason, transitionID uint64) {
	if !p.beginNetworkActivity() {
		return
	}
	defer p.netMonitorWG.Done()
	p.networkSourceMu.Lock()
	if transitionID != 0 && p.networkAcceptedGen.Load() != transitionID {
		p.networkSourceMu.Unlock()
		mainLog.Load().Debug().Uint64("transition_id", transitionID).Msg("Recovery skipped: transition superseded")
		return
	}
	// Admission and completion use the same pool. A failed OS-only policy
	// is not evidence that configured general DNS is unavailable. Check here,
	// rather than only at the query, because a queued trigger can arrive late.
	upstreams := p.buildRecoveryUpstreams(reason)
	upstreamNames := make([]string, 0, len(upstreams))
	for name := range upstreams {
		upstreamNames = append(upstreamNames, name)
	}
	slices.Sort(upstreamNames)
	if reason == RecoveryReasonOSFailure {
		if _, osOnly := upstreams[upstreamOS]; !osOnly {
			for _, name := range upstreamNames {
				if !p.upstreamMonitorNow().isDown(name) {
					p.networkSourceMu.Unlock()
					p.refreshOSResolverAfterRecoverySkip(name)
					return
				}
			}
		}
	}
	recoveryCtx, gen, interceptRecovery, ok := p.beginRecovery(reason)
	p.networkSourceMu.Unlock()
	if !ok {
		mainLog.Load().Debug().Uint64("transition_id", transitionID).
			Uint64("recovery_generation", p.recoveryGen.Load()).
			Msg("Upstream recovery already in progress; skipping duplicate trigger")
		return
	}
	diagnostic := recoveryDiagnostic{transitionID: transitionID, generation: gen, reason: reason, started: time.Now()}
	journal(diagnostic.event(mainLog.Load().Info())).Bool("intercept", interceptRecovery).
		Strs("probe_upstreams", journalUpstreamNames(upstreamNames)).Msg("Recovery begin")
	p.logNetworkSnapshot("recovery_begin")
	targetBefore := p.interceptTargetSnapshot()
	outcome := recoveryOutcomeSuperseded
	defer func() { p.endRecovery(&diagnostic, outcome, targetBefore) }()
	// Clean every exit, including shutdown before the first DNS mutation.
	// Run cleanup before the end snapshot so it reports the final state.
	defer p.recoveryCanceledCleanup(gen)
	if recoveryCtx.Err() != nil {
		if p.recoveryGen.Load() == gen {
			outcome = recoveryOutcomeCanceled
		}
		return
	}
	if reason == RecoveryReasonNetworkChange {
		mainLog.Load().Debug().Msg("Network change recovery now owns shared recovery state")
	}

	// For network changes, force-reset all upstream transports synchronously.
	// The lazy ReBootstrap() called earlier in the network change callback only
	// sets a flag — the old transport's dead connections can still be used by
	// recovery probes, causing context deadline timeouts. ForceReBootstrap()
	// closes old connections and creates fresh transports so probes succeed on
	// first attempt.
	if reason == RecoveryReasonNetworkChange {
		for _, uc := range p.upstreamConfigs() {
			if uc != nil {
				uc.ForceReBootstrap()
			}
		}
		mainLog.Load().Info().Msg("Force-reset upstream transports for network change recovery")
	}

	// Stops the OS resolver refresh of a network-change recovery; a no-op otherwise.
	stopRefresh := func() {}
	// Set when the upstream answered before any DNS settings change (#768).
	var probedUpstream string

	// In DNS intercept mode, don't tear down WFP/pf filters.
	// Instead, enable recovery bypass so proxy() forwards queries to
	// the OS/DHCP resolver. This handles captive portal authentication
	// without the overhead of filter teardown/rebuild.
	if interceptRecovery {
		journal(mainLog.Load().Info()).Msg("DNS intercept recovery: enabling DHCP bypass (filters stay active)")

		// Reinitialize OS resolver to discover DHCP servers on the new network.
		mainLog.Load().Debug().Msg("DNS intercept recovery: discovering DHCP nameservers")
		// The effective list adds a synthetic public resolver when the network
		// gave none, so the journal reports the discovered list instead.
		resolverNameservers, systemNameservers := initializeOsResolverWithSystemNameserversFn(true, recoveryResolverReason)
		diagnostic.dhcpServers = systemNameservers
		p.noteOSResolverRead(systemNameservers)
		if len(systemNameservers) == 0 {
			journal(mainLog.Load().Warn()).Msg("DNS intercept recovery: no DHCP nameservers found")
		} else {
			journal(mainLog.Load().Info()).Strs("dhcp_servers", systemNameservers).
				Msgf("DNS intercept recovery: found DHCP nameservers: %v", systemNameservers)
		}

		// If the new network provides no usable IPv4 DNS (e.g. IPv6-only
		// tethering with 464XLAT), macOS cannot emit DNS queries at all and
		// pf has nothing to intercept. Ensure a loopback DNS target exists
		// so the OS keeps sending queries to ctrld's listener (issue #533).
		ensureInterceptDNSTargetFn(p, systemNameservers)

		// Exempt DHCP nameservers from intercept filters so the OS resolver
		// can actually reach them on port 53.
		// The OS resolver queries the effective list, so the exemptions follow it.
		if len(resolverNameservers) > 0 {
			// Build exemptions without an Interface — DHCP servers are not VPN-specific,
			// so they only generate group-scoped pf rules (ctrld process only).
			exemptions := make([]vpnDNSExemption, 0, len(resolverNameservers))
			for _, s := range resolverNameservers {
				host := s
				if h, _, err := net.SplitHostPort(s); err == nil {
					host = h
				}
				exemptions = append(exemptions, vpnDNSExemption{Server: host})
			}
			mainLog.Load().Info().Msgf("DNS intercept recovery: exempting DHCP nameservers from filters: %v", exemptions)
			if err := p.exemptRecoveryNameservers(exemptions); err != nil {
				mainLog.Load().Warn().Err(err).Msg("DNS intercept recovery: failed to exempt DHCP nameservers — recovery queries may fail")
			}
		}
	} else if reason == RecoveryReasonNetworkChange && p.ownsDeviceDNS() && !dnsIntercept && networkChangeProbeFirstFn() {
		// Windows Standard mode: keep ctrld's DNS settings while an upstream
		// answers, so no lookup leaks to the new network's resolver (#768).
		recovered, err := p.probeBeforeDNSReset(recoveryCtx, upstreams, &diagnostic)
		if err != nil {
			if p.recoveryGen.Load() == gen {
				outcome = recoveryOutcomeCanceled
			}
			return
		}
		probedUpstream = recovered
		if probedUpstream == "" {
			p.exposeResolversForRecovery(reason)
			stopRefresh = p.refreshOSResolverWhileRecovering(recoveryCtx)
		}
	} else {
		p.exposeResolversForRecovery(reason)
		// A new network can publish its resolvers after the reset, as with
		// RDNSS, so keep reading them until the upstream recovers.
		if reason == RecoveryReasonNetworkChange {
			stopRefresh = p.refreshOSResolverWhileRecovering(recoveryCtx)
		}
	}

	// Wait for the same upstream pool used to admit this recovery.
	recovered := probedUpstream
	var err error
	if recovered == "" {
		recovered, err = waitForUpstreamRecoveryFn(p, recoveryCtx, upstreams, &diagnostic)
	}
	stopRefresh()
	if err != nil {
		if p.recoveryGen.Load() == gen {
			outcome = recoveryOutcomeCanceled
		}
		return
	}
	diagnostic.recoveredUpstream = recovered
	if !p.recoveryOwnsState(gen) {
		mainLog.Load().Debug().Msgf("Recovery generation %d was superseded after upstream success; skipping stale completion", gen)
		return
	}
	p.completeUpstreamRecovery(reason, gen, recovered, interceptRecovery, &outcome)
}

// exposeResolversForRecovery is the traditional start of a Standard-mode
// recovery: it sets the DNS settings to DHCP to expose the network's
// nameservers, and reads them.
func (p *prog) exposeResolversForRecovery(reason RecoveryReason) {
	// Traditional flow: remove DNS settings to expose DHCP nameservers
	if p.ownsDeviceDNS() {
		recoveryResetDNSFn(p, false, false)
	}

	// Read the exposed nameservers right away, for an OS failure and for a
	// network change. After a network change the OS resolver still holds
	// the previous network's servers, and the wait for an upstream can need
	// the new ones: on an IPv6-only network, an IPv4-only upstream comes back
	// only once macOS starts its CLAT, and macOS discovers the NAT64 prefix
	// by resolving ipv4only.arpa through ctrld's OS-resolver fallback.
	if reason == RecoveryReasonOSFailure || reason == RecoveryReasonNetworkChange {
		mainLog.Load().Debug().Msgf("%s; reinitializing OS resolver nameservers", recoveryReasonName(reason))
		ns := initializeOsResolver(true, recoveryResolverReason)
		p.noteOSResolverRead(ns)
		if len(ns) == 0 {
			mainLog.Load().Warn().Msg("No nameservers found for OS resolver; using existing values")
		} else {
			journal(mainLog.Load().Info()).Msgf("Reinitialized OS resolver with nameservers: %v", ns)
		}
	}
}

// completeUpstreamRecovery finishes a recovery once an upstream answered: it
// clears the monitor state, re-applies the DNS settings and releases the
// shared recovery state.
func (p *prog) completeUpstreamRecovery(reason RecoveryReason, gen uint64, recovered string, interceptRecovery bool, outcome *string) {
	// The reset ends the outage, so the down time is read before it. The name
	// of the line is bounded, because an upstream key is operator text.
	journalName := journalUpstreamName(recovered)
	recoveredLine := "Upstream %q recovered; re-applying DNS settings"
	if !p.ownsDeviceDNS() {
		recoveredLine = "Upstream %q recovered"
	}
	journal(mainLog.Load().Info()).Str("upstream", journalName).
		Int64("down_for_ms", p.upstreamMonitorNow().downFor(recovered).Milliseconds()).
		Msgf(recoveredLine, journalName)

	// Reset the upstream failure count and down state while this generation
	// still owns recovery completion.
	p.upstreamMonitorNow().reset(recovered)

	if interceptRecovery {
		// Refresh VPN DNS routes in case VPN state changed during recovery.
		if p.vpnDNS != nil {
			p.vpnDNS.Refresh(true)
		}

		// Reinitialize OS resolver for the recovered state.
		if reason == RecoveryReasonNetworkChange {
			ns := initializeOsResolver(true, recoveryResolverReason)
			p.noteOSResolverRead(ns)
			if len(ns) == 0 {
				mainLog.Load().Warn().Msg("No nameservers found for OS resolver during network-change recovery; using existing values")
			} else {
				journal(mainLog.Load().Info()).Msgf("Reinitialized OS resolver with nameservers: %v", ns)
			}
		}
	} else {
		var systemNameservers []string
		if dnsIntercept {
			// Intercept was requested but no interceptor was active when recovery
			// began. Rediscover on every recovery reason before retrying setDNS;
			// passing nil could make a successful retry install a loopback target
			// on a healthy DHCP network.
			systemNameservers = systemNameserversForInterceptRetry()
		} else if reason == RecoveryReasonNetworkChange {
			ns := initializeOsResolver(true, recoveryResolverReason)
			p.noteOSResolverRead(ns)
			if len(ns) == 0 {
				mainLog.Load().Warn().Msg("No nameservers found for OS resolver during network-change recovery; using existing values")
			} else {
				journal(mainLog.Load().Info()).Msgf("Reinitialized OS resolver with nameservers: %v", ns)
			}
		}

		// Apply our DNS settings back. The snapshot that follows the end event
		// reports the interfaces.
		if p.ownsDeviceDNS() {
			recoverySetDNSFn(p, systemNameservers)
		}
	}

	if !p.completeRecovery(gen) {
		mainLog.Load().Debug().Msgf("Recovery generation %d was superseded during completion; preserving successor state", gen)
		return
	}
	*outcome = recoveryOutcomeCompleted
	if interceptRecovery {
		journal(mainLog.Load().Info()).Msg("DNS intercept recovery complete: disabling DHCP bypass, resuming normal flow")
		// The bypass sent every name to the network's DNS; from now on the
		// configured upstreams answer them again.
		p.dnsRoutingChanged(dnsRoutingRecoveryCompleted)
	}
}

// refreshOSResolverAfterRecoverySkip repairs stale OS resolver discovery without
// enabling bypass, changing host DNS, or clearing the monitor's failure state.
// Only a successful query establishes that the OS resolver recovered.
func (p *prog) refreshOSResolverAfterRecoverySkip(healthy string) {
	if !p.osRecoveryRefreshMu.TryLock() {
		return
	}
	defer p.osRecoveryRefreshMu.Unlock()

	now := networkEventsNowFn()
	if p.osRecoverySkipLogAt.IsZero() || healthy != p.osRecoverySkipUpstream || now.Sub(p.osRecoverySkipLogAt) >= 5*time.Minute {
		journal(mainLog.Load().Info()).Str("recovery_reason", recoveryReasonName(RecoveryReasonOSFailure)).
			Str("healthy_upstream", journalUpstreamName(healthy)).
			Msg("Recovery skipped: configured upstream is not marked down")
		p.osRecoverySkipLogAt = now
		p.osRecoverySkipUpstream = healthy
	}
	// Failed policy queries can arrive concurrently and at high volume. Retry
	// discovery on later traffic, but never run overlapping or per-query reads.
	if !p.osRecoveryRefreshAt.IsZero() && now.Sub(p.osRecoveryRefreshAt) < upstreamDownDelay {
		return
	}
	p.osRecoveryRefreshAt = now
	initializeOsResolverWithSystemNameserversFn(true, recoveryResolverReason)
}

// osResolverRecoveryRefreshIntervals are the gaps between the re-reads of the
// system nameservers while a network-change recovery waits for an upstream.
// They start short, because a new network's resolvers usually appear within a
// few seconds of the reset, and the last one repeats: the wait has no timeout,
// and on macOS each read runs scutil, ipconfig and networksetup.
var osResolverRecoveryRefreshIntervals = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 30 * time.Second}

// refreshOSResolverWhileRecovering re-reads the system nameservers, at
// osResolverRecoveryRefreshIntervals, until ctx ends or the returned stop
// function is called, which also waits for the refresher to exit.
//
// A network-change recovery removes ctrld's DNS settings to expose the new
// network's resolvers, but a network can publish them later than that, as with
// IPv6 RDNSS. Reading once would leave the OS-resolver fallback on the previous
// network's servers until the upstream recovers, and on an IPv6-only network
// the upstream can only recover through that fallback (#628). Reads that find
// no nameservers keep the current ones.
func (p *prog) refreshOSResolverWhileRecovering(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			interval := osResolverRecoveryRefreshIntervals[min(i, len(osResolverRecoveryRefreshIntervals)-1)]
			if !sleepWithContext(ctx, interval) {
				return
			}
			ns := initializeOsResolver(true, recoveryResolverReason)
			p.noteOSResolverRead(ns)
			if len(ns) > 0 {
				mainLog.Load().Debug().Msgf("Network-change recovery: OS resolver nameservers: %v", ns)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// waitForUpstreamRecoveryFn is the seam of the upstream probe. A test drives
// the whole recovery flow without a query to a real upstream.
var waitForUpstreamRecoveryFn = (*prog).waitForUpstreamRecovery

var queryRecoveryFn = (*prog).handleRecovery

// waitForUpstreamRecovery checks the provided upstreams concurrently until one recovers.
// It returns the name of the recovered upstream or an error if the check times out.
func (p *prog) waitForUpstreamRecovery(ctx context.Context, upstreams map[string]*ctrld.UpstreamConfig, diagnostic *recoveryDiagnostic) (string, error) {
	recoveryCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	recoveredCh := make(chan string, 1)
	var wg sync.WaitGroup

	mainLog.Load().Debug().Msgf("Starting upstream recovery check for %d upstreams", len(upstreams))
	defer func() {
		cancel()
		wg.Wait()
	}()

	for name, uc := range upstreams {
		wg.Add(1)
		go func(name string, uc *ctrld.UpstreamConfig) {
			defer wg.Done()
			mainLog.Load().Debug().Msgf("Starting recovery check loop for upstream: %s", name)
			attempts := 0
			unreachableStreak := 0
			var failures upstreamFailureLog
			for {
				select {
				case <-recoveryCtx.Done():
					mainLog.Load().Debug().Msgf("Context canceled for upstream %s", name)
					return
				default:
					attempts++
					// The owning recovery resets the monitor after this probe succeeds.
					err := p.checkUpstreamOnce(name, uc, &failures)
					if err == nil || errors.Is(err, errOsHealthcheckSuppressed) {
						mainLog.Load().Debug().Msgf("Upstream %s recovered successfully", name)
						select {
						case recoveredCh <- name:
							mainLog.Load().Debug().Msgf("Sent recovery notification for upstream %s", name)
							cancel()
						default:
							mainLog.Load().Debug().Msg("Recovery channel full, another upstream already recovered")
						}
						return
					}
					diagnostic.failure(err)
					// Back off the retry cadence for an unroutable endpoint so a
					// host with IPv6 up but no route to the IPv6 DoH endpoint does
					// not re-bootstrap/re-check every checkUpstreamBackoffSleep and
					// spam the log. The backoff is bounded (checkUpstreamUnreachableBackoffMax)
					// so the endpoint is still re-probed and recovers when the route
					// returns; any other failure resets to the base cadence.
					sleep := checkUpstreamBackoffSleep
					if ctrldnet.IsUnreachable(err) {
						unreachableStreak++
						sleep = unreachableRecoveryBackoff(unreachableStreak)
						mainLog.Load().Debug().Msgf("Upstream %s unreachable (streak %d), backing off %s before retry", name, unreachableStreak, sleep)
					} else {
						unreachableStreak = 0
						mainLog.Load().Debug().Msgf("Upstream %s check failed, sleeping before retry", name)
					}
					if !sleepWithContext(recoveryCtx, sleep) {
						return
					}

					// if this is the upstreamOS and it's the 3rd attempt (or multiple of 3),
					// we should try to reinit the OS resolver to ensure we can recover
					if name == upstreamOS && attempts%3 == 0 {
						mainLog.Load().Debug().Msgf("UpstreamOS check failed on attempt %d, reinitializing OS resolver", attempts)
						ns := ctrld.InitializeOsResolverWithReason(true, recoveryResolverReason)
						if len(ns) == 0 {
							mainLog.Load().Warn().Msg("No nameservers found for OS resolver; using existing values")
						} else {
							journal(mainLog.Load().Info()).Msgf("Reinitialized OS resolver with nameservers: %v", ns)
						}
					}
				}
			}
		}(name, uc)
	}

	var recovered string
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}
	select {
	case recovered = <-recoveredCh:
		if err := ctx.Err(); err != nil {
			return "", err
		}
	case <-ctx.Done():
		return "", ctx.Err()
	}
	return recovered, nil
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// buildRecoveryUpstreams constructs the map of upstream configurations to test.
// OS failures use configured non-OS upstreams for both admission and recovery,
// excluding generated Internal Domain resolvers. OS-only configurations retain
// the OS recovery path. Other recovery reasons retain their configured pool.
func (p *prog) buildRecoveryUpstreams(reason RecoveryReason) map[string]*ctrld.UpstreamConfig {
	configs := p.upstreamConfigs()
	upstreams := make(map[string]*ctrld.UpstreamConfig)
	switch reason {
	case RecoveryReasonOSFailure:
		for k, uc := range configs {
			name := upstreamPrefix + k
			if uc != nil && uc.Type != ctrld.ResolverTypeOS && !isGeneratedInternalDomainUpstream(uc) {
				upstreams[name] = uc
			}
		}
		if len(upstreams) == 0 {
			upstreams[upstreamOS] = osUpstreamConfig
		}
	case RecoveryReasonNetworkChange, RecoveryReasonRegularFailure:
		// Use all configured upstreams except any OS type.
		for k, uc := range configs {
			if uc != nil && uc.Type != ctrld.ResolverTypeOS {
				upstreams[upstreamPrefix+k] = uc
			}
		}
		// An OS-only configuration still needs a recovery worker. Do not add
		// OS to mixed pools: their existing recovery boundaries stay intact.
		if len(upstreams) == 0 {
			upstreams[upstreamOS] = osUpstreamConfig
		}
	}
	return upstreams
}

// ValidateDefaultLocalIPsFromDelta checks if the default local IPv4 and IPv6 stored
// are still present in the new network state (provided by delta.New).
// If a stored default IP is no longer active, it resets that default (sets it to nil)
// so that it won't be used in subsequent custom dialer contexts.
// Deprecated: retained for callers of the existing exported cli API.
// The network monitor uses transition-aware validation instead.
func ValidateDefaultLocalIPsFromDelta(newState *netmon.State) {
	validateDefaultLocalIPsFromDelta(newState, 0)
}

// isAdOSResolverLookup reports whether a rule-matched query is for the machine's
// Active Directory domain and goes to the OS resolver alone. Such a query is a
// LAN lookup; osResolver must not race it against Control D's public resolver.
func (p *prog) isAdOSResolverLookup(upstreams []string, msg *dns.Msg) bool {
	return len(upstreams) == 1 && upstreams[0] == upstreamOS && p.isAdDomainLookup(msg)
}

// isAdDomainLookup reports whether msg asks for a name under the machine's
// Active Directory domain. A public answer for such a name is never correct.
func (p *prog) isAdDomainLookup(msg *dns.Msg) bool {
	return len(msg.Question) > 0 && p.isAdDomainQuery(msg)
}

type udpSizeResponseWriter struct {
	dns.ResponseWriter
	request *dns.Msg
}

// WriteMsg writes the client reply of answer (see clientReply), truncated to
// the UDP size of the request when the client uses UDP.
func (w udpSizeResponseWriter) WriteMsg(answer *dns.Msg) error {
	answer = clientReply(w.request, answer)
	if _, ok := w.RemoteAddr().(*net.UDPAddr); !ok {
		return w.ResponseWriter.WriteMsg(answer)
	}

	size := dns.MinMsgSize // 512 without EDNS
	if opt := w.request.IsEdns0(); opt != nil {
		size = int(opt.UDPSize())
		if size < dns.MinMsgSize {
			size = dns.MinMsgSize
		}
	}

	// Never mutate the original upstream or cached message.
	reply := answer.Copy()
	reply.Truncate(size)
	// Truncate clears Compress when the uncompressed reply fits within size.
	// Keep compression if the answer asked for it, as before Truncate was used.
	reply.Compress = reply.Compress || answer.Compress

	return w.ResponseWriter.WriteMsg(reply)
}
