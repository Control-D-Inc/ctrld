package ctrld

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/rs/zerolog"
)

func Test_osResolver_Resolve(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		defer cancel()
		resolver := newResolverWithNameserver([]string{"127.0.0.127:5353"})
		m := new(dns.Msg)
		m.SetQuestion("controld.com.", dns.TypeA)
		m.RecursionDesired = true
		_, _ = resolver.Resolve(context.Background(), m)
	}()

	select {
	case <-time.After(10 * time.Second):
		t.Error("os resolver hangs")
	case <-ctx.Done():
	}
}

func Test_osResolver_ResolveLanHostname(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reqId := "req-id"
	ctx = context.WithValue(ctx, ReqIdCtxKey{}, reqId)
	ctx = LanQueryCtx(ctx)

	go func(ctx context.Context) {
		defer cancel()
		id, ok := ctx.Value(ReqIdCtxKey{}).(string)
		if !ok || id != reqId {
			t.Error("missing request id")
			return
		}
		lan, ok := ctx.Value(LanQueryCtxKey{}).(bool)
		if !ok || !lan {
			t.Error("not a LAN query")
			return
		}
		resolver := newResolverWithNameserver([]string{"76.76.2.0:53"})
		m := new(dns.Msg)
		m.SetQuestion("controld.com.", dns.TypeA)
		m.RecursionDesired = true
		_, err := resolver.Resolve(ctx, m)
		if err == nil {
			t.Error("os resolver succeeded unexpectedly")
			return
		}
	}(ctx)

	select {
	case <-time.After(10 * time.Second):
		t.Error("os resolver hangs")
	case <-ctx.Done():
	}
}

func Test_customDNSExchangeWith_RetriesUnboundOnUnreachableSource(t *testing.T) {
	tests := []struct {
		name    string
		boundIP net.IP
		server  string
		errno   syscall.Errno
	}{
		{"ipv4 network unreachable", net.ParseIP("192.0.2.10"), "192.0.2.53:53", syscall.ENETUNREACH},
		{"ipv4 host unreachable", net.ParseIP("192.0.2.10"), "192.0.2.53:53", syscall.EHOSTUNREACH},
		{"ipv6 network unreachable", net.ParseIP("2001:db8::10"), "[2001:db8::53]:53", syscall.ENETUNREACH},
		{"ipv6 host unreachable", net.ParseIP("2001:db8::10"), "[2001:db8::53]:53", syscall.EHOSTUNREACH},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := new(dns.Msg)
			msg.SetQuestion("internal.example.", dns.TypeA)
			var localIPs []net.IP
			var servers []string
			exchange := func(_ context.Context, msg *dns.Msg, server string, localIP net.IP) (*dns.Msg, time.Duration, error) {
				localIPs = append(localIPs, append(net.IP(nil), localIP...))
				servers = append(servers, server)
				if localIP != nil {
					return nil, 0, &net.OpError{Op: "write", Net: "udp", Err: &os.SyscallError{Syscall: "write", Err: tt.errno}}
				}
				answer := new(dns.Msg)
				answer.SetReply(msg)
				return answer, time.Millisecond, nil
			}

			answer, _, _, err := customDNSExchangeWith(context.Background(), msg, tt.server, tt.boundIP, true, nil, exchange)
			if err != nil {
				t.Fatal(err)
			}
			if answer == nil {
				t.Fatal("expected answer from route-selected retry")
			}
			if len(localIPs) != 2 {
				t.Fatalf("exchange calls: got %d, want 2", len(localIPs))
			}
			if !localIPs[0].Equal(tt.boundIP) {
				t.Fatalf("first source: got %v, want %v", localIPs[0], tt.boundIP)
			}
			if localIPs[1] != nil {
				t.Fatalf("retry source: got %v, want route-selected nil", localIPs[1])
			}
			if len(servers) != 2 || servers[0] != tt.server || servers[1] != tt.server {
				t.Fatalf("exchange servers: got %v, want two attempts to %s", servers, tt.server)
			}
		})
	}
}

func Test_customDNSExchangeWith_PreservesReachableBoundSource(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	boundIP := net.ParseIP("192.0.2.10")
	calls := 0
	exchange := func(_ context.Context, msg *dns.Msg, _ string, localIP net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		if !localIP.Equal(boundIP) {
			t.Fatalf("source: got %v, want %v", localIP, boundIP)
		}
		answer := new(dns.Msg)
		answer.SetReply(msg)
		return answer, time.Millisecond, nil
	}

	answer, _, _, err := customDNSExchangeWith(context.Background(), msg, "192.0.2.53:53", boundIP, true, nil, exchange)
	if err != nil {
		t.Fatal(err)
	}
	if answer == nil {
		t.Fatal("expected answer from bound exchange")
	}
	if calls != 1 {
		t.Fatalf("exchange calls: got %d, want 1", calls)
	}
}

func Test_customDNSExchangeWith_DoesNotRetryOtherFailures(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	calls := 0
	exchange := func(_ context.Context, _ *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		return nil, 0, context.DeadlineExceeded
	}

	_, _, _, err := customDNSExchangeWith(context.Background(), msg, "192.0.2.53:53", net.ParseIP("192.0.2.10"), true, nil, exchange)
	if err == nil {
		t.Fatal("expected exchange failure")
	}
	if calls != 1 {
		t.Fatalf("exchange calls: got %d, want 1", calls)
	}
}

func Test_customDNSExchangeWith_DoesNotRetryWithoutBoundSource(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	calls := 0
	exchange := func(_ context.Context, _ *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		return nil, 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EHOSTUNREACH}
	}

	_, _, _, err := customDNSExchangeWith(context.Background(), msg, "192.0.2.53:53", nil, true, nil, exchange)
	if err == nil {
		t.Fatal("expected exchange failure")
	}
	if calls != 1 {
		t.Fatalf("exchange calls: got %d, want 1", calls)
	}
}

func Test_customDNSExchangeWith_DoesNotRetryCanceledContext(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	exchange := func(_ context.Context, _ *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		return nil, 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EHOSTUNREACH}
	}

	_, _, _, err := customDNSExchangeWith(ctx, msg, "192.0.2.53:53", net.ParseIP("192.0.2.10"), true, nil, exchange)
	if err == nil {
		t.Fatal("expected exchange failure")
	}
	if calls != 1 {
		t.Fatalf("exchange calls: got %d, want 1", calls)
	}
}

func Test_customDNSExchangeWith_ReturnsUnboundRetryFailure(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	retryErr := errors.New("route-selected exchange failed")
	calls := 0
	exchange := func(_ context.Context, _ *dns.Msg, _ string, localIP net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		if localIP != nil {
			return nil, 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EHOSTUNREACH}
		}
		return nil, 0, retryErr
	}

	_, _, _, err := customDNSExchangeWith(context.Background(), msg, "192.0.2.53:53", net.ParseIP("192.0.2.10"), true, nil, exchange)
	if !errors.Is(err, retryErr) {
		t.Fatalf("exchange error: got %v, want retry error %v", err, retryErr)
	}
	if calls != 2 {
		t.Fatalf("exchange calls: got %d, want 2", calls)
	}
}

func Test_customDNSExchangeWith_DoesNotRetryReadSideUnreachable(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	calls := 0
	exchange := func(_ context.Context, _ *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		return nil, 0, &net.OpError{Op: "read", Net: "udp", Err: syscall.EHOSTUNREACH}
	}

	_, _, _, err := customDNSExchangeWith(context.Background(), msg, "192.0.2.53:53", net.ParseIP("192.0.2.10"), true, nil, exchange)
	if err == nil {
		t.Fatal("expected exchange failure")
	}
	if calls != 1 {
		t.Fatalf("exchange calls: got %d, want 1", calls)
	}
}

func Test_osResolver_ResolveUsesRouteSelectedFallbackForLANServer(t *testing.T) {
	const server = "10.0.0.53:53"
	boundIP := net.ParseIP("192.0.2.10")
	resolver := newResolverWithNameserver([]string{server})
	resolver.localIP = func(string) net.IP { return boundIP }

	var localIPs []net.IP
	var servers []string
	resolver.exchangeDNS = func(_ context.Context, msg *dns.Msg, gotServer string, localIP net.IP) (*dns.Msg, time.Duration, error) {
		servers = append(servers, gotServer)
		localIPs = append(localIPs, append(net.IP(nil), localIP...))
		if localIP != nil {
			return nil, 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EHOSTUNREACH}
		}
		answer := new(dns.Msg)
		answer.SetReply(msg)
		return answer, time.Millisecond, nil
	}

	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	answer, err := resolver.Resolve(context.Background(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if answer == nil {
		t.Fatal("expected answer from route-selected retry")
	}
	if len(localIPs) != 2 || !localIPs[0].Equal(boundIP) || localIPs[1] != nil {
		t.Fatalf("exchange sources: got %v, want [%v <nil>]", localIPs, boundIP)
	}
	if len(servers) != 2 || servers[0] != server || servers[1] != server {
		t.Fatalf("exchange servers: got %v, want two attempts to %s", servers, server)
	}
}

// A VPN-pushed public DNS address is categorized as public by IP, but it is
// still a system-selected resolver and must get the same route-compatible retry.
func Test_osResolver_ResolveUsesRouteSelectedFallbackForPublicVPNServer(t *testing.T) {
	const server = "192.0.2.53:53"
	boundIP := net.ParseIP("198.51.100.10")
	resolver := newResolverWithNameserver([]string{server})
	resolver.localIP = func(string) net.IP { return boundIP }

	var localIPs []net.IP
	resolver.exchangeDNS = func(_ context.Context, msg *dns.Msg, _ string, localIP net.IP) (*dns.Msg, time.Duration, error) {
		localIPs = append(localIPs, append(net.IP(nil), localIP...))
		if localIP != nil {
			return nil, 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EHOSTUNREACH}
		}
		answer := new(dns.Msg)
		answer.SetReply(msg)
		return answer, time.Millisecond, nil
	}

	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	answer, err := resolver.Resolve(context.Background(), msg)
	if err != nil {
		t.Fatal(err)
	}
	if answer == nil {
		t.Fatal("expected answer from route-selected retry")
	}
	if len(localIPs) != 2 || !localIPs[0].Equal(boundIP) || localIPs[1] != nil {
		t.Fatalf("exchange sources: got %v, want [%v <nil>]", localIPs, boundIP)
	}
}

func Test_osResolver_ResolveDoesNotRetrySyntheticControlDFallbackUnbound(t *testing.T) {
	resolver := newResolverWithNameserver([]string{controldPublicDnsWithPort})
	resolver.localIP = func(string) net.IP { return net.ParseIP("198.51.100.10") }
	calls := 0
	resolver.exchangeDNS = func(_ context.Context, _ *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		return nil, 0, &net.OpError{Op: "write", Net: "udp", Err: syscall.EHOSTUNREACH}
	}

	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	_, err := resolver.Resolve(context.Background(), msg)
	if err == nil {
		t.Fatal("expected exchange failure")
	}
	if calls != 1 {
		t.Fatalf("exchange calls: got %d, want one bound synthetic fallback attempt", calls)
	}
}

func readTimeoutErr() error {
	return &net.OpError{Op: "read", Net: "udp", Err: os.ErrDeadlineExceeded}
}

// The no-reply shape must match what a real bound exchange returns when the
// server never answers, not only the fake error used below.
func Test_readTimedOut_MatchesRealExchangeTimeout(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, _, err = exchangeDNS(ctx, msg, pc.LocalAddr().String(), net.ParseIP("127.0.0.1"))
	if !readTimedOut(err) {
		t.Fatalf("readTimedOut(%v) = false, want true", err)
	}
	if preSendUnreachable(err) {
		t.Fatalf("preSendUnreachable(%v) = true, want false", err)
	}
}

func Test_customDNSExchangeWith_RetriesRouteSelectedOnNoReply(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	boundIP := net.ParseIP("192.168.77.142")
	var localIPs []net.IP
	exchange := func(_ context.Context, msg *dns.Msg, _ string, localIP net.IP) (*dns.Msg, time.Duration, error) {
		localIPs = append(localIPs, append(net.IP(nil), localIP...))
		if localIP != nil {
			return nil, 0, readTimeoutErr()
		}
		answer := new(dns.Msg)
		answer.SetReply(msg)
		return answer, time.Millisecond, nil
	}
	routeSource := func(string) net.IP { return net.ParseIP("100.64.0.153") }

	answer, _, reason, err := customDNSExchangeWith(context.Background(), msg, "100.64.0.1:53", boundIP, true, routeSource, exchange)
	if err != nil {
		t.Fatal(err)
	}
	if answer == nil {
		t.Fatal("expected answer from route-selected retry")
	}
	if reason != routeSelectedReasonNoReply {
		t.Fatalf("reason: got %q, want %q", reason, routeSelectedReasonNoReply)
	}
	if len(localIPs) != 2 || !localIPs[0].Equal(boundIP) || localIPs[1] != nil {
		t.Fatalf("exchange sources: got %v, want [%v <nil>]", localIPs, boundIP)
	}
}

// When the route to the server already uses the stored source, an unbound
// retry would leave on the same path, so the no-reply case is final.
func Test_customDNSExchangeWith_NoReplyNotRetriedWhenRouteUsesSameSource(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	boundIP := net.ParseIP("192.168.77.142")
	for _, tt := range []struct {
		name   string
		routed net.IP
	}{
		{"same source", net.ParseIP("192.168.77.142")},
		{"no route", nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			exchange := func(_ context.Context, _ *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
				calls++
				return nil, 0, readTimeoutErr()
			}
			_, _, reason, err := customDNSExchangeWith(context.Background(), msg, "192.168.77.1:53", boundIP, true, func(string) net.IP { return tt.routed }, exchange)
			if err == nil {
				t.Fatal("expected exchange failure")
			}
			if calls != 1 || reason != "" {
				t.Fatalf("calls=%d reason=%q, want one bound attempt and no retry", calls, reason)
			}
		})
	}
}

// fakeSplitTunnel models a full-tunnel VPN: the tunnel-only server answers
// only route-selected (tunnel source) sends, while the LAN server answers any
// source with NXDOMAIN.
type fakeSplitTunnel struct {
	mu      sync.Mutex
	tunnel  string
	lan     string
	sources map[string][]net.IP
}

func (f *fakeSplitTunnel) exchange(_ context.Context, msg *dns.Msg, server string, localIP net.IP) (*dns.Msg, time.Duration, error) {
	f.mu.Lock()
	f.sources[server] = append(f.sources[server], append(net.IP(nil), localIP...))
	f.mu.Unlock()
	answer := new(dns.Msg)
	answer.SetReply(msg)
	switch server {
	case f.tunnel:
		if localIP != nil {
			return nil, 0, readTimeoutErr()
		}
		answer.Answer = append(answer.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("100.64.0.153"),
		})
	case f.lan:
		answer.Rcode = dns.RcodeNameError
	}
	return answer, time.Millisecond, nil
}

func (f *fakeSplitTunnel) sourcesFor(server string) []net.IP {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]net.IP(nil), f.sources[server]...)
}

// ctrld#653: the stored physical source gets no reply from a tunnel-only
// resolver. The answer must come from the route-selected attempt, not the
// LAN server's NXDOMAIN; later queries go route-selected directly until the
// stored source changes.
func Test_osResolver_ResolveRetriesRouteSelectedOnNoReply(t *testing.T) {
	const tunnelServer = "100.64.0.1:53"
	const lanServer = "192.168.77.1:53"
	f := &fakeSplitTunnel{tunnel: tunnelServer, lan: lanServer, sources: map[string][]net.IP{}}
	resolver := newResolverWithNameserver([]string{tunnelServer, lanServer})
	stored := net.ParseIP("192.168.77.142")
	var storedMu sync.Mutex
	resolver.localIP = func(string) net.IP {
		storedMu.Lock()
		defer storedMu.Unlock()
		return stored
	}
	resolver.routeSource = func(server string) net.IP {
		if server == tunnelServer {
			return net.ParseIP("100.64.0.153")
		}
		return net.ParseIP("192.168.77.142")
	}
	resolver.exchangeDNS = f.exchange

	query := func(name string) *dns.Msg {
		t.Helper()
		msg := new(dns.Msg)
		msg.SetQuestion(name, dns.TypeA)
		answer, err := resolver.resolve(context.Background(), msg)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}

	answer := query("probe.split.lab.")
	if answer.Rcode != dns.RcodeSuccess || len(answer.Answer) != 1 {
		t.Fatalf("first answer: rcode %s, %d records; want the tunnel server's answer", dns.RcodeToString[answer.Rcode], len(answer.Answer))
	}
	got := f.sourcesFor(tunnelServer)
	if len(got) != 2 || !got[0].Equal(stored) || got[1] != nil {
		t.Fatalf("tunnel server sources after first query: got %v, want [%v <nil>]", got, stored)
	}

	answer = query("second.split.lab.")
	if answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("second answer rcode: %s", dns.RcodeToString[answer.Rcode])
	}
	got = f.sourcesFor(tunnelServer)
	if len(got) != 3 || got[2] != nil {
		t.Fatalf("tunnel server sources after second query: got %v, want one more route-selected send and no bound send", got)
	}
	// The LAN server keeps its bound source.
	for _, ip := range f.sourcesFor(lanServer) {
		if !ip.Equal(net.ParseIP("192.168.77.142")) {
			t.Fatalf("LAN server source: got %v, want bound source", ip)
		}
	}

	// A new stored source is tried bound again.
	storedMu.Lock()
	stored = net.ParseIP("172.20.10.2")
	storedMu.Unlock()
	query("third.split.lab.")
	got = f.sourcesFor(tunnelServer)
	if len(got) != 5 || !got[3].Equal(net.ParseIP("172.20.10.2")) || got[4] != nil {
		t.Fatalf("tunnel server sources after source change: got %v, want bound 172.20.10.2 then route-selected", got)
	}
}

// When the route-selected path stops answering too (for example the VPN
// went down), the next query tries the stored source first again.
func Test_osResolver_RouteSelectedFailureRestoresBoundSource(t *testing.T) {
	const server = "100.64.0.1:53"
	stored := net.ParseIP("192.168.77.142")
	resolver := newResolverWithNameserver([]string{server})
	resolver.localIP = func(string) net.IP { return stored }
	resolver.routeSource = func(string) net.IP { return net.ParseIP("100.64.0.153") }
	resolver.unboundSources.Store(server, stored.String())
	var localIPs []net.IP
	resolver.exchangeDNS = func(_ context.Context, _ *dns.Msg, _ string, localIP net.IP) (*dns.Msg, time.Duration, error) {
		localIPs = append(localIPs, append(net.IP(nil), localIP...))
		return nil, 0, readTimeoutErr()
	}
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	if _, err := resolver.resolve(context.Background(), msg); err == nil {
		t.Fatal("expected failure")
	}
	if len(localIPs) != 1 || localIPs[0] != nil {
		t.Fatalf("sources: got %v, want one route-selected send", localIPs)
	}
	if _, ok := resolver.unboundSources.Load(server); ok {
		t.Fatal("route-selected preference kept after the route-selected send failed")
	}
}

// #671: the OS resolver reaches a VPN DNS server (a domain controller on a
// domain-joined machine) from the VPN adapter's address. A no-reply is not
// retried from the route-selected source, which behind an IPsec tunnel only
// answers REFUSED; a send that cannot leave from the adapter address is.
func Test_osResolver_VPNAdapterSource(t *testing.T) {
	const server = "172.16.0.200:53"
	tunnel := net.ParseIP("10.99.101.11")
	cannotSend := &net.OpError{Op: "write", Net: "udp", Err: &os.SyscallError{Syscall: "write", Err: syscall.ENETUNREACH}}
	tests := []struct {
		name      string
		boundErr  error
		wantSends []net.IP
	}{
		{"answered", nil, []net.IP{tunnel}},
		{"no reply is final", readTimeoutErr(), []net.IP{tunnel}},
		{"cannot send retries route-selected", cannotSend, []net.IP{tunnel, nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolver := newResolverWithNameserver([]string{server})
			resolver.vpnSource = func(string) (net.IP, string) { return tunnel, "Ethernet 3" }
			resolver.localIP = func(string) net.IP { return net.ParseIP("192.168.3.171") }
			resolver.routeSource = func(string) net.IP { return net.ParseIP("192.168.3.171") }
			var sends []net.IP
			resolver.exchangeDNS = func(_ context.Context, msg *dns.Msg, _ string, localIP net.IP) (*dns.Msg, time.Duration, error) {
				sends = append(sends, append(net.IP(nil), localIP...))
				if localIP != nil && tt.boundErr != nil {
					return nil, 0, tt.boundErr
				}
				answer := new(dns.Msg)
				answer.SetRcode(msg, dns.RcodeRefused)
				if localIP != nil {
					answer.SetRcode(msg, dns.RcodeSuccess)
				}
				return answer, time.Millisecond, nil
			}
			msg := new(dns.Msg)
			msg.SetQuestion("dc.corp.example.", dns.TypeA)
			_, _ = resolver.resolve(context.Background(), msg)
			if len(sends) != len(tt.wantSends) {
				t.Fatalf("sends: got %v, want %v", sends, tt.wantSends)
			}
			for i := range sends {
				if (sends[i] == nil) != (tt.wantSends[i] == nil) || !sends[i].Equal(tt.wantSends[i]) {
					t.Fatalf("sends: got %v, want %v", sends, tt.wantSends)
				}
			}
			if _, ok := resolver.unboundSources.Load(server); ok {
				t.Fatal("VPN adapter sends must not use the stored-source preference")
			}
		})
	}
}

// ctrld's synthetic public fallback keeps its bound source on no reply too.
func Test_osResolver_NoReplyDoesNotRetrySyntheticControlDFallback(t *testing.T) {
	resolver := newResolverWithNameserver([]string{controldPublicDnsWithPort})
	resolver.localIP = func(string) net.IP { return net.ParseIP("198.51.100.10") }
	resolver.routeSource = func(string) net.IP { return net.ParseIP("100.64.0.153") }
	calls := 0
	resolver.exchangeDNS = func(_ context.Context, _ *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		return nil, 0, readTimeoutErr()
	}
	msg := new(dns.Msg)
	msg.SetQuestion("internal.example.", dns.TypeA)
	if _, err := resolver.resolve(context.Background(), msg); err == nil {
		t.Fatal("expected exchange failure")
	}
	if calls != 1 {
		t.Fatalf("exchange calls: got %d, want one bound synthetic fallback attempt", calls)
	}
}

func Test_osResolver_ResolveWithNonSuccessAnswer(t *testing.T) {
	// Set up a LAN nameserver that returns a success response.
	lanPC, err := net.ListenPacket("udp", "127.0.0.1:0") // 127.0.0.1 is considered LAN (loopback)
	if err != nil {
		t.Fatalf("failed to listen on LAN address: %v", err)
	}
	lanServer, lanAddr, err := runLocalPacketConnTestServer(t, lanPC, successHandler())
	if err != nil {
		t.Fatalf("failed to run LAN test server: %v", err)
	}
	defer lanServer.Shutdown()

	// Set up two public nameservers that return non-success responses.
	publicHandlers := []dns.Handler{
		nonSuccessHandlerWithRcode(dns.RcodeRefused),
		nonSuccessHandlerWithRcode(dns.RcodeNameError),
	}
	var publicNS []string
	var publicServers []*dns.Server
	for _, handler := range publicHandlers {
		pc, err := net.ListenPacket("udp", ":0")
		if err != nil {
			t.Fatalf("failed to listen on public address: %v", err)
		}
		s, addr, err := runLocalPacketConnTestServer(t, pc, handler)
		if err != nil {
			t.Fatalf("failed to run public test server: %v", err)
		}
		publicNS = append(publicNS, addr)
		publicServers = append(publicServers, s)
	}
	defer func() {
		for _, s := range publicServers {
			s.Shutdown()
		}
	}()

	// We now create an osResolver which has both a LAN and public nameserver.
	nss := []string{lanAddr}
	nss = append(nss, publicNS...)
	resolver := newResolverWithNameserver(nss)

	msg := new(dns.Msg)
	msg.SetQuestion(".", dns.TypeNS)
	answer, err := resolver.Resolve(context.Background(), msg)
	if err != nil {
		t.Fatal(err)
	}

	// Since a LAN nameserver is available and returns a success answer, we expect RcodeSuccess.
	if answer.Rcode != dns.RcodeSuccess {
		t.Errorf("expected a success answer from LAN nameserver (RcodeSuccess) but got: %s", dns.RcodeToString[answer.Rcode])
	}
}

func TestOSResolverNameserverSetsKeepsSyntheticFallbackOutOfSystemDiscovery(t *testing.T) {
	system := []string{"fe80::1"}
	effective, discovered, skip := osResolverNameserverSets(system, false)
	if skip {
		t.Fatal("non-empty discovery unexpectedly skipped resolver replacement")
	}

	if len(discovered) != 1 || discovered[0] != system[0] {
		t.Fatalf("discovered nameservers = %v, want raw system list %v", discovered, system)
	}
	if len(effective) != 2 || effective[0] != "[fe80::1]:53" || effective[1] != controldPublicDnsWithPort {
		t.Fatalf("effective nameservers = %v, want IPv6 system resolver plus synthetic fallback", effective)
	}
}

func TestOSResolverNameserverSetsHonorsEmptyGuard(t *testing.T) {
	effective, discovered, skip := osResolverNameserverSets(nil, true)
	if len(effective) != 0 || len(discovered) != 0 {
		t.Fatalf("guarded empty discovery returned effective=%v discovered=%v", effective, discovered)
	}
	if !skip {
		t.Fatal("guarded empty discovery did not return the skip decision")
	}
}

func Test_osResolver_InitializationRace(t *testing.T) {
	var wg sync.WaitGroup
	n := 10
	wg.Add(n)
	for range n {
		go func() {
			defer wg.Done()
			InitializeOsResolver(false)
		}()
	}
	wg.Wait()
}

func Test_osResolver_Singleflight(t *testing.T) {
	lanPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on LAN address: %v", err)
	}
	call := &atomic.Int64{}
	lanServer, lanAddr, err := runLocalPacketConnTestServer(t, lanPC, countHandler(call))
	if err != nil {
		t.Fatalf("failed to run LAN test server: %v", err)
	}
	defer lanServer.Shutdown()

	or := newResolverWithNameserver([]string{lanAddr})
	domain := "controld.com"
	n := 10
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			m := new(dns.Msg)
			m.SetQuestion(dns.Fqdn(domain), dns.TypeA)
			m.RecursionDesired = true
			_, err := or.Resolve(context.Background(), m)
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()

	// All above queries should only make 1 call to server.
	if call.Load() != 1 {
		t.Fatalf("expected 1 result from singleflight lookup, got %d", call)
	}
}

func Test_osResolver_HotCache(t *testing.T) {
	lanPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on LAN address: %v", err)
	}
	call := &atomic.Int64{}
	lanServer, lanAddr, err := runLocalPacketConnTestServer(t, lanPC, countHandler(call))
	if err != nil {
		t.Fatalf("failed to run LAN test server: %v", err)
	}
	defer lanServer.Shutdown()

	or := newResolverWithNameserver([]string{lanAddr})
	domain := "controld.com"
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	m.RecursionDesired = true

	// Make 2 repeated queries to server, should hit hot cache.
	for i := 0; i < 2; i++ {
		if _, err := or.Resolve(context.Background(), m.Copy()); err != nil {
			t.Fatal(err)
		}
	}
	if call.Load() != 1 {
		t.Fatalf("cache not hit, server was called: %d", call.Load())
	}

	timeoutChan := make(chan struct{})
	time.AfterFunc(5*time.Second, func() {
		close(timeoutChan)
	})

	for {
		select {
		case <-timeoutChan:
			t.Fatal("timed out waiting for cache cleaned")
		default:
			count := 0
			or.cache.Range(func(key, value interface{}) bool {
				count++
				return true
			})
			if count != 0 {
				t.Logf("hot cache is not empty: %d elements", count)
				continue
			}
		}
		break
	}

	if _, err := or.Resolve(context.Background(), m.Copy()); err != nil {
		t.Fatal(err)
	}
	if call.Load() != 2 {
		t.Fatal("cache hit unexpectedly")
	}
}

func Test_Edns0_CacheReply(t *testing.T) {
	lanPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on LAN address: %v", err)
	}
	call := &atomic.Int64{}
	lanServer, lanAddr, err := runLocalPacketConnTestServer(t, lanPC, countHandler(call))
	if err != nil {
		t.Fatalf("failed to run LAN test server: %v", err)
	}
	defer lanServer.Shutdown()

	or := newResolverWithNameserver([]string{lanAddr})
	domain := "controld.com"
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	m.RecursionDesired = true

	do := func() *dns.Msg {
		msg := m.Copy()
		msg.SetEdns0(4096, true)
		cookieOption := new(dns.EDNS0_COOKIE)
		cookieOption.Code = dns.EDNS0COOKIE
		cookieOption.Cookie = generateEdns0ClientCookie()
		msg.IsEdns0().Option = append(msg.IsEdns0().Option, cookieOption)

		answer, err := or.Resolve(context.Background(), msg)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
	answer1 := do()
	answer2 := do()
	// Ensure the cache was hit, so we can check that edns0 cookie must be modified.
	if call.Load() != 1 {
		t.Fatalf("cache not hit, server was called: %d", call.Load())
	}
	cookie1 := getEdns0Cookie(answer1.IsEdns0())
	cookie2 := getEdns0Cookie(answer2.IsEdns0())
	if cookie1 == nil || cookie2 == nil {
		t.Fatalf("unexpected nil cookie value (cookie1: %v, cookie2: %v)", cookie1, cookie2)
	}
	if cookie1.Cookie == cookie2.Cookie {
		t.Fatalf("edns0 cookie is not modified: %v", cookie1)
	}
}

// ecsAnswerHandler returns a distinct A record per EDNS Client Subnet, so a test can
// prove one subnet never receives another subnet's cached record. It counts upstream
// calls to confirm the hot cache/singleflight is partitioned by ECS rather than shared.
func ecsAnswerHandler(call *atomic.Int64) dns.HandlerFunc {
	return func(w dns.ResponseWriter, msg *dns.Msg) {
		call.Add(1)
		a := "203.0.113.1" // no/other subnet
		if opt := msg.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if e, ok := o.(*dns.EDNS0_SUBNET); ok {
					switch {
					case e.Address.Equal(net.ParseIP("2001:db8:1::")):
						a = "192.0.2.1"
					case e.Address.Equal(net.ParseIP("2001:db8:2::")):
						a = "198.51.100.1"
					}
				}
			}
		}
		m := new(dns.Msg)
		m.SetReply(msg)
		rr, _ := dns.NewRR(msg.Question[0].Name + " 300 IN A " + a)
		m.Answer = []dns.RR{rr}
		w.WriteMsg(m)
	}
}

// Test_osResolver_HotCache_ECSPartition is the real cache-path regression test for #564 on
// the osResolver hot cache / singleflight path: the upstream returns a different A record
// per subnet, and a client in subnet B must never be served subnet A's hot-cached record.
func Test_osResolver_HotCache_ECSPartition(t *testing.T) {
	lanPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen on LAN address: %v", err)
	}
	call := &atomic.Int64{}
	lanServer, lanAddr, err := runLocalPacketConnTestServer(t, lanPC, ecsAnswerHandler(call))
	if err != nil {
		t.Fatalf("failed to run LAN test server: %v", err)
	}
	defer lanServer.Shutdown()

	or := newResolverWithNameserver([]string{lanAddr})
	query := func(subnet string) string {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn("controld.com"), dns.TypeA)
		m.RecursionDesired = true
		m.SetEdns0(4096, true)
		m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        2,
			SourceNetmask: 64,
			Address:       net.ParseIP(subnet),
		})
		answer, err := or.Resolve(context.Background(), m)
		if err != nil {
			t.Fatal(err)
		}
		for _, rr := range answer.Answer {
			if a, ok := rr.(*dns.A); ok {
				return a.A.String()
			}
		}
		return ""
	}

	// Subnet A populates the hot cache; a repeat hits it (upstream called once).
	if got := query("2001:db8:1::"); got != "192.0.2.1" {
		t.Fatalf("subnet A: got %q, want 192.0.2.1", got)
	}
	if got := query("2001:db8:1::"); got != "192.0.2.1" {
		t.Fatalf("subnet A repeat: got %q, want 192.0.2.1", got)
	}
	if call.Load() != 1 {
		t.Fatalf("subnet A repeat did not hit the hot cache: %d upstream calls", call.Load())
	}

	// Subnet B must get ITS OWN record, not subnet A's hot-cached one, and this
	// requires a fresh upstream call (the cache is partitioned, not shared).
	if got := query("2001:db8:2::"); got != "198.51.100.1" {
		t.Fatalf("subnet B was served the wrong record %q (want 198.51.100.1); hot cache is not ECS-partitioned", got)
	}
	if call.Load() != 2 {
		t.Fatalf("subnet B unexpectedly served from subnet A's cache: %d upstream calls, want 2", call.Load())
	}
}

// https://github.com/Control-D-Inc/ctrld/issues/255
func Test_legacyResolverWithBigExtraSection(t *testing.T) {
	lanPC, err := net.ListenPacket("udp", "127.0.0.1:0") // 127.0.0.1 is considered LAN (loopback)
	if err != nil {
		t.Fatalf("failed to listen on LAN address: %v", err)
	}
	lanServer, lanAddr, err := runLocalPacketConnTestServer(t, lanPC, bigExtraSectionHandler())
	if err != nil {
		t.Fatalf("failed to run LAN test server: %v", err)
	}
	defer lanServer.Shutdown()

	uc := &UpstreamConfig{
		Name:     "Legacy",
		Type:     ResolverTypeLegacy,
		Endpoint: lanAddr,
	}
	uc.Init()
	r, err := NewResolver(uc)
	if err != nil {
		t.Fatal(err)
	}

	_, err = r.Resolve(context.Background(), uc.VerifyMsg())
	if err != nil {
		t.Fatal(err)
	}
}

func Test_upstreamTypeFromEndpoint(t *testing.T) {
	tests := []struct {
		name         string
		endpoint     string
		resolverType string
	}{
		{"doh", "https://freedns.controld.com/p2", ResolverTypeDOH},
		{"doq", "quic://p2.freedns.controld.com", ResolverTypeDOQ},
		{"dot", "p2.freedns.controld.com", ResolverTypeDOT},
		{"legacy", "8.8.8.8:53", ResolverTypeLegacy},
		{"legacy ipv6", "[2404:6800:4005:809::200e]:53", ResolverTypeLegacy},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if rt := ResolverTypeFromEndpoint(tc.endpoint); rt != tc.resolverType {
				t.Errorf("mismatch, want: %s, got: %s", tc.resolverType, rt)
			}
		})
	}
}

func runLocalPacketConnTestServer(t *testing.T, pc net.PacketConn, handler dns.Handler, opts ...func(*dns.Server)) (*dns.Server, string, error) {
	t.Helper()

	server := &dns.Server{
		PacketConn:   pc,
		ReadTimeout:  time.Hour,
		WriteTimeout: time.Hour,
		Handler:      handler,
	}

	waitLock := sync.Mutex{}
	waitLock.Lock()
	server.NotifyStartedFunc = waitLock.Unlock

	for _, opt := range opts {
		opt(server)
	}

	addr, closer := pc.LocalAddr().String(), pc
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			t.Error(err)
		}
		closer.Close()
	}()

	waitLock.Lock()
	return server, addr, nil
}

func successHandler() dns.HandlerFunc {
	return func(w dns.ResponseWriter, msg *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(msg, dns.RcodeSuccess)
		w.WriteMsg(m)
	}
}

func nonSuccessHandlerWithRcode(rcode int) dns.HandlerFunc {
	return func(w dns.ResponseWriter, msg *dns.Msg) {
		m := new(dns.Msg)
		m.SetRcode(msg, rcode)
		w.WriteMsg(m)
	}
}

func countHandler(call *atomic.Int64) dns.HandlerFunc {
	return func(w dns.ResponseWriter, msg *dns.Msg) {
		// Count the call before writing the reply. The client returns as soon
		// as it receives the response, so a caller that reads this counter right
		// after Resolve returns would race an increment done after WriteMsg and
		// could observe a stale zero.
		call.Add(1)
		m := new(dns.Msg)
		m.SetRcode(msg, dns.RcodeSuccess)
		if cookie := getEdns0Cookie(msg.IsEdns0()); cookie != nil {
			if m.IsEdns0() == nil {
				m.SetEdns0(4096, false)
			}
			cookieOption := new(dns.EDNS0_COOKIE)
			cookieOption.Code = dns.EDNS0COOKIE
			cookieOption.Cookie = generateEdns0ServerCookie(cookie.Cookie)
			m.IsEdns0().Option = append(m.IsEdns0().Option, cookieOption)
		}
		w.WriteMsg(m)
	}
}

func mustRR(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return r
}

func bigExtraSectionHandler() dns.HandlerFunc {
	return func(w dns.ResponseWriter, msg *dns.Msg) {
		m := &dns.Msg{
			Answer: []dns.RR{
				mustRR(".			7149	IN	NS	m.root-servers.net."),
				mustRR(".			7149	IN	NS	c.root-servers.net."),
				mustRR(".			7149	IN	NS	e.root-servers.net."),
				mustRR(".			7149	IN	NS	j.root-servers.net."),
				mustRR(".			7149	IN	NS	g.root-servers.net."),
				mustRR(".			7149	IN	NS	k.root-servers.net."),
				mustRR(".			7149	IN	NS	l.root-servers.net."),
				mustRR(".			7149	IN	NS	d.root-servers.net."),
				mustRR(".			7149	IN	NS	h.root-servers.net."),
				mustRR(".			7149	IN	NS	b.root-servers.net."),
				mustRR(".			7149	IN	NS	a.root-servers.net."),
				mustRR(".			7149	IN	NS	f.root-servers.net."),
				mustRR(".			7149	IN	NS	i.root-servers.net."),
			},
			Extra: []dns.RR{
				mustRR("m.root-servers.net.	656	IN	A	202.12.27.33"),
				mustRR("m.root-servers.net.	656	IN	AAAA	2001:dc3::35"),
				mustRR("c.root-servers.net.	656	IN	A	192.33.4.12"),
				mustRR("c.root-servers.net.	656	IN	AAAA	2001:500:2::c"),
				mustRR("e.root-servers.net.	656	IN	A	192.203.230.10"),
				mustRR("e.root-servers.net.	656	IN	AAAA	2001:500:a8::e"),
				mustRR("j.root-servers.net.	656	IN	A	192.58.128.30"),
				mustRR("j.root-servers.net.	656	IN	AAAA	2001:503:c27::2:30"),
				mustRR("g.root-servers.net.	656	IN	A	192.112.36.4"),
				mustRR("g.root-servers.net.	656	IN	AAAA	2001:500:12::d0d"),
				mustRR("k.root-servers.net.	656	IN	A	193.0.14.129"),
				mustRR("k.root-servers.net.	656	IN	AAAA	2001:7fd::1"),
				mustRR("l.root-servers.net.	656	IN	A	199.7.83.42"),
				mustRR("l.root-servers.net.	656	IN	AAAA	2001:500:9f::42"),
				mustRR("d.root-servers.net.	656	IN	A	199.7.91.13"),
				mustRR("d.root-servers.net.	656	IN	AAAA	2001:500:2d::d"),
				mustRR("h.root-servers.net.	656	IN	A	198.97.190.53"),
				mustRR("h.root-servers.net.	656	IN	AAAA	2001:500:1::53"),
				mustRR("b.root-servers.net.	656	IN	A	170.247.170.2"),
				mustRR("b.root-servers.net.	656	IN	AAAA	2801:1b8:10::b"),
				mustRR("a.root-servers.net.	656	IN	A	198.41.0.4"),
				mustRR("a.root-servers.net.	656	IN	AAAA	2001:503:ba3e::2:30"),
				mustRR("f.root-servers.net.	656	IN	A	192.5.5.241"),
				mustRR("f.root-servers.net.	656	IN	AAAA	2001:500:2f::f"),
				mustRR("i.root-servers.net.	656	IN	A	192.36.148.17"),
				mustRR("i.root-servers.net.	656	IN	AAAA	2001:7fe::53"),
			},
		}

		m.Compress = true
		m.SetReply(msg)
		w.WriteMsg(m)
	}
}

func generateEdns0ClientCookie() string {
	cookie := make([]byte, 8)
	if _, err := rand.Read(cookie); err != nil {
		panic(err)
	}
	return hex.EncodeToString(cookie)
}

func generateEdns0ServerCookie(clientCookie string) string {
	cookie := make([]byte, 32)
	if _, err := rand.Read(cookie); err != nil {
		panic(err)
	}
	return clientCookie + hex.EncodeToString(cookie)
}

// syncLogBuffer collects the log lines that any goroutine writes.
type syncLogBuffer struct {
	mu sync.Mutex
	sb strings.Builder
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sb.String()
}

// captureProxyLog sends the proxy log to a buffer at debug level. It puts the
// logger and the global level back when the test ends.
func captureProxyLog(t *testing.T) *syncLogBuffer {
	t.Helper()
	buf := &syncLogBuffer{}
	logger := zerolog.New(buf).Level(zerolog.DebugLevel)
	previousLogger := ProxyLogger.Load()
	previousLevel := zerolog.GlobalLevel()
	ProxyLogger.Store(&logger)
	zerolog.SetGlobalLevel(zerolog.DebugLevel)
	t.Cleanup(func() {
		ProxyLogger.Store(previousLogger)
		zerolog.SetGlobalLevel(previousLevel)
	})
	return buf
}

// logEventsWithPrefix returns the log events whose message starts with prefix.
func logEventsWithPrefix(t *testing.T, logs, prefix string) []map[string]any {
	t.Helper()
	var events []map[string]any
	for _, line := range strings.Split(logs, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		event := map[string]any{}
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("log line is not JSON: %q: %v", line, err)
		}
		message, _ := event["message"].(string)
		if !strings.HasPrefix(message, prefix) {
			continue
		}
		events = append(events, event)
	}
	return events
}

// wantLogField fails the test when an event misses a field or holds another value.
func wantLogField(t *testing.T, event map[string]any, field string, want any) {
	t.Helper()
	got, ok := event[field]
	if !ok {
		t.Fatalf("log event has no field %q: %v", field, event)
	}
	if got != want {
		t.Fatalf("log event field %q = %v, want %v", field, got, want)
	}
}

// wantLogStrings fails the test when a list field does not hold want.
func wantLogStrings(t *testing.T, event map[string]any, field string, want []string) {
	t.Helper()
	values, ok := event[field].([]any)
	if !ok {
		t.Fatalf("log event field %q is not a list: %v", field, event[field])
	}
	got := make([]string, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			t.Fatalf("log event field %q holds a value that is not a string: %v", field, value)
		}
		got = append(got, text)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("log event field %q = %v, want %v", field, got, want)
	}
}

// stubNameservers answers each system nameserver read from lists, in order.
// The last list answers every read after it.
func stubNameservers(t *testing.T, lists ...[]string) {
	t.Helper()
	previous := NameserversFn
	reads := 0
	NameserversFn = func() []string {
		list := lists[min(reads, len(lists)-1)]
		reads++
		return slices.Clone(list)
	}
	t.Cleanup(func() { NameserversFn = previous })
}

// resetOsResolverLog clears the change-only state, so one test does not see
// the nameserver reads of another.
func resetOsResolverLog(t *testing.T) {
	t.Helper()
	reset := func() {
		osResolverLog.mu.Lock()
		defer osResolverLog.mu.Unlock()
		osResolverLog.system = nameserverReads{}
		osResolverLog.final = nameserverReads{}
		osResolverLog.reason = osResolverReasonUnspecified
	}
	reset()
	t.Cleanup(reset)
}

// keepOsResolver puts back the OS resolver that the process had before the test.
func keepOsResolver(t *testing.T) {
	t.Helper()
	resolverMutex.Lock()
	previous := or
	resolverMutex.Unlock()
	t.Cleanup(func() {
		resolverMutex.Lock()
		storeOsResolver(previous)
		resolverMutex.Unlock()
	})
}

// TestOsResolverNameserversReadsWithoutTheResolverLock covers a log header
// render during a resolver initialization. That initialization holds
// resolverMutex across a scutil read of several seconds, and the header must
// not wait for it.
func TestOsResolverNameserversReadsWithoutTheResolverLock(t *testing.T) {
	keepOsResolver(t)
	resolverMutex.Lock()
	storeOsResolver(newResolverWithNameserver([]string{"192.0.2.1:53"}))

	read := make(chan []string, 1)
	go func() { read <- OsResolverNameservers() }()

	select {
	case nameservers := <-read:
		resolverMutex.Unlock()
		if want := []string{"192.0.2.1:53"}; !slices.Equal(nameservers, want) {
			t.Fatalf("nameservers = %v, want %v", nameservers, want)
		}
	case <-time.After(5 * time.Second):
		resolverMutex.Unlock()
		t.Fatal("OsResolverNameservers waited for resolverMutex")
	}
}

func TestJournalMarksTheEventAndKeepsItsLevel(t *testing.T) {
	logs := captureProxyLog(t)

	Journal(ProxyLogger.Load().Info()).Msg("Journal test event")

	events := logEventsWithPrefix(t, logs.String(), "Journal test event")
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1: %s", len(events), logs.String())
	}
	wantLogField(t, events[0], JournalField, true)
	wantLogField(t, events[0], "level", "info")
}

func TestOsResolverNameserverReadsLogOnChange(t *testing.T) {
	logs := captureProxyLog(t)
	resetOsResolverLog(t)
	keepOsResolver(t)
	first := []string{"192.0.2.1", "192.0.2.2"}
	second := []string{"192.0.2.3"}
	stubNameservers(t, first, first, second)

	for range 3 {
		InitializeOsResolverWithReason(false, "transition")
	}

	systemReads := logEventsWithPrefix(t, logs.String(), "Got system nameservers")
	if len(systemReads) != 2 {
		t.Fatalf("got %d system nameserver lines, want 2: %s", len(systemReads), logs.String())
	}
	wantLogField(t, systemReads[0], "repeats", float64(0))
	wantLogField(t, systemReads[1], "repeats", float64(1))
	wantLogField(t, systemReads[1], "message", "Got system nameservers: [192.0.2.3]")

	finalReads := logEventsWithPrefix(t, logs.String(), "Final available nameservers")
	if len(finalReads) != 2 {
		t.Fatalf("got %d final nameserver lines, want 2: %s", len(finalReads), logs.String())
	}
	wantLogField(t, finalReads[1], "repeats", float64(1))

	changes := logEventsWithPrefix(t, logs.String(), "OS resolver set changed")
	if len(changes) != 2 {
		t.Fatalf("got %d resolver change events, want one for each changed list: %s", len(changes), logs.String())
	}
	last := changes[1]
	wantLogStrings(t, last, "before", first)
	wantLogStrings(t, last, "after", second)
	wantLogField(t, last, JournalField, true)
	wantLogField(t, last, "level", "info")
	wantLogField(t, last, "reason", "transition")
	if _, ok := last["default_route"]; !ok {
		t.Fatalf("resolver change event has no default_route field: %v", last)
	}
	wantSource := map[string]string{"darwin": "scutil", "windows": "dhcp", "linux": "resolv.conf"}[runtime.GOOS]
	if wantSource != "" {
		wantLogField(t, last, "source", wantSource)
	}
}

func TestInitializeOsResolverReportsTheUnspecifiedReason(t *testing.T) {
	logs := captureProxyLog(t)
	resetOsResolverLog(t)
	keepOsResolver(t)
	stubNameservers(t, []string{"192.0.2.10"})

	InitializeOsResolver(false)

	changes := logEventsWithPrefix(t, logs.String(), "OS resolver set changed")
	if len(changes) != 1 {
		t.Fatalf("got %d resolver change events, want 1: %s", len(changes), logs.String())
	}
	wantLogField(t, changes[0], "reason", "unspecified")
	wantLogStrings(t, changes[0], "after", []string{"192.0.2.10"})
}

// A LAN-only query must reach the LAN nameservers and nothing else. A public
// nameserver in the same pool, as DHCP hands out next to the router, is not
// asked at all, so the name is never sent to it.
func Test_osResolver_LanOnlyQuerySkipsPublicNameservers(t *testing.T) {
	const lan, public = "10.0.0.53:53", "192.0.2.53:53"
	resolver := newResolverWithNameserver([]string{lan, public, controldPublicDnsWithPort})

	var mu sync.Mutex
	var asked []string
	resolver.exchangeDNS = func(_ context.Context, msg *dns.Msg, server string, _ net.IP) (*dns.Msg, time.Duration, error) {
		mu.Lock()
		asked = append(asked, server)
		mu.Unlock()
		answer := new(dns.Msg)
		answer.SetRcode(msg, dns.RcodeNameError)
		return answer, time.Millisecond, nil
	}

	msg := new(dns.Msg)
	msg.SetQuestion("host.corp.example.", dns.TypeA)
	answer, err := resolver.Resolve(LanOnlyQueryCtx(context.Background()), msg)
	if err != nil {
		t.Fatal(err)
	}
	if answer.Rcode != dns.RcodeNameError {
		t.Errorf("rcode = %s, want the LAN nameserver's NXDOMAIN", dns.RcodeToString[answer.Rcode])
	}
	if len(asked) != 1 || asked[0] != lan {
		t.Fatalf("nameservers asked = %v, want only %s", asked, lan)
	}
}

// With no LAN nameserver at all, a LAN-only query fails without sending
// anything, rather than falling through to the public ones.
func Test_osResolver_LanOnlyQueryWithoutLanNameserverSendsNothing(t *testing.T) {
	resolver := newResolverWithNameserver([]string{"192.0.2.53:53", controldPublicDnsWithPort})
	calls := 0
	resolver.exchangeDNS = func(_ context.Context, msg *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
		calls++
		answer := new(dns.Msg)
		answer.SetReply(msg)
		return answer, time.Millisecond, nil
	}

	msg := new(dns.Msg)
	msg.SetQuestion("host.corp.example.", dns.TypeA)
	if _, err := resolver.Resolve(LanOnlyQueryCtx(context.Background()), msg); err == nil {
		t.Fatal("a LAN-only query with no LAN nameserver returned an answer")
	}
	if calls != 0 {
		t.Fatalf("exchange calls = %d, want none", calls)
	}
}

// A LAN-marked query is not sent to Control D's public resolver, but it must
// not change the stored public list either. Before #790, slices.Delete zeroed
// the shared element, so the stored list became [""] and every later query
// failed with "dial udp: missing address" until restart.
func Test_osResolver_LanQueryKeepsStoredPublicNameservers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		servers []string
		// lanSentTo is where the LAN-marked query goes. None means it fails
		// without being sent.
		lanSentTo []string
	}{
		{"Control D fallback only", []string{controldPublicDnsWithPort}, nil},
		{"Control D and another public", []string{"192.0.2.53:53", controldPublicDnsWithPort}, []string{"192.0.2.53:53"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolver := newResolverWithNameserver(tc.servers)
			want := slices.Clone(*resolver.publicServers.Load())

			var mu sync.Mutex
			var asked []string
			resolver.exchangeDNS = func(_ context.Context, msg *dns.Msg, server string, _ net.IP) (*dns.Msg, time.Duration, error) {
				mu.Lock()
				asked = append(asked, server)
				mu.Unlock()
				answer := new(dns.Msg)
				answer.SetReply(msg)
				answer.Answer = append(answer.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.1"),
				})
				return answer, time.Millisecond, nil
			}
			sent := func() []string {
				mu.Lock()
				defer mu.Unlock()
				got := slices.Sorted(slices.Values(asked))
				asked = nil
				return got
			}

			lan := new(dns.Msg)
			lan.SetQuestion("ctrld377probe.lan.", dns.TypeA)
			_, err := resolver.Resolve(LanQueryCtx(context.Background()), lan)
			if tc.lanSentTo == nil && err == nil {
				t.Fatal("LAN query with only the Control D fallback returned an answer")
			}
			if tc.lanSentTo != nil && err != nil {
				t.Fatalf("LAN query: %v", err)
			}
			if got := sent(); !slices.Equal(got, tc.lanSentTo) {
				t.Fatalf("LAN query sent to %q, want %q", got, tc.lanSentTo)
			}

			if got := *resolver.publicServers.Load(); !slices.Equal(got, want) {
				t.Fatalf("stored public nameservers = %q after a LAN query, want %q", got, want)
			}

			public := new(dns.Msg)
			public.SetQuestion("captive.apple.com.", dns.TypeA)
			if _, err := resolver.Resolve(context.Background(), public); err != nil {
				t.Fatalf("ordinary query after a LAN query: %v", err)
			}
			// resolve returns the first public answer and cancels the rest, so
			// a server whose exchange had not started yet is never asked. Only
			// require that every server asked is a stored one; an empty address
			// is the #790 symptom.
			got := sent()
			if len(got) == 0 {
				t.Fatalf("ordinary query sent to no nameserver, want a subset of %q", want)
			}
			for _, server := range got {
				if !slices.Contains(want, server) {
					t.Fatalf("ordinary query sent to %q, want a subset of %q", got, want)
				}
			}
		})
	}
}

// The hot cache is keyed separately for LAN-only queries: an answer an
// ordinary query got from a public nameserver must not serve a LAN-only one.
func Test_osResolver_LanOnlyQueryDoesNotShareOrdinaryHotCache(t *testing.T) {
	resolver := newResolverWithNameserver([]string{"192.0.2.53:53"})
	resolver.exchangeDNS = func(_ context.Context, msg *dns.Msg, _ string, _ net.IP) (*dns.Msg, time.Duration, error) {
		answer := new(dns.Msg)
		answer.SetReply(msg)
		return answer, time.Millisecond, nil
	}

	msg := new(dns.Msg)
	msg.SetQuestion("host.corp.example.", dns.TypeA)
	if _, err := resolver.Resolve(context.Background(), msg); err != nil {
		t.Fatalf("ordinary query: %v", err)
	}
	if _, err := resolver.Resolve(LanOnlyQueryCtx(context.Background()), msg); err == nil {
		t.Fatal("a LAN-only query was served the ordinary query's public answer from the hot cache")
	}
}

// NewPrivateResolver filters the nameservers of the OS resolver in place. The
// list it filters must be its own: the published lists of the OS resolver are
// read with no lock, by the log header among others, and must not change.
func TestNewPrivateResolverLeavesTheOSResolverListsAlone(t *testing.T) {
	keepOsResolver(t)
	lan := make([]string, 0, 4)
	lan = append(lan, "127.0.0.1:53", "10.0.0.53:53")
	public := []string{"192.0.2.1:53"}
	r := newResolverWithNameserver(nil)
	r.lanServers.Store(&lan)
	r.publicServers.Store(&public)
	resolverMutex.Lock()
	storeOsResolver(r)
	resolverMutex.Unlock()

	_ = NewPrivateResolver()
	_ = initDefaultOsResolver()

	if got, want := *r.lanServers.Load(), []string{"127.0.0.1:53", "10.0.0.53:53"}; !slices.Equal(got, want) {
		t.Fatalf("LAN nameservers = %v, want %v", got, want)
	}
	if got, want := lan[:cap(lan)][2:], []string{"", ""}; !slices.Equal(got, want) {
		t.Fatalf("spare capacity of the LAN list was written: %v", got)
	}
}

// The OS resolver holds a nameserver of the network unless its only server is
// ctrld's own public fallback, which a LAN query never uses (#801).
func TestOsResolverHasNetworkNameservers(t *testing.T) {
	keepOsResolver(t)
	for _, tc := range []struct {
		name        string
		nameservers []string
		want        bool
	}{
		{"fallback only", []string{controldPublicDnsWithPort}, false},
		{"LAN nameserver", []string{"192.168.1.1:53", controldPublicDnsWithPort}, true},
		{"public nameserver", []string{"9.9.9.9:53"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolverMutex.Lock()
			storeOsResolver(newResolverWithNameserver(tc.nameservers))
			resolverMutex.Unlock()
			if got := OsResolverHasNetworkNameservers(); got != tc.want {
				t.Fatalf("OsResolverHasNetworkNameservers() = %v, want %v", got, tc.want)
			}
		})
	}
}
