package cli

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Control-D-Inc/ctrld"
)

// answerFixture is a loopback DNS server that answers every question with
// rcode, plus one A record when withA is set, and records the questions.
type answerFixture struct {
	addr string
	mu   sync.Mutex
	qs   []string
}

func (f *answerFixture) questions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.qs...)
}

func startAnswerFixture(t *testing.T, rcode int, withA bool) *answerFixture {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &answerFixture{addr: pc.LocalAddr().String()}
	started := make(chan struct{})
	server := &dns.Server{
		PacketConn:        pc,
		NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, msg *dns.Msg) {
			f.mu.Lock()
			if len(msg.Question) > 0 {
				f.qs = append(f.qs, msg.Question[0].Name)
			}
			f.mu.Unlock()
			reply := new(dns.Msg)
			reply.SetRcode(msg, rcode)
			if withA && len(msg.Question) > 0 {
				rr, _ := dns.NewRR(msg.Question[0].Name + " 60 IN A 192.0.2.10")
				reply.Answer = append(reply.Answer, rr)
			}
			_ = w.WriteMsg(reply)
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("DNS fixture did not start")
	}
	t.Cleanup(func() { _ = server.Shutdown() })
	return f
}

func useVPNRouteNegativeHold(t *testing.T, on bool) {
	t.Helper()
	prev := holdVPNRouteNegativeFn
	holdVPNRouteNegativeFn = func() bool { return on }
	t.Cleanup(func() { holdVPNRouteNegativeFn = prev })
}

// vpnRouteOutageProg returns a prog in Intercept mode whose only VPN DNS route
// sends split.example to a server that refuses every packet (nothing listens
// on 127.0.0.2:53), as a VPN server does while its tunnel is down. Its normal
// upstream is upstreamAddr. The OS resolver is osAddr, used only as the
// catch-all when leak is set.
func vpnRouteOutageProg(t *testing.T, upstreamAddr, osAddr string, leak bool) (*prog, func(name string, qtype uint16) *proxyResponse) {
	t.Helper()
	useDNSIntercept(t)
	prevOS := osUpstreamConfig
	osUpstreamConfig = &ctrld.UpstreamConfig{Name: "OS resolver", Type: ctrld.ResolverTypeLegacy, Endpoint: osAddr, Timeout: 500}
	t.Cleanup(func() { osUpstreamConfig = prevOS })

	cfg := &ctrld.Config{
		Listener: map[string]*ctrld.ListenerConfig{"0": {Policy: &ctrld.ListenerPolicyConfig{Name: "My Policy"}}},
		Upstream: map[string]*ctrld.UpstreamConfig{"0": {Name: "Control D", Type: ctrld.ResolverTypeLegacy, Endpoint: upstreamAddr, Timeout: 500}},
		Network:  map[string]*ctrld.NetworkConfig{"0": {Name: "Network 0", Cidrs: []string{"0.0.0.0/0"}}},
	}
	cfg.Service.LeakOnUpstreamFailure = &leak
	for _, uc := range cfg.Upstream {
		uc.Init()
	}
	p := newInternalDomainsProg(t, cfg)
	p.vpnDNS = &vpnDNSManager{routes: map[string][]string{"split.example": {"127.0.0.2"}}}

	src, err := net.ResolveUDPAddr("udp", "192.168.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ask := func(name string, qtype uint16) *proxyResponse {
		t.Helper()
		ctx := context.WithValue(context.Background(), ctrld.ReqIdCtxKey{}, requestID())
		ufr := p.upstreamFor(ctx, "0", cfg.Listener["0"], src, "", strings.TrimSuffix(name, "."))
		return p.proxy(ctx, &proxyRequest{msg: newDnsMsgWithHostname(name, qtype), ufr: ufr})
	}
	return p, ask
}

// While the VPN's DNS server is unreachable, the normal upstream's NXDOMAIN
// for a VPN-routed name is not sent to the client: macOS would keep it and
// stop asking (ctrld-qa lab, Tailscale tunnel cut for 60 s).
func TestVPNRouteOutageHoldsUpstreamNXDOMAIN(t *testing.T) {
	useVPNRouteNegativeHold(t, true)
	upstream := startAnswerFixture(t, dns.RcodeNameError, false)
	_, ask := vpnRouteOutageProg(t, upstream.addr, blackholeUDPAddr(t), false)

	res := ask("host.split.example.", dns.TypeA)
	if res == nil || !res.drop || res.answer != nil {
		t.Fatalf("response = %+v, want no reply", res)
	}
	if got := upstream.questions(); len(got) != 1 {
		t.Errorf("upstream questions = %v, want the fallback to have been tried once", got)
	}
}

// An empty NOERROR (no record of the asked type) is as final for the client
// as NXDOMAIN, so it is held too.
func TestVPNRouteOutageHoldsEmptyNOERROR(t *testing.T) {
	useVPNRouteNegativeHold(t, true)
	upstream := startAnswerFixture(t, dns.RcodeSuccess, false)
	_, ask := vpnRouteOutageProg(t, upstream.addr, blackholeUDPAddr(t), false)

	if res := ask("host.split.example.", dns.TypeAAAA); res == nil || !res.drop {
		t.Fatalf("response = %+v, want no reply", res)
	}
}

// A positive answer from the normal upstream is still served: the name has a
// public address the client can use.
func TestVPNRouteOutageServesPositiveFallback(t *testing.T) {
	useVPNRouteNegativeHold(t, true)
	upstream := startAnswerFixture(t, dns.RcodeSuccess, true)
	_, ask := vpnRouteOutageProg(t, upstream.addr, blackholeUDPAddr(t), false)

	res := ask("host.split.example.", dns.TypeA)
	if res == nil || res.drop || res.answer == nil || res.answer.Rcode != dns.RcodeSuccess || len(res.answer.Answer) != 1 {
		t.Fatalf("response = %+v, want the upstream's address", res)
	}
}

// When every fallback fails as well, ctrld used to answer SERVFAIL, which the
// field Mac kept for 18 minutes. It sends nothing instead.
func TestVPNRouteOutageHoldsFinalSERVFAIL(t *testing.T) {
	useVPNRouteNegativeHold(t, true)
	_, ask := vpnRouteOutageProg(t, blackholeUDPAddr(t), blackholeUDPAddr(t), false)

	if res := ask("host.split.example.", dns.TypeA); res == nil || !res.drop || res.answer != nil {
		t.Fatalf("response = %+v, want no reply instead of SERVFAIL", res)
	}
}

// The OS-resolver catch-all's negative answer is held the same way.
func TestVPNRouteOutageHoldsCatchAllNegative(t *testing.T) {
	useVPNRouteNegativeHold(t, true)
	osResolver := startAnswerFixture(t, dns.RcodeNameError, false)
	_, ask := vpnRouteOutageProg(t, blackholeUDPAddr(t), osResolver.addr, true)

	res := ask("host.split.example.", dns.TypeA)
	if res == nil || !res.drop {
		t.Fatalf("response = %+v, want no reply", res)
	}
	if got := osResolver.questions(); len(got) == 0 {
		t.Errorf("the OS resolver catch-all was not tried")
	}
}

// Names outside the VPN route keep their negative answers: only a name the
// VPN's server owns is held.
func TestVPNRouteOutageLeavesOtherNamesAlone(t *testing.T) {
	useVPNRouteNegativeHold(t, true)
	upstream := startAnswerFixture(t, dns.RcodeNameError, false)
	_, ask := vpnRouteOutageProg(t, upstream.addr, blackholeUDPAddr(t), false)

	res := ask("nothing.example.net.", dns.TypeA)
	if res == nil || res.drop || res.answer == nil || res.answer.Rcode != dns.RcodeNameError {
		t.Fatalf("response = %+v, want the upstream's NXDOMAIN", res)
	}
}

// Off macOS the behaviour is unchanged: the fallback's NXDOMAIN is served.
func TestVPNRouteOutageNoHoldOffDarwin(t *testing.T) {
	useVPNRouteNegativeHold(t, false)
	upstream := startAnswerFixture(t, dns.RcodeNameError, false)
	_, ask := vpnRouteOutageProg(t, upstream.addr, blackholeUDPAddr(t), false)

	res := ask("host.split.example.", dns.TypeA)
	if res == nil || res.drop || res.answer == nil || res.answer.Rcode != dns.RcodeNameError {
		t.Fatalf("response = %+v, want the upstream's NXDOMAIN", res)
	}
}
