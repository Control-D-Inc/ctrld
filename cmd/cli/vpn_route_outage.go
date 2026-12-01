package cli

import (
	"context"
	"runtime"

	"github.com/miekg/dns"

	"github.com/Control-D-Inc/ctrld"
)

// A VPN that routes a DNS suffix to its own server (Tailscale split DNS, a
// corporate VPN's search domains) is the only server that knows those names.
// While the VPN's path is down, for example for the minute a Mac takes to
// switch networks while Tailscale reconnects, its server does not answer.
// Without ctrld, macOS waits on it and asks again, and the name works as soon
// as the VPN is back.
//
// ctrld instead falls back to its normal upstreams, which cannot know the
// name, and answered the client with their NXDOMAIN, an empty NOERROR or a
// final SERVFAIL. macOS's resolver (mDNSResponder) kept that answer for the
// name and stopped asking ctrld: in the ctrld-qa lab the routed name stayed
// broken for apps for more than 5 minutes after Tailscale answered again,
// while every lookup that did reach ctrld was answered. Without ctrld the same
// outage cleared 2 s after Tailscale was back. A field Mac stayed broken for
// 18 minutes until ctrld was uninstalled.
//
// So when every server of the VPN route failed at the transport level, ctrld
// still tries its normal upstreams, serves a positive answer from them, but
// sends no reply at all instead of a negative one, as the VPN's own server
// would have. The client retries, and the first retry after the VPN is back
// is answered by it. A negative answer from the VPN's own server is served as
// before: the VPN was reachable and said so.

// holdVPNRouteNegativeFn reports whether ctrld holds negative answers for a
// VPN-routed name while the VPN's DNS servers are unreachable. Only macOS does,
// where the lab reproduced mDNSResponder keeping the negative answer. A test
// replaces it.
var holdVPNRouteNegativeFn = func() bool { return runtime.GOOS == "darwin" }

// holdVPNRouteNegative returns a response that sends the client nothing, for a
// VPN-routed query whose VPN DNS servers were unreachable and whose fallback
// produced only answer (nil when every fallback failed too). Nothing is
// cached.
func (p *prog) holdVPNRouteNegative(ctx context.Context, req *proxyRequest, upstreams []string, from string, answer *dns.Msg) *proxyResponse {
	got := "no answer"
	if answer != nil {
		got = dns.RcodeToString[answer.Rcode]
		if answer.Rcode == dns.RcodeSuccess {
			got = "an empty NOERROR"
		}
		got += " from " + from
	}
	ctrld.Log(ctx, mainLog.Load().Debug(),
		"VPN DNS servers for %s are unreachable and the fallback gave %s; not answering so the client retries",
		req.msg.Question[0].Name, got)
	p.countFailedClientQuery(upstreams)
	return &proxyResponse{drop: true}
}
