package ctrld

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func ipNet(cidr string) *net.IPNet {
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	n.IP = ip
	return n
}

// fullTunnelHost models macOS with a full-tunnel VPN (NordLynx): the default
// route and the stored source are the tunnel address, en0 still holds the DHCP
// LAN address, and each server answers only sends from the source it can reply
// to.
type fullTunnelHost struct {
	mu      sync.Mutex
	reach   map[string]string // server -> the only source it answers
	routed  string            // source the kernel picks for a nil source
	sources map[string][]net.IP
}

func (h *fullTunnelHost) exchange(_ context.Context, msg *dns.Msg, server string, localIP net.IP) (*dns.Msg, time.Duration, error) {
	h.mu.Lock()
	h.sources[server] = append(h.sources[server], append(net.IP(nil), localIP...))
	h.mu.Unlock()
	src := h.routed
	if localIP != nil {
		src = localIP.String()
	}
	if src != h.reach[server] {
		return nil, 0, readTimeoutErr()
	}
	answer := new(dns.Msg)
	answer.SetReply(msg)
	return answer, time.Millisecond, nil
}

func (h *fullTunnelHost) sourcesFor(server string) []net.IP {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]net.IP(nil), h.sources[server]...)
}

// ctrld#771: with a full-tunnel VPN whose default route is the tunnel, a LAN
// resolver on the physical interface is queried from the physical address
// first, with no no-reply timeout and no route-selected preference recorded.
// Resolvers that are not on-link keep the stored source and its retry
// (#581/#653 direction).
func Test_osResolver_OnLinkLANResolverUnderFullTunnel(t *testing.T) {
	const (
		tunnelSrc = "10.5.0.2"
		lanSrc    = "192.168.1.23"
	)
	addrs := []net.Addr{
		ipNet("127.0.0.1/8"),
		ipNet(lanSrc + "/24"),    // en0
		ipNet(tunnelSrc + "/32"), // utun (NordLynx)
	}
	tests := []struct {
		name   string
		server string
		stored string
		routed string
		reach  string
		want   []string // sources sent, "" = route-selected
	}{
		{
			name:   "on-link LAN resolver uses the physical source directly",
			server: "192.168.1.1:53",
			stored: tunnelSrc,
			routed: lanSrc,
			reach:  lanSrc,
			want:   []string{lanSrc},
		},
		{
			name:   "VPN resolver routed through the tunnel keeps the stored source",
			server: "103.86.96.100:53",
			stored: tunnelSrc,
			routed: tunnelSrc,
			reach:  tunnelSrc,
			want:   []string{tunnelSrc},
		},
		{
			name:   "tunnel-only resolver behind redirect-gateway keeps bound send and retry",
			server: "100.64.0.1:53",
			stored: lanSrc,
			routed: tunnelSrc,
			reach:  tunnelSrc,
			want:   []string{lanSrc, ""},
		},
		{
			name:   "off-link resolver on another route keeps bound send and retry",
			server: "10.20.30.40:53",
			stored: tunnelSrc,
			routed: lanSrc,
			reach:  lanSrc,
			want:   []string{tunnelSrc, ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &fullTunnelHost{reach: map[string]string{tt.server: tt.reach}, routed: tt.routed, sources: map[string][]net.IP{}}
			resolver := newResolverWithNameserver([]string{tt.server})
			resolver.localIP = func(string) net.IP { return net.ParseIP(tt.stored) }
			resolver.routeSource = func(string) net.IP { return net.ParseIP(tt.routed) }
			resolver.vpnSource = func(string) (net.IP, string) { return nil, "" }
			resolver.interfaceAddrs = func() ([]net.Addr, error) { return addrs, nil }
			resolver.exchangeDNS = h.exchange

			msg := new(dns.Msg)
			msg.SetQuestion("printer.lan.", dns.TypeA)
			answer, err := resolver.resolve(context.Background(), msg)
			if err != nil || answer == nil {
				t.Fatalf("resolve: answer=%v err=%v", answer, err)
			}
			got := h.sourcesFor(tt.server)
			if len(got) != len(tt.want) {
				t.Fatalf("sources: got %v, want %q", got, tt.want)
			}
			for i, w := range tt.want {
				if w == "" {
					if got[i] != nil {
						t.Fatalf("sources: got %v, want %q", got, tt.want)
					}
					continue
				}
				if !got[i].Equal(net.ParseIP(w)) {
					t.Fatalf("sources: got %v, want %q", got, tt.want)
				}
			}
			_, recorded := resolver.unboundSources.Load(tt.server)
			if wantRecorded := len(tt.want) == 2; recorded != wantRecorded {
				t.Fatalf("route-selected preference recorded=%v, want %v", recorded, wantRecorded)
			}
		})
	}
}

func Test_serverOnLinkOf(t *testing.T) {
	addrs := func() ([]net.Addr, error) {
		return []net.Addr{ipNet("192.168.1.23/24"), ipNet("10.5.0.2/32"), ipNet("fd00:1::23/64")}, nil
	}
	tests := []struct {
		server string
		source string
		want   bool
	}{
		{"192.168.1.1:53", "192.168.1.23", true},
		{"[::ffff:192.168.1.1]:53", "192.168.1.23", true},
		{"192.168.2.1:53", "192.168.1.23", false},
		{"192.168.1.1:53", "10.5.0.2", false},
		{"10.5.0.1:53", "10.5.0.2", false},
		{"[fd00:1::1]:53", "fd00:1::23", true},
		{"[fe80::1%en0]:53", "fd00:1::23", false},
		{"192.168.1.1:53", "192.168.1.99", false},
		{"bad", "192.168.1.23", false},
	}
	for _, tt := range tests {
		if got := serverOnLinkOf(tt.server, net.ParseIP(tt.source), addrs); got != tt.want {
			t.Errorf("serverOnLinkOf(%q, %s) = %v, want %v", tt.server, tt.source, got, tt.want)
		}
	}
}
