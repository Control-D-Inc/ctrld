package ctrld

import (
	"context"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestIsControlDNameserver(t *testing.T) {
	for _, tc := range []struct {
		server string
		want   bool
	}{
		{"76.76.2.22:53", true},
		{"76.76.2.0:53", true},
		{"76.76.10.11:53", true},
		{"[2606:1a40::22]:53", true},
		{"[2606:1a40:1::11]:53", true},
		{"[::ffff:76.76.2.22]:53", true},
		{"76.76.2.22", true},
		{"76.76.3.1:53", false},
		{"1.1.1.1:53", false},
		{"[2606:1a40:2::1]:53", false}, // Control D proxy range, not DNS
		{"10.10.10.1:53", false},
		{"not-an-address", false},
	} {
		if got := isControlDNameserver(tc.server); got != tc.want {
			t.Errorf("isControlDNameserver(%q) = %v, want %v", tc.server, got, tc.want)
		}
	}
}

// The #779 field shape: off the organization network, the OS resolver still
// holds the office network's nameservers, one of them a Control D resolver the
// office router handed out. A Network Bound lookup (LanQueryCtx plus
// NoControlDQueryCtx) must not be sent to it, while another public nameserver
// still is.
func Test_osResolver_NoControlDQuerySkipsControlDNameservers(t *testing.T) {
	resolver := newResolverWithNameserver([]string{
		"10.10.10.1:53", "10.225.66.179:53", "76.76.2.22:53", "1.1.1.1:53",
	})
	var mu sync.Mutex
	var servers []string
	resolver.exchangeDNS = func(_ context.Context, msg *dns.Msg, server string, _ net.IP) (*dns.Msg, time.Duration, error) {
		mu.Lock()
		servers = append(servers, server)
		mu.Unlock()
		answer := new(dns.Msg)
		answer.SetReply(msg)
		answer.Answer = append(answer.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: msg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.1"),
		})
		return answer, time.Millisecond, nil
	}

	for _, tc := range []struct {
		name        string
		ctx         func(context.Context) context.Context
		wantControl bool
	}{
		{"LAN mark only (before #779)", LanQueryCtx, true},
		{"LAN mark and no Control D", func(ctx context.Context) context.Context { return NoControlDQueryCtx(LanQueryCtx(ctx)) }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			servers = nil
			mu.Unlock()
			msg := new(dns.Msg)
			msg.SetQuestion(dns.Fqdn("nb-"+time.Now().Format("150405.000000000")+".example.com"), dns.TypeA)
			if _, err := resolver.Resolve(tc.ctx(context.Background()), msg); err != nil {
				t.Fatal(err)
			}
			// Resolve returns on the first answer; give the other exchanges
			// time to record their server.
			time.Sleep(50 * time.Millisecond)
			mu.Lock()
			defer mu.Unlock()
			if got := slices.Contains(servers, "76.76.2.22:53"); got != tc.wantControl {
				t.Fatalf("sent to 76.76.2.22 = %v, want %v (servers %v)", got, tc.wantControl, servers)
			}
			if !tc.wantControl && !slices.Contains(servers, "1.1.1.1:53") {
				t.Fatalf("other public nameserver not queried: %v", servers)
			}
		})
	}
}

// With only Control D public nameservers left and no LAN server, a no-Control D
// query fails without being sent.
func Test_osResolver_NoControlDQueryOnlyControlDFails(t *testing.T) {
	resolver := newResolverWithNameserver([]string{"76.76.2.22:53"})
	resolver.exchangeDNS = func(context.Context, *dns.Msg, string, net.IP) (*dns.Msg, time.Duration, error) {
		t.Fatal("a query was sent")
		return nil, 0, nil
	}
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	if _, err := resolver.Resolve(NoControlDQueryCtx(LanQueryCtx(context.Background())), msg); err == nil {
		t.Fatal("got no error, want one")
	}
}
