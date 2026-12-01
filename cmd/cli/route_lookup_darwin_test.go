package cli

import (
	"net/netip"
	"os"
	"syscall"
	"testing"

	"golang.org/x/net/route"
)

func routeGetReply(t *testing.T, pid, seq, index int, ifpIndex int) []byte {
	t.Helper()
	addrs := make([]route.Addr, syscall.RTAX_IFP+1)
	addrs[syscall.RTAX_DST] = inet4(10, 0, 0, 2)
	if ifpIndex != 0 {
		addrs[syscall.RTAX_IFP] = &route.LinkAddr{Index: ifpIndex, Name: "utun4"}
	}
	b, err := (&route.RouteMessage{
		Version: syscall.RTM_VERSION,
		Type:    syscall.RTM_GET,
		Flags:   syscall.RTF_UP,
		Index:   index,
		ID:      uintptr(pid),
		Seq:     seq,
		Addrs:   addrs,
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRouteLookupReply(t *testing.T) {
	if index, ok := routeLookupReply(routeGetReply(t, 7, 3, 5, 12), 7, 3); !ok || index != 12 {
		t.Fatalf("reply with an IFP address = %d, %v, want 12, true", index, ok)
	}
	if index, ok := routeLookupReply(routeGetReply(t, 7, 3, 5, 0), 7, 3); !ok || index != 5 {
		t.Fatalf("reply without an IFP address = %d, %v, want 5, true", index, ok)
	}
	if _, ok := routeLookupReply(routeGetReply(t, 8, 3, 5, 12), 7, 3); ok {
		t.Fatal("reply of another process accepted")
	}
	if _, ok := routeLookupReply(routeGetReply(t, 7, 4, 5, 12), 7, 3); ok {
		t.Fatal("reply to another request accepted")
	}
}

// The real route table sends loopback to lo0, so a lookup proves the request
// and reply wiring against the kernel.
func TestRouteInterfacesForAddrsLoopback(t *testing.T) {
	if os.Getenv("CI") == "" && testing.Short() {
		t.Skip("reads the host route table")
	}
	lo := netip.MustParseAddr("127.0.0.1")
	got := routeInterfacesForAddrs([]netip.Addr{lo, netip.MustParseAddr("::1")})
	if got[lo] != "lo0" {
		t.Fatalf("route lookup for 127.0.0.1 = %q, want lo0 (all: %v)", got[lo], got)
	}
	if _, ok := got[netip.MustParseAddr("::1")]; ok {
		t.Fatal("IPv6 address looked up, want IPv4 only")
	}
}
