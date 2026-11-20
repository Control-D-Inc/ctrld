package cli

import (
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func routeTestAddrs(dst route.Addr, ifp string) []route.Addr {
	addrs := make([]route.Addr, unix.RTAX_IFP+1)
	addrs[unix.RTAX_DST] = dst
	if ifp != "" {
		addrs[unix.RTAX_IFP] = &route.LinkAddr{Name: ifp}
	}
	return addrs
}

// The waker wakes netmon for exactly the messages netmon v1.74 woke on and
// netmon v1.104 skips.
func TestNeedsNetmonWake(t *testing.T) {
	v4 := &route.Inet4Addr{IP: [4]byte{10, 8, 0, 0}}
	ll := &route.Inet6Addr{IP: [16]byte{0: 0xfe, 1: 0x80, 15: 1}}
	addr := func(ifp string) route.Message {
		return &route.InterfaceAddrMessage{Type: unix.RTM_NEWADDR, Addrs: routeTestAddrs(v4, ifp)}
	}
	rt := func(typ int, dst route.Addr, ifp string) route.Message {
		return &route.RouteMessage{Type: typ, Addrs: routeTestAddrs(dst, ifp)}
	}
	tests := []struct {
		name string
		msg  route.Message
		want bool
	}{
		{"utun address", addr("utun4"), true},
		{"lo address", addr("lo0"), true},
		{"gif address", addr("gif0"), true},
		{"ipsec address, v1.74 skipped it too", addr("ipsec0"), false},
		{"awdl address, v1.74 skipped it too", addr("awdl0"), false},
		{"en0 address, netmon wakes itself", addr("en0"), false},
		{"utun route add", rt(unix.RTM_ADD, v4, "utun4"), true},
		{"ipsec route add", rt(unix.RTM_ADD, v4, "ipsec0"), true},
		{"utun route delete", rt(unix.RTM_DELETE, v4, "utun4"), true},
		{"en0 route add, netmon wakes itself", rt(unix.RTM_ADD, v4, "en0"), false},
		{"utun RTM_MISS", rt(unix.RTM_MISS, v4, "utun4"), false},
		{"utun link-local route", rt(unix.RTM_ADD, ll, "utun4"), false},
		{"route without interface", rt(unix.RTM_ADD, v4, ""), false},
		{"interface info", &route.InterfaceMessage{Type: unix.RTM_IFINFO, Name: "utun4"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := needsNetmonWake(tc.msg); got != tc.want {
				t.Fatalf("needsNetmonWake() = %v, want %v", got, tc.want)
			}
		})
	}
}

// Close unblocks the pending read and stops the reader goroutine.
func TestRouteSocketWakerClose(t *testing.T) {
	w, err := startRouteSocketWaker(func() {}, t.Logf)
	if err != nil {
		t.Fatalf("startRouteSocketWaker: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-w.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("reader goroutine still running after Close")
	}
}
