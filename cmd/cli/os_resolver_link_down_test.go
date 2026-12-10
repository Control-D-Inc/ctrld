package cli

import (
	"slices"
	"testing"
	"time"

	"tailscale.com/net/netmon"
)

func TestLostUsableLink(t *testing.T) {
	valid := map[string]struct{}{"wlan0": {}, "usb0": {}}
	both := orderTestState("usb0", "", map[string][]string{
		"wlan0": {"10.10.10.143/24"}, "usb0": {"10.225.66.248/24"},
	}, nil)
	for _, tc := range []struct {
		name  string
		after *netmon.State
		want  bool
	}{
		{"wlan0 down", orderTestState("usb0", "", map[string][]string{
			"wlan0": {"10.10.10.143/24"}, "usb0": {"10.225.66.248/24"},
		}, map[string]bool{"wlan0": true}), true},
		{"wlan0 gone", orderTestState("usb0", "", map[string][]string{
			"usb0": {"10.225.66.248/24"},
		}, nil), true},
		{"wlan0 keeps only link-local", orderTestState("usb0", "", map[string][]string{
			"wlan0": {"fe80::1/64"}, "usb0": {"10.225.66.248/24"},
		}, nil), true},
		{"nothing changed", both, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := lostUsableLink(both, tc.after, valid); got != tc.want {
				t.Fatalf("lostUsableLink = %v, want %v", got, tc.want)
			}
		})
	}
	// A link that had no usable address loses nothing.
	idle := orderTestState("usb0", "", map[string][]string{"wlan0": {"fe80::1/64"}, "usb0": {"10.225.66.248/24"}}, nil)
	down := orderTestState("usb0", "", map[string][]string{"wlan0": {"fe80::1/64"}, "usb0": {"10.225.66.248/24"}}, map[string]bool{"wlan0": true})
	if lostUsableLink(idle, down, valid) {
		t.Fatal("a link without a usable address counted as lost")
	}
	// A virtual link is not a valid interface.
	if lostUsableLink(both, orderTestState("usb0", "", map[string][]string{"usb0": {"10.225.66.248/24"}}, nil), map[string]struct{}{"usb0": {}}) {
		t.Fatal("an interface outside the valid set counted as lost")
	}
}

// The #779 field sequence: the USB tether already holds the default route,
// then Wi-Fi goes down. handleNetworkChange still ignores the change, but it
// must re-read the OS resolver, so the Wi-Fi network's nameservers go.
func TestIgnoredLinkDownReadsOSResolver(t *testing.T) {
	h := newNetworkEventsHarness(t, "wlan0", "usb0")
	reads := 0
	linkDownOSResolverReadFn = func(*prog) { reads++ } // restored by the harness
	before := orderTestState("usb0", "", map[string][]string{
		"wlan0": {"10.10.10.143/24"}, "usb0": {"10.225.66.248/24"},
	}, nil)
	after := orderTestState("usb0", "", map[string][]string{
		"wlan0": {"10.10.10.143/24"}, "usb0": {"10.225.66.248/24"},
	}, map[string]bool{"wlan0": true})

	h.handle(before, after, false)

	if h.reconciled != 0 {
		t.Fatalf("the link-down change was accepted (%d reconciles), want it ignored", h.reconciled)
	}
	if reads != 1 {
		t.Fatalf("OS resolver reads = %d, want 1", reads)
	}

	// An ignored change that loses no link reads nothing.
	reads = 0
	h.handle(after, after, false)
	if reads != 0 {
		t.Fatalf("OS resolver reads after an unchanged state = %d, want 0", reads)
	}
}

// The link-down read happens at once and again after the recheck delay, both
// with the link_down reason, and a read that finds nameservers clears the
// stale mark.
func TestReadOSResolverAfterLinkDown(t *testing.T) {
	captureDebugMainLog(t)
	oldQuick, oldAfter := initializeOsResolverQuick, linkDownOSResolverAfterFn
	t.Cleanup(func() { initializeOsResolverQuick, linkDownOSResolverAfterFn = oldQuick, oldAfter })
	var reasons []string
	initializeOsResolverQuick = func(reason string) []string {
		reasons = append(reasons, reason)
		return []string{"10.225.66.179:53"}
	}
	var delay time.Duration
	linkDownOSResolverAfterFn = func(d time.Duration, f func()) *time.Timer {
		delay = d
		f()
		return nil
	}
	p := &prog{}
	p.markOSResolverStale()

	p.readOSResolverAfterLinkDown()

	if want := []string{osResolverReasonLinkDown, osResolverReasonLinkDown}; !slices.Equal(reasons, want) {
		t.Fatalf("reads = %v, want %v", reasons, want)
	}
	if delay != linkDownOSResolverRecheck {
		t.Fatalf("recheck delay = %v, want %v", delay, linkDownOSResolverRecheck)
	}
	if p.osResolverStale() {
		t.Fatal("the OS resolver is still stale after a read found nameservers")
	}
}
