package cli

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/netmon"
)

func adapterTestState(ifaceUp bool, prefixes ...string) *netmon.State {
	flags := net.Flags(0)
	if ifaceUp {
		flags = net.FlagUp
	}
	st := &netmon.State{
		Interface:             map[string]netmon.Interface{"en0": {Interface: &net.Interface{Name: "en0", Flags: flags}}},
		InterfaceIPs:          map[string][]netip.Prefix{},
		DefaultRouteInterface: "en0",
		HaveV4:                true,
	}
	for _, p := range prefixes {
		st.InterfaceIPs["en0"] = append(st.InterfaceIPs["en0"], netip.MustParsePrefix(p))
	}
	return st
}

// The adapter keeps the netmon v1.74 contract: Old is the last major state,
// only a major change moves it, and a time jump is reported as major.
func TestMajorChangeMonitorKeepsV174Contract(t *testing.T) {
	s0 := adapterTestState(true, "192.0.2.10/24")
	m := &majorChangeMonitor{state: s0, cbs: map[int]networkChangeFunc{}, logf: t.Logf}
	got := make(chan *networkChangeDelta, 1)
	m.RegisterChangeCallback(func(d *networkChangeDelta) { got <- d })

	deliver := func(old, new *netmon.State, jump bool) *networkChangeDelta {
		t.Helper()
		var dur int64
		if jump {
			dur = 1
		}
		cd, err := netmon.NewChangeDelta(old, new, time.Duration(dur), true)
		if err != nil {
			t.Fatal(err)
		}
		m.onChange(*cd)
		return <-got
	}

	// A link-local address change is minor: Old and the cached state stay.
	minor := adapterTestState(true, "192.0.2.10/24", "fe80::1/64")
	d := deliver(s0, minor, false)
	if d.Major || d.Old != s0 || d.New != minor || m.InterfaceState() != s0 {
		t.Fatalf("minor change: major=%v old=%p new=%p cached=%p", d.Major, d.Old, d.New, m.InterfaceState())
	}
	if d.Monitor != m {
		t.Fatal("delta has no monitor")
	}

	// A routable address change is major: the cached state moves.
	major := adapterTestState(true, "192.0.2.20/24")
	d = deliver(minor, major, false)
	if !d.Major || d.Old != s0 || m.InterfaceState() != major {
		t.Fatalf("major change: major=%v old=%p cached=%p", d.Major, d.Old, m.InterfaceState())
	}

	// A time jump without a state change is major, as in v1.74.
	same := adapterTestState(true, "192.0.2.20/24")
	d = deliver(major, same, true)
	if !d.Major || !d.TimeJumped {
		t.Fatalf("time jump: major=%v jumped=%v", d.Major, d.TimeJumped)
	}
}

func TestIsMajorNetworkChange(t *testing.T) {
	base := adapterTestState(true, "192.0.2.10/24")
	for _, tc := range []struct {
		name string
		s2   *netmon.State
		want bool
	}{
		{"same", adapterTestState(true, "192.0.2.10/24"), false},
		{"link-local only", adapterTestState(true, "192.0.2.10/24", "fe80::1/64"), false},
		{"address changed", adapterTestState(true, "192.0.2.11/24"), true},
		{"interface down", adapterTestState(false, "192.0.2.10/24"), true},
		{"nil", nil, true},
	} {
		if got := isMajorNetworkChange(base, tc.s2); got != tc.want {
			t.Errorf("%s: isMajorNetworkChange = %v, want %v", tc.name, got, tc.want)
		}
	}
}
