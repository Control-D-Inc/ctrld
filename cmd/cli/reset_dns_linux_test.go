package cli

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/Control-D-Inc/ctrld/internal/dns"
)

// resetDNS hands a networkd-managed link back to networkd, which also serves
// router-advertised (RDNSS) servers, and uses the DHCP probe only when
// networkd does not manage the link or the revert fails (ctrld#806).
func TestResetDNSPrefersNetworkdRevert(t *testing.T) {
	for _, c := range []struct {
		name               string
		handled            bool
		revertErr          error
		wantDHCP, wantWait bool
	}{
		{name: "networkd link reverted", handled: true, wantWait: true},
		{name: "resolved-managed link", handled: false, wantDHCP: true},
		{name: "networkd revert failed", handled: true, revertErr: errors.New("dbus: timeout"), wantDHCP: true},
		{name: "configurator unavailable", handled: false, revertErr: errors.New("no iface"), wantDHCP: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubResetDNSSeams(t)
			var dhcp, waited bool
			var waitedBefore []string
			linkDNSFn = func(string) []string { return []string{"127.0.0.1"} }
			revertNetworkdLinkDNSFn = func(*net.Interface) (bool, error) { return c.handled, c.revertErr }
			waitForLinkDNSFn = func(_ *net.Interface, before []string, _ time.Duration) {
				waited, waitedBefore = true, before
			}
			resetDNSFromDHCPFn = func(*net.Interface) error { dhcp = true; return nil }

			if err := resetDNS(&net.Interface{Name: "eth0"}); err != nil {
				t.Fatalf("resetDNS: %v", err)
			}
			if dhcp != c.wantDHCP || waited != c.wantWait {
				t.Fatalf("DHCP probe=%v (want %v), waited for link DNS=%v (want %v)", dhcp, c.wantDHCP, waited, c.wantWait)
			}
			// The wait must compare against the link's DNS from before the
			// revert, read while ctrld's listener was still set.
			if c.wantWait && !slices.Equal(waitedBefore, []string{"127.0.0.1"}) {
				t.Fatalf("wait got before=%v, want the pre-revert [127.0.0.1]", waitedBefore)
			}
		})
	}
}

// A DHCP probe failure after a failed revert is still reported.
func TestResetDNSReportsDHCPFailure(t *testing.T) {
	stubResetDNSSeams(t)
	linkDNSFn = func(string) []string { return nil }
	revertNetworkdLinkDNSFn = func(*net.Interface) (bool, error) { return false, nil }
	want := errors.New("nclient4.Request: timeout")
	resetDNSFromDHCPFn = func(*net.Interface) error { return want }
	if err := resetDNS(&net.Interface{Name: "eth0"}); !errors.Is(err, want) {
		t.Fatalf("err = %v, want %v", err, want)
	}
}

// Right after RevertLinkDNS, resolved can still show ctrld's listener: the
// wait must not stop on it, or the nameserver read that follows picks up
// ctrld's own address instead of the network's servers.
func TestLinkDNSSettled(t *testing.T) {
	listener := []string{"127.0.0.1"}
	for _, c := range []struct {
		name        string
		before, now []string
		want        bool
	}{
		{name: "listener still shown", before: listener, now: listener, want: false},
		{name: "IPv6 listener still shown", before: []string{"::1"}, now: []string{"::1"}, want: false},
		{name: "listener next to network server", before: listener, now: []string{"127.0.0.1", "fd66:6:6::1"}, want: false},
		{name: "network RDNSS server", before: listener, now: []string{"fd66:6:6::1"}, want: true},
		{name: "network dual-stack servers", before: listener, now: []string{"172.16.66.1", "fd66:7:7::1"}, want: true},
		{name: "listener gone, network has none", before: listener, now: nil, want: true},
		{name: "already empty, still empty", before: nil, now: nil, want: false},
		{name: "already empty, servers shown", before: nil, now: []string{"192.168.77.1"}, want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := linkDNSSettled(c.before, c.now); got != c.want {
				t.Fatalf("linkDNSSettled(%v, %v) = %v, want %v", c.before, c.now, got, c.want)
			}
		})
	}
}

// waitForLinkDNS keeps reading past the stale listener and returns once the
// network's server shows, well before the bound.
func TestWaitForLinkDNSSkipsStaleListener(t *testing.T) {
	stubResetDNSSeams(t)
	reads := [][]string{{"127.0.0.1"}, {"127.0.0.1"}, {"fd66:6:6::1"}}
	var n int
	linkDNSFn = func(string) []string {
		ns := reads[min(n, len(reads)-1)]
		n++
		return ns
	}
	start := time.Now()
	waitForLinkDNS(&net.Interface{Name: "eth0"}, []string{"127.0.0.1"}, 5*time.Second)
	if n != len(reads) {
		t.Fatalf("read link DNS %d times, want %d (stop on the first non-loopback read)", n, len(reads))
	}
	if d := time.Since(start); d >= 2*time.Second {
		t.Fatalf("wait took %v; it should return once the network server shows", d)
	}
}

// A link whose network announces no server returns at once after the listener
// disappears instead of waiting out the bound (one per NIC in multi-NIC mode).
func TestWaitForLinkDNSNoServerReturnsWithoutBound(t *testing.T) {
	stubResetDNSSeams(t)
	var n int
	linkDNSFn = func(string) []string { n++; return nil }
	start := time.Now()
	waitForLinkDNS(&net.Interface{Name: "eth0"}, []string{"127.0.0.1"}, 5*time.Second)
	if n != 1 {
		t.Fatalf("read link DNS %d times, want 1", n)
	}
	if d := time.Since(start); d >= time.Second {
		t.Fatalf("wait took %v; it should not wait out the bound", d)
	}
}

// A listener that never goes away is bounded by max.
func TestWaitForLinkDNSBounded(t *testing.T) {
	stubResetDNSSeams(t)
	linkDNSFn = func(string) []string { return []string{"127.0.0.1"} }
	start := time.Now()
	waitForLinkDNS(&net.Interface{Name: "eth0"}, []string{"127.0.0.1"}, 300*time.Millisecond)
	if d := time.Since(start); d < 300*time.Millisecond || d > 2*time.Second {
		t.Fatalf("wait took %v, want about the 300ms bound", d)
	}
}

type fakeLinkConfigurator struct {
	dns.OSConfigurator
	closed bool
}

func (f *fakeLinkConfigurator) Close() error { f.closed = true; return nil }

type fakeNetworkdConfigurator struct {
	fakeLinkConfigurator
	handled bool
	err     error
	calls   int
}

func (f *fakeNetworkdConfigurator) RevertNetworkdLinkDNS() (bool, error) {
	f.calls++
	return f.handled, f.err
}

// revertNetworkdLinkDNS uses the configurator's revert only when it has one,
// passes its result through, and always closes the configurator.
func TestRevertNetworkdLinkDNS(t *testing.T) {
	iface := &net.Interface{Name: "eth0"}

	t.Run("configurator without revert", func(t *testing.T) {
		stubResetDNSSeams(t)
		f := &fakeLinkConfigurator{}
		newLinkConfiguratorFn = func(func(string, ...any), string) (dns.OSConfigurator, error) { return f, nil }
		handled, err := revertNetworkdLinkDNS(iface)
		if handled || err != nil {
			t.Fatalf("got (%v, %v), want (false, nil)", handled, err)
		}
		if !f.closed {
			t.Fatal("configurator not closed")
		}
	})

	for _, c := range []struct {
		name    string
		handled bool
		err     error
	}{
		{name: "networkd reverted", handled: true},
		{name: "networkd revert failed", handled: true, err: errors.New("dbus: timeout")},
		{name: "resolved manages link", handled: false},
	} {
		t.Run(c.name, func(t *testing.T) {
			stubResetDNSSeams(t)
			f := &fakeNetworkdConfigurator{handled: c.handled, err: c.err}
			newLinkConfiguratorFn = func(func(string, ...any), string) (dns.OSConfigurator, error) { return f, nil }
			handled, err := revertNetworkdLinkDNS(iface)
			if handled != c.handled || !errors.Is(err, c.err) {
				t.Fatalf("got (%v, %v), want (%v, %v)", handled, err, c.handled, c.err)
			}
			if f.calls != 1 || !f.closed {
				t.Fatalf("revert calls=%d closed=%v, want 1 and true", f.calls, f.closed)
			}
		})
	}

	t.Run("configurator error", func(t *testing.T) {
		stubResetDNSSeams(t)
		want := errors.New("no such interface")
		newLinkConfiguratorFn = func(func(string, ...any), string) (dns.OSConfigurator, error) { return nil, want }
		if handled, err := revertNetworkdLinkDNS(iface); handled || !errors.Is(err, want) {
			t.Fatalf("got (%v, %v), want (false, %v)", handled, err, want)
		}
	})
}

func stubResetDNSSeams(t *testing.T) {
	t.Helper()
	oldRevert, oldWait, oldDHCP := revertNetworkdLinkDNSFn, waitForLinkDNSFn, resetDNSFromDHCPFn
	oldLinkDNS, oldConfigurator := linkDNSFn, newLinkConfiguratorFn
	t.Cleanup(func() {
		revertNetworkdLinkDNSFn, waitForLinkDNSFn, resetDNSFromDHCPFn = oldRevert, oldWait, oldDHCP
		linkDNSFn, newLinkConfiguratorFn = oldLinkDNS, oldConfigurator
	})
}
