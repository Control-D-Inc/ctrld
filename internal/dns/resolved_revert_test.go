//go:build linux && !android && !ts_omit_resolved

package dns

import (
	"context"
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

// fakeBusObject records the DBus methods called on it.
type fakeBusObject struct {
	dbus.BusObject
	err   error
	calls []fakeBusCall
}

type fakeBusCall struct {
	method string
	args   []any
}

func (f *fakeBusObject) CallWithContext(_ context.Context, method string, _ dbus.Flags, args ...any) *dbus.Call {
	f.calls = append(f.calls, fakeBusCall{method: method, args: args})
	return &dbus.Call{Err: f.err}
}

// The run loop's revert calls networkd's RevertLinkDNS for the link only when
// networkd manages it (ctrld#806).
func TestRevertNetworkdLink(t *testing.T) {
	networkd := dbusMethodsFor(dbusNetworkdInterface)

	t.Run("resolved manages link", func(t *testing.T) {
		bus := &fakeBusObject{}
		res := revertNetworkdLink(context.Background(), bus, dbusMethodsFor(dbusResolvedInterface), 7, false)
		if res.handled || res.err != nil {
			t.Fatalf("got %+v, want not handled", res)
		}
		if len(bus.calls) != 0 {
			t.Fatalf("made DBus calls %v on a resolved-managed link", bus.calls)
		}
	})

	t.Run("no connection", func(t *testing.T) {
		res := revertNetworkdLink(context.Background(), nil, networkd, 7, true)
		if !res.handled || res.err == nil {
			t.Fatalf("got %+v, want handled with an error", res)
		}
	})

	t.Run("reverted", func(t *testing.T) {
		bus := &fakeBusObject{}
		res := revertNetworkdLink(context.Background(), bus, networkd, 7, true)
		if !res.handled || res.err != nil {
			t.Fatalf("got %+v, want handled without error", res)
		}
		if len(bus.calls) != 1 {
			t.Fatalf("got %d DBus calls, want 1", len(bus.calls))
		}
		c := bus.calls[0]
		if c.method != "org.freedesktop.network1.Manager.RevertLinkDNS" {
			t.Fatalf("called %q, want networkd's RevertLinkDNS", c.method)
		}
		if len(c.args) != 1 || c.args[0] != 7 {
			t.Fatalf("called with %v, want the link index 7", c.args)
		}
	})

	t.Run("revert failed", func(t *testing.T) {
		want := errors.New("org.freedesktop.network1.LinkNotFound")
		bus := &fakeBusObject{err: want}
		res := revertNetworkdLink(context.Background(), bus, networkd, 7, true)
		if !res.handled || !errors.Is(res.err, want) {
			t.Fatalf("got %+v, want handled with %v", res, want)
		}
	})
}

// Each manager interface has its own method names; networkd reverts a link's
// DNS with RevertLinkDNS, resolved with RevertLink.
func TestDBusMethodsFor(t *testing.T) {
	r := dbusMethodsFor(dbusResolvedInterface)
	n := dbusMethodsFor(dbusNetworkdInterface)
	if r.revertLink != "org.freedesktop.resolve1.Manager.RevertLink" {
		t.Fatalf("resolved revertLink = %q", r.revertLink)
	}
	if n.revertLink != "org.freedesktop.network1.Manager.RevertLinkDNS" {
		t.Fatalf("networkd revertLink = %q", n.revertLink)
	}
	if n.setLinkDNS != "org.freedesktop.network1.Manager.SetLinkDNS" || r.setLinkDNS != "org.freedesktop.resolve1.Manager.SetLinkDNS" {
		t.Fatalf("setLinkDNS = %q / %q", r.setLinkDNS, n.setLinkDNS)
	}
}
