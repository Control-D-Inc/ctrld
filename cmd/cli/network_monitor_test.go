package cli

import (
	"net"
	"testing"

	ctrld "github.com/Control-D-Inc/ctrld"
	"tailscale.com/net/netmon"
)

type sourceTestMonitor struct {
	callback networkChangeFunc
	started  bool
}

func (*sourceTestMonitor) Close() error { return nil }

func (m *sourceTestMonitor) RegisterChangeCallback(fn networkChangeFunc) func() {
	m.callback = fn
	return func() {}
}
func (*sourceTestMonitor) IsMajorChangeFrom(*netmon.State, *netmon.State) bool { return true }
func (m *sourceTestMonitor) Start()                                            { m.started = true }

func TestNetworkMonitorRegistersSourceCleanup(t *testing.T) {
	sourceTestGlobals(t)
	old := newNetworkChangeMonitorFn
	t.Cleanup(func() { newNetworkChangeMonitorFn = old })
	mon := &sourceTestMonitor{}
	newNetworkChangeMonitorFn = func(func(string, ...any)) (networkChangeMonitor, error) { return mon, nil }
	ctrld.SetDefaultLocalIPv4(net.ParseIP("192.0.2.10"))
	ctrld.SetDefaultLocalIPv6(net.ParseIP("2001:db8::10"))
	calls := 0
	networkChangeReconcileFn = func(*prog, uint64) {
		calls++
		if ctrld.GetDefaultLocalIPv4() != nil {
			t.Fatal("departed IPv4 survived to reconciliation")
		}
	}
	p := &prog{cfg: &ctrld.Config{}, dnsInterceptState: &interceptStateStub{}}
	if err := p.monitorNetworkChanges(); err != nil {
		t.Fatal(err)
	}
	if !mon.started || mon.callback == nil {
		t.Fatal("monitor did not register/start")
	}
	mon.callback(&networkChangeDelta{
		Old: sourceTestState("en0", true, "192.0.2.10/24", "2001:db8::10/64"),
		New: sourceTestState("en0", true, "2001:db8::10/64"),
	})
	if calls != 1 {
		t.Fatalf("registered callback never reached source reconciliation: %d", calls)
	}
}

// The monitor hands route table changes, which netmon does not report, to
// every registered route callback until it is removed.
func TestMajorChangeMonitorRouteCallbacks(t *testing.T) {
	m := &majorChangeMonitor{cbs: map[int]networkChangeFunc{}, routeCbs: map[int]func(){}}
	var a, b int
	removeA := m.RegisterRouteChangeCallback(func() { a++ })
	m.RegisterRouteChangeCallback(func() { b++ })
	m.routeChanged()
	removeA()
	m.routeChanged()
	if a != 1 || b != 2 {
		t.Fatalf("route callbacks ran a=%d b=%d, want a=1 b=2", a, b)
	}
	var _ routeChangeNotifier = m
}
