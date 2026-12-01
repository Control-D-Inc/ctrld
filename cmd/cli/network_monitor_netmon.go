package cli

import (
	"io"
	"net/netip"
	"runtime"
	"strings"
	"sync"

	"tailscale.com/net/netmon"
	"tailscale.com/util/eventbus"
)

// netmon v1.104 changed its change event: ChangeDelta no longer exports the
// old/new states, it has no Major flag or Monitor, and the monitor caches every
// state instead of only major ones. ctrld's network handling was built on the
// v1.74 contract, so this file keeps that contract on top of the new netmon:
//
//   - a delta has the previous major state (Old), the new state (New), the
//     monitor (Monitor) and TimeJumped;
//   - "major" uses the v1.74 IsMajorChangeFrom rules;
//   - Monitor.InterfaceState returns the last major state;
//   - callbacks run in their own goroutines, as in v1.74.

func init() {
	// netmon v1.104 on darwin leaves utun, lo, gif and some other interfaces
	// out of State.HaveV4/HaveV6 and out of its interface change check.
	// netmon v1.74 counted them, and a VPN utun matters to ctrld. This only
	// covers the state netmon builds. Its darwin route monitor still skips
	// route socket messages for those interfaces; startNetmonWaker covers
	// that part.
	netmon.IsInterestingInterface = nil
}

// networkStateSource reports the monitor's current (last major) state.
// *netmon.Monitor from netmon.NewStatic also implements it.
type networkStateSource interface {
	InterfaceState() *netmon.State
}

// networkChangeDelta describes one network change, like netmon v1.74
// ChangeDelta.
type networkChangeDelta struct {
	// Monitor is the monitor that sent this delta. Nil for a synthetic delta.
	Monitor networkStateSource
	// Old is the last major state before this change, or nil if unknown.
	Old *netmon.State
	// New is the new state. It is never nil for a real delta.
	New *netmon.State
	// Major reports a major change, or a time jump.
	Major bool
	// TimeJumped reports a wall-clock jump, likely a wake from sleep.
	TimeJumped bool
}

// networkChangeFunc is called for each network change.
type networkChangeFunc func(*networkChangeDelta)

// majorChangeMonitor adapts a netmon v1.104 Monitor to the v1.74 contract.
type majorChangeMonitor struct {
	mon    *netmon.Monitor
	bus    *eventbus.Bus
	client *eventbus.Client
	logf   func(string, ...any)
	waker  io.Closer // darwin route socket waker, nil elsewhere

	mu       sync.Mutex
	state    *netmon.State // last major state
	nextID   int
	cbs      map[int]networkChangeFunc
	routeCbs map[int]func()
}

func newMajorChangeMonitor(logf func(string, ...any)) (*majorChangeMonitor, error) {
	bus := eventbus.New()
	mon, err := netmon.New(bus, logf)
	if err != nil {
		bus.Close()
		return nil, err
	}
	m := &majorChangeMonitor{
		mon:      mon,
		bus:      bus,
		logf:     logf,
		state:    mon.InterfaceState(),
		cbs:      map[int]networkChangeFunc{},
		routeCbs: map[int]func(){},
	}
	m.client = bus.Client("ctrld.netmon")
	eventbus.SubscribeFunc(m.client, m.onChange)
	return m, nil
}

// onChange runs on the event bus goroutine, one event at a time.
func (m *majorChangeMonitor) onChange(cd netmon.ChangeDelta) {
	newState := cd.CurrentState()
	if newState == nil {
		return
	}
	m.mu.Lock()
	oldState := m.state
	major := m.IsMajorChangeFrom(oldState, newState)
	if major {
		m.state = newState
	}
	delta := &networkChangeDelta{
		Monitor:    m,
		Old:        oldState,
		New:        newState,
		Major:      major || cd.TimeJumped(),
		TimeJumped: cd.TimeJumped(),
	}
	if cd.TimeJumped() && !major {
		m.logf("time jumped (probably wake from sleep); synthesizing major change event")
	}
	cbs := make([]networkChangeFunc, 0, len(m.cbs))
	for _, cb := range m.cbs {
		cbs = append(cbs, cb)
	}
	m.mu.Unlock()
	for _, cb := range cbs {
		go cb(delta)
	}
}

// InterfaceState returns the last major state.
func (m *majorChangeMonitor) InterfaceState() *netmon.State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// RegisterChangeCallback adds a callback and returns a function to remove it.
func (m *majorChangeMonitor) RegisterChangeCallback(cb networkChangeFunc) func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.nextID
	m.nextID++
	m.cbs[id] = cb
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.cbs, id)
	}
}

// RegisterRouteChangeCallback adds a callback for route table changes, which
// netmon does not report, and returns a function to remove it. Only the darwin
// route socket waker calls it, from its reader goroutine.
func (m *majorChangeMonitor) RegisterRouteChangeCallback(cb func()) func() {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := m.nextID
	m.nextID++
	m.routeCbs[id] = cb
	return func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.routeCbs, id)
	}
}

func (m *majorChangeMonitor) routeChanged() {
	m.mu.Lock()
	cbs := make([]func(), 0, len(m.routeCbs))
	for _, cb := range m.routeCbs {
		cbs = append(cbs, cb)
	}
	m.mu.Unlock()
	for _, cb := range cbs {
		cb()
	}
}

// Start starts the underlying monitor and, on darwin, the route socket waker.
// Without the waker the monitor still runs; it only misses the messages
// netmon v1.104 skips.
func (m *majorChangeMonitor) Start() {
	m.mon.Start()
	w, err := startNetmonWaker(m.mon, m.routeChanged, m.logf)
	if err != nil {
		m.logf("route socket waker not started: %v", err)
		return
	}
	m.mu.Lock()
	m.waker = w
	m.mu.Unlock()
}

// Close stops the waker, the monitor and its event bus.
func (m *majorChangeMonitor) Close() error {
	m.mu.Lock()
	w := m.waker
	m.waker = nil
	m.mu.Unlock()
	if w != nil {
		w.Close()
	}
	err := m.mon.Close()
	m.client.Close()
	m.bus.Close()
	return err
}

// IsMajorChangeFrom reports whether the change from s1 to s2 is major. It is
// netmon v1.74.0 Monitor.IsMajorChangeFrom; ctrld never sets a Tailscale
// interface name, so that check is left out.
func (m *majorChangeMonitor) IsMajorChangeFrom(s1, s2 *netmon.State) bool {
	return isMajorNetworkChange(s1, s2)
}

func isMajorNetworkChange(s1, s2 *netmon.State) bool {
	if s1 == nil && s2 == nil {
		return false
	}
	if s1 == nil || s2 == nil {
		return true
	}
	if s1.HaveV6 != s2.HaveV6 ||
		s1.HaveV4 != s2.HaveV4 ||
		s1.IsExpensive != s2.IsExpensive ||
		s1.DefaultRouteInterface != s2.DefaultRouteInterface ||
		s1.HTTPProxy != s2.HTTPProxy ||
		s1.PAC != s2.PAC {
		return true
	}
	for iname, i := range s1.Interface {
		if !isInterestingNetmonInterface(iname) {
			continue
		}
		i2, ok := s2.Interface[iname]
		if !ok {
			return true
		}
		ips2, ok := s2.InterfaceIPs[iname]
		if !ok {
			return true
		}
		if !i.Equal(i2) || !prefixesMajorEqual(s1.InterfaceIPs[iname], ips2) {
			return true
		}
	}
	// Iterate over s2 in case there is a field in s2 that doesn't exist in s1
	for iname, i := range s2.Interface {
		if !isInterestingNetmonInterface(iname) {
			continue
		}
		i1, ok := s1.Interface[iname]
		if !ok {
			return true
		}
		ips1, ok := s1.InterfaceIPs[iname]
		if !ok {
			return true
		}
		if !i.Equal(i1) || !prefixesMajorEqual(s2.InterfaceIPs[iname], ips1) {
			return true
		}
	}
	return false
}

// isInterestingNetmonInterface is the netmon v1.74.0 interface filter used by
// IsMajorChangeFrom: on darwin it ignored only these interfaces. netmon v1.104
// ignores utun and others too, which would hide VPN changes.
func isInterestingNetmonInterface(name string) bool {
	if runtime.GOOS == "darwin" {
		switch strings.TrimRight(name, "0123456789") {
		case "llw", "awdl", "ipsec":
			return false
		}
	}
	return true
}

// prefixesMajorEqual reports whether a and b are equal after ignoring
// differences in link-local unicast, loopback and multicast addresses. It is
// netmon v1.74.0 prefixesMajorEqual.
func prefixesMajorEqual(a, b []netip.Prefix) bool {
	// trim returns a subslice of p with link local unicast,
	// loopback, and multicast prefixes removed from the front.
	trim := func(p []netip.Prefix) []netip.Prefix {
		for len(p) > 0 {
			a := p[0].Addr()
			if a.IsLinkLocalUnicast() || a.IsLoopback() || a.IsMulticast() {
				p = p[1:]
				continue
			}
			break
		}
		return p
	}
	for {
		a = trim(a)
		b = trim(b)
		if len(a) == 0 || len(b) == 0 {
			return len(a) == 0 && len(b) == 0
		}
		if a[0] != b[0] {
			return false
		}
		a, b = a[1:], b[1:]
	}
}
