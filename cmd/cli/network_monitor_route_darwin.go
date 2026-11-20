package cli

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"tailscale.com/net/netmon"
)

// startNetmonWaker starts the darwin route socket waker for mon.
func startNetmonWaker(mon *netmon.Monitor, logf func(string, ...any)) (io.Closer, error) {
	return startRouteSocketWaker(mon.Poll, logf)
}

// netmon v1.104 on darwin drops route socket messages that netmon v1.74 used
// to wake on:
//
//   - interface address messages for gif, XHC, anpi, lo and utun;
//   - route messages for llw, awdl, ipsec, gif, XHC, anpi, lo and utun;
//   - RTM_MISS route messages.
//
// So a VPN change that only adds an address or a route on a utun (or ipsec)
// interface no longer wakes netmon. routeSocketWaker reads the route socket
// itself and calls poll for those messages, which makes netmon re-check the
// network state the way v1.74 did. RTM_MISS is still skipped: it fires on
// failed route lookups, scales with traffic and does not change the state.

// v1.74 skipped address messages only for these interfaces.
func netmonV174SkipsAddrInterface(name string) bool {
	switch strings.TrimRight(name, "0123456789") {
	case "llw", "awdl", "ipsec":
		return true
	}
	return false
}

// v1.104 skips address and route messages for these interfaces.
func netmonV1104SkipsInterface(name string) bool {
	switch strings.TrimRight(name, "0123456789") {
	case "llw", "awdl", "ipsec", "gif", "XHC", "anpi", "lo", "utun":
		return true
	}
	return false
}

func routeMessageInterface(addrs []route.Addr) (string, bool) {
	if len(addrs) <= unix.RTAX_IFP {
		return "", false
	}
	la, ok := addrs[unix.RTAX_IFP].(*route.LinkAddr)
	if !ok {
		return "", false
	}
	return la.Name, true
}

func routeMessageDstIsLinkLocal(addrs []route.Addr) bool {
	if len(addrs) <= unix.RTAX_DST {
		return false
	}
	var ip netip.Addr
	switch a := addrs[unix.RTAX_DST].(type) {
	case *route.Inet4Addr:
		ip = netip.AddrFrom4(a.IP)
	case *route.Inet6Addr:
		ip = netip.AddrFrom16(a.IP)
	default:
		return false
	}
	return ip.IsLinkLocalUnicast()
}

// needsNetmonWake reports whether netmon v1.74 woke on msg but netmon v1.104
// skips it.
func needsNetmonWake(msg route.Message) bool {
	switch msg := msg.(type) {
	case *route.InterfaceAddrMessage:
		name, ok := routeMessageInterface(msg.Addrs)
		return ok && !netmonV174SkipsAddrInterface(name) && netmonV1104SkipsInterface(name)
	case *route.RouteMessage:
		if msg.Type == unix.RTM_MISS || routeMessageDstIsLinkLocal(msg.Addrs) {
			return false
		}
		name, ok := routeMessageInterface(msg.Addrs)
		return ok && netmonV1104SkipsInterface(name)
	}
	return false
}

func parseRouteMessages(b []byte) (msgs []route.Message, err error) {
	defer func() {
		// netmon guards ParseRIB the same way.
		if r := recover(); r != nil {
			msgs, err = nil, fmt.Errorf("panic in route.ParseRIB: %v", r)
		}
	}()
	return route.ParseRIB(route.RIBTypeRoute, b)
}

func anyNeedsNetmonWake(msgs []route.Message) bool {
	for _, msg := range msgs {
		if needsNetmonWake(msg) {
			return true
		}
	}
	return false
}

// routeSocketWaker reads its own route socket and wakes netmon for the
// messages netmon v1.104 skips. The socket goes through *os.File, so Close
// unblocks a pending Read and the descriptor is never read after it is reused.
type routeSocketWaker struct {
	f       *os.File
	poll    func()
	logf    func(string, ...any)
	stopped chan struct{} // closed when run returns
}

func startRouteSocketWaker(poll func(), logf func(string, ...any)) (*routeSocketWaker, error) {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	w := &routeSocketWaker{
		f:       os.NewFile(uintptr(fd), "route-socket"),
		poll:    poll,
		logf:    logf,
		stopped: make(chan struct{}),
	}
	go w.run()
	return w, nil
}

func (w *routeSocketWaker) run() {
	defer close(w.stopped)
	var buf [2 << 10]byte
	for {
		n, err := w.f.Read(buf[:])
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return
			}
			w.logf("route socket waker: %v", err)
			time.Sleep(time.Second)
			continue
		}
		msgs, err := parseRouteMessages(buf[:n])
		if err != nil {
			continue
		}
		if anyNeedsNetmonWake(msgs) {
			w.poll()
		}
	}
}

// Close stops the waker. A second call returns os.ErrClosed.
func (w *routeSocketWaker) Close() error {
	return w.f.Close()
}
