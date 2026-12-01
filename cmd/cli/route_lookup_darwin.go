package cli

import (
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/route"
)

// tailscaleResolverInterfacesFn looks up the interface of each Tailscale route
// resolver; tests replace it.
var tailscaleResolverInterfacesFn = routeInterfacesForAddrs

// routeLookupTimeout bounds one route table lookup. The lookups run on the
// network change path, so they must never stall it.
const routeLookupTimeout = 500 * time.Millisecond

// routeLookupSeq numbers the RTM_GET requests of this process, so a reply can
// be told apart from other messages on the routing socket.
var routeLookupSeq atomic.Int32

// routeInterfacesForAddrs asks the kernel route table which interface reaches
// each IPv4 address, the answer "route -n get" prints, without a subprocess.
// An address that cannot be looked up is left out of the result.
func routeInterfacesForAddrs(addrs []netip.Addr) map[netip.Addr]string {
	out := make(map[netip.Addr]string, len(addrs))
	if len(addrs) == 0 {
		return out
	}
	fd, err := syscall.Socket(syscall.AF_ROUTE, syscall.SOCK_RAW, syscall.AF_UNSPEC)
	if err != nil {
		mainLog.Load().Debug().Err(err).Msg("route lookup: could not open the routing socket")
		return out
	}
	defer syscall.Close(fd)
	tv := syscall.NsecToTimeval(routeLookupTimeout.Nanoseconds())
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	pid := os.Getpid()
	for _, addr := range addrs {
		if !addr.Is4() {
			continue
		}
		index, err := routeLookupIndex(fd, pid, addr)
		if err != nil {
			mainLog.Load().Debug().Err(err).Msgf("route lookup for %s failed", addr)
			continue
		}
		out[addr] = routeInterfaceNameFn(index)
	}
	return out
}

// routeLookupIndex sends one RTM_GET for addr and returns the interface index
// of the route the kernel picks.
func routeLookupIndex(fd, pid int, addr netip.Addr) (int, error) {
	seq := int(routeLookupSeq.Add(1))
	req := &route.RouteMessage{
		Version: syscall.RTM_VERSION,
		Type:    syscall.RTM_GET,
		Flags:   syscall.RTF_UP | syscall.RTF_HOST,
		ID:      uintptr(pid),
		Seq:     seq,
		Addrs: []route.Addr{
			syscall.RTAX_DST:     &route.Inet4Addr{IP: addr.As4()},
			syscall.RTAX_GATEWAY: nil,
			syscall.RTAX_NETMASK: nil,
			syscall.RTAX_GENMASK: nil,
			syscall.RTAX_IFP:     &route.LinkAddr{},
		},
	}
	b, err := req.Marshal()
	if err != nil {
		return 0, err
	}
	if _, err := syscall.Write(fd, b); err != nil {
		return 0, err
	}
	buf := make([]byte, 2048)
	deadline := time.Now().Add(routeLookupTimeout)
	for time.Now().Before(deadline) {
		n, err := syscall.Read(fd, buf)
		if err != nil {
			return 0, err
		}
		index, ok := routeLookupReply(buf[:n], pid, seq)
		if ok {
			return index, nil
		}
	}
	return 0, errors.New("no RTM_GET reply")
}

// routeLookupReply returns the interface index of the RTM_GET reply that
// matches pid and seq. Other messages on the socket give false.
func routeLookupReply(b []byte, pid, seq int) (int, bool) {
	messages, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return 0, false
	}
	for _, message := range messages {
		reply, ok := message.(*route.RouteMessage)
		if !ok || reply.Type != syscall.RTM_GET || reply.ID != uintptr(pid) || reply.Seq != seq {
			continue
		}
		if reply.Err != nil {
			return 0, false
		}
		if len(reply.Addrs) > syscall.RTAX_IFP {
			if link, ok := reply.Addrs[syscall.RTAX_IFP].(*route.LinkAddr); ok && link.Index != 0 {
				return link.Index, true
			}
		}
		return reply.Index, reply.Index != 0
	}
	return 0, false
}
