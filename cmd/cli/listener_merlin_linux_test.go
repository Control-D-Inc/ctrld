package cli

import (
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/router/merlin"
)

// stubListenerBinds makes every address bindable and records the addresses
// the listener probe tried, in order.
func stubListenerBinds(t *testing.T) *[]string {
	t.Helper()
	oldPacket, oldListen := listenerListenPacket, listenerListen
	t.Cleanup(func() { listenerListenPacket, listenerListen = oldPacket, oldListen })
	var mu sync.Mutex
	var tried []string
	listenerListenPacket = func(_, addr string) (net.PacketConn, error) {
		mu.Lock()
		tried = append(tried, addr)
		mu.Unlock()
		return nil, nil
	}
	listenerListen = func(_, _ string) (net.Listener, error) { return nil, nil }
	return &tried
}

func stubListenerRouter(t *testing.T, name string) {
	t.Helper()
	old := listenerRouterName
	t.Cleanup(func() { listenerRouterName = old })
	listenerRouterName = func() string { return name }
}

func stubListenerModes(t *testing.T, uid string) {
	t.Helper()
	stubProvisionGlobals(t)
	oldIsMobile, oldIntercept, oldNextdns := isMobile, interceptMode, nextdns
	t.Cleanup(func() { isMobile, interceptMode, nextdns = oldIsMobile, oldIntercept, oldNextdns })
	isMobile = func() bool { return false }
	cdUID, nextdns, interceptMode = uid, "", "off"
}

// On Merlin, dnsmasq owns port 53 and forwards to ctrld. A dnsmasq restart
// during ctrld startup frees port 53 for a moment. ctrld must not take it,
// or the restarted dnsmasq cannot bind and the LAN loses DNS and DHCP.
func TestTryUpdateListenerConfigMerlinNeverPicksPort53(t *testing.T) {
	for _, uid := range []string{"testuid", ""} {
		name := "Control D mode"
		if uid == "" {
			name = "config file without listener address"
		}
		t.Run(name, func(t *testing.T) {
			stubListenerModes(t, uid)
			stubListenerRouter(t, merlin.Name)
			tried := stubListenerBinds(t)
			cfg := &ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{"0": {}}}

			_, ok := tryUpdateListenerConfig(cfg, nil, nil, true)

			if !ok {
				t.Fatal("tryUpdateListenerConfig ok = false, want true")
			}
			lc := cfg.Listener["0"]
			if lc.IP != "0.0.0.0" || lc.Port != 5354 {
				t.Fatalf("listener = %s:%d, want 0.0.0.0:5354", lc.IP, lc.Port)
			}
			if lc.IsDirectDnsListener() {
				t.Fatal("listener is a direct DNS listener, Merlin setup would skip dnsmasq")
			}
			if want := []string{"0.0.0.0:5354"}; len(*tried) != 1 || (*tried)[0] != want[0] {
				t.Fatalf("tried %v, want %v", *tried, want)
			}
		})
	}
}

// If port 5354 is taken on Merlin, the probe must fall back to a random port,
// never to port 53.
func TestTryUpdateListenerConfigMerlinFallbackSkipsPort53(t *testing.T) {
	stubListenerModes(t, "testuid")
	stubListenerRouter(t, merlin.Name)
	tried := stubListenerBinds(t)
	busy := errors.New("address in use")
	listenerListenPacket = func(_, addr string) (net.PacketConn, error) {
		*tried = append(*tried, addr)
		_, port, _ := net.SplitHostPort(addr)
		if port == "5354" {
			return nil, busy
		}
		return nil, nil
	}
	cfg := &ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{"0": {}}}

	_, ok := tryUpdateListenerConfig(cfg, nil, nil, true)

	if !ok {
		t.Fatal("tryUpdateListenerConfig ok = false, want true")
	}
	for _, addr := range *tried {
		if _, port, _ := net.SplitHostPort(addr); port == "53" {
			t.Fatalf("probe tried %s; tried %v", addr, *tried)
		}
	}
	if lc := cfg.Listener["0"]; lc.Port == 53 || lc.Port == 5354 {
		t.Fatalf("listener port = %d, want a random port", lc.Port)
	}
}

// An address set in the config is the user's choice, including a direct
// listener on port 53 that replaces dnsmasq.
func TestTryUpdateListenerConfigMerlinKeepsExplicitPort53(t *testing.T) {
	stubListenerModes(t, "")
	stubListenerRouter(t, merlin.Name)
	tried := stubListenerBinds(t)
	cfg := &ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{"0": {IP: "0.0.0.0", Port: 53}}}

	_, ok := tryUpdateListenerConfig(cfg, nil, nil, true)

	if !ok {
		t.Fatal("tryUpdateListenerConfig ok = false, want true")
	}
	if lc := cfg.Listener["0"]; lc.IP != "0.0.0.0" || lc.Port != 53 {
		t.Fatalf("listener = %s:%d, want 0.0.0.0:53", lc.IP, lc.Port)
	}
	if len(*tried) != 1 || (*tried)[0] != "0.0.0.0:53" {
		t.Fatalf("tried %v, want [0.0.0.0:53]", *tried)
	}
}

// Other routers keep the existing order: port 53 first.
func TestTryUpdateListenerConfigOtherRouterTriesPort53First(t *testing.T) {
	stubListenerModes(t, "testuid")
	stubListenerRouter(t, "openwrt")
	tried := stubListenerBinds(t)
	cfg := &ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{"0": {}}}

	_, ok := tryUpdateListenerConfig(cfg, nil, nil, true)

	if !ok {
		t.Fatal("tryUpdateListenerConfig ok = false, want true")
	}
	if lc := cfg.Listener["0"]; lc.IP != "0.0.0.0" || lc.Port != 53 {
		t.Fatalf("listener = %s:%d, want 0.0.0.0:53", lc.IP, lc.Port)
	}
	if len(*tried) != 1 || (*tried)[0] != "0.0.0.0:53" {
		t.Fatalf("tried %v, want [0.0.0.0:53]", *tried)
	}
}
