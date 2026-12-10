package cli

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
)

// echoOptionsUpstream starts a DNS server that answers each A query with
// 192.0.2.30 and copies every EDNS0 option of the query into its reply, as
// the Control D resolver does with the dnsmasq MAC option. It records the MAC
// option of the last query it received.
func echoOptionsUpstream(t *testing.T, lastMac *atomic.Value) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		answer := new(dns.Msg)
		answer.SetReply(m)
		if rr, err := dns.NewRR(m.Question[0].Name + " 60 IN A 192.0.2.30"); err == nil {
			answer.Answer = append(answer.Answer, rr)
		}
		if opt := m.IsEdns0(); opt != nil {
			answer.SetEdns0(opt.UDPSize(), opt.Do())
			answer.IsEdns0().Option = append(answer.IsEdns0().Option, opt.Option...)
			if mac := macOption(m); mac != "" {
				lastMac.Store(mac)
			}
		}
		_ = w.WriteMsg(answer)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// macOption returns the dnsmasq MAC option of msg, or "" if it has none.
func macOption(msg *dns.Msg) string {
	if opt := msg.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if e, ok := o.(*dns.EDNS0_LOCAL); ok && e.Code == EDNS0_OPTION_MAC {
				return net.HardwareAddr(e.Data).String()
			}
		}
	}
	return ""
}

// macQuery returns an A query for name. mac adds the dnsmasq MAC option, and
// edns adds an OPT record.
func macQuery(name string, edns bool, mac net.HardwareAddr) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	if edns {
		m.SetEdns0(1232, false)
		if mac != nil {
			m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: EDNS0_OPTION_MAC, Data: mac})
		}
	}
	return m
}

// The A/B/C/D sequence of issue #783, through a real listener, with the cache
// on and off: client A and client B send their MAC, client C sends EDNS with
// no MAC, and client D sends no EDNS. No reply carries a MAC option, D's reply
// has no OPT record, and ctrld still forwards each client's MAC to the
// upstream. The run sets package globals, so each case runs in a subprocess.
func TestReplyHasNoMacOption(t *testing.T) {
	const env = "CTRLD_TEST_REPLY_MAC_OPTION"
	mode := os.Getenv(env)
	if mode == "" {
		for _, mode := range []string{"cache", "nocache"} {
			t.Run(mode, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReplyHasNoMacOption$", "-test.v")
				cmd.Env = append(os.Environ(), env+"="+mode)
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "%s", out)
			})
		}
		return
	}
	defer func() {
		if t.Failed() {
			t.Log(logOutput.String())
		}
	}()

	isMobile = func() bool { return true }
	cdUID = ""
	iface = ""
	monitorNetworkChangesFn = func(*prog) error { return nil }
	var postCalls atomic.Int32
	postRunFn = func(*prog) { postCalls.Add(1) }

	dir := t.TempDir()
	managedConfigMarkerPath = func() string { return filepath.Join(dir, managedConfigMarkerFile) }
	provisionResultPath = func() string { return filepath.Join(dir, provisionResultFileName) }

	var lastMac atomic.Value
	upstream := echoOptionsUpstream(t, &lastMac)
	port := freeLocalPort(t)
	cacheEnable := strconv.FormatBool(mode == "cache")
	configText := "[service]\nlog_path = '" + filepath.Join(dir, "ctrld.log") + "'\n" +
		"cache_enable = " + cacheEnable + "\ncache_size = 64\n" +
		"[network.0]\ncidrs = [\"127.0.0.0/8\"]\n" +
		"[upstream.0]\ntype = \"legacy\"\nendpoint = \"" + upstream + "\"\n" +
		"[listener.0]\nip = \"127.0.0.1\"\nport = " + strconv.Itoa(port) + "\n"
	cfg = parseTestConfig(t, configText)
	configFile := filepath.Join(dir, "ctrld.toml")
	require.NoError(t, os.WriteFile(configFile, []byte(configText), 0o600))
	configPath = configFile

	p := &prog{
		cfg: &cfg, waitCh: make(chan struct{}), stopCh: make(chan struct{}), runAbortCh: make(chan struct{}),
		runDone: make(chan struct{}), dnsWatcherStopCh: make(chan struct{}), apiReloadCh: make(chan *ctrld.Config),
		reloadCh:         make(chan struct{}),
		reloadDoneCh:     make(chan reloadDone, 1),
		apiForceReloadCh: make(chan struct{}),
	}
	close(p.waitCh)
	require.NoError(t, p.Start(nil))
	require.Eventually(t, func() bool { return postCalls.Load() == 1 }, 3*time.Second, time.Millisecond)

	macA := net.HardwareAddr{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}
	macB := net.HardwareAddr{0xbb, 0xbb, 0xbb, 0xbb, 0xbb, 0xbb}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for _, proto := range []string{"udp", "tcp"} {
		name := "mac-" + proto + ".test."
		exchange := func(m *dns.Msg) *dns.Msg {
			t.Helper()
			answer, _, err := (&dns.Client{Net: proto, Timeout: 5 * time.Second}).Exchange(m, addr)
			require.NoError(t, err)
			require.Len(t, answer.Answer, 1)
			return answer
		}

		a := exchange(macQuery(name, true, macA))
		require.Equal(t, macA.String(), lastMac.Load(), "%s: ctrld must forward client A's MAC to the upstream", proto)
		require.NotNil(t, a.IsEdns0(), "%s: A sent EDNS", proto)
		require.Empty(t, macOption(a), "%s: reply to A", proto)

		b := exchange(macQuery(name, true, macB))
		if mode == "nocache" {
			require.Equal(t, macB.String(), lastMac.Load(), "%s: ctrld must forward client B's MAC to the upstream", proto)
		}
		require.Empty(t, macOption(b), "%s: reply to B", proto)

		c := exchange(macQuery(name, true, nil))
		require.NotNil(t, c.IsEdns0(), "%s: C sent EDNS", proto)
		require.Empty(t, macOption(c), "%s: reply to C", proto)

		d := exchange(macQuery(name, false, nil))
		require.Nil(t, d.IsEdns0(), "%s: D sent no EDNS, so its reply must have no OPT record", proto)
	}

	close(p.stopCh)
	finished := make(chan struct{})
	go func() { p.finishRun(); close(finished) }()
	awaitShutdown(t, p.runDone)
	awaitShutdown(t, finished)
}

// clientReply removes the MAC option and, for a query with no OPT record, the
// OPT record, and leaves the answer it was given unchanged.
func TestClientReply(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}
	answerWith := func() *dns.Msg {
		req := macQuery("example.org.", true, mac)
		answer := new(dns.Msg)
		answer.SetReply(req)
		answer.SetEdns0(1232, false)
		answer.IsEdns0().Option = append(answer.IsEdns0().Option,
			&dns.EDNS0_LOCAL{Code: EDNS0_OPTION_MAC, Data: mac},
			&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})
		return answer
	}

	t.Run("EDNS query", func(t *testing.T) {
		answer := answerWith()
		before := answer.String()
		reply := clientReply(macQuery("example.org.", true, nil), answer)
		require.Empty(t, macOption(reply))
		require.Len(t, reply.IsEdns0().Option, 1, "the other options stay")
		require.Equal(t, before, answer.String(), "the answer must not be modified")
	})
	t.Run("no EDNS query", func(t *testing.T) {
		answer := answerWith()
		before := answer.String()
		reply := clientReply(macQuery("example.org.", false, nil), answer)
		require.Nil(t, reply.IsEdns0())
		require.Equal(t, before, answer.String(), "the answer must not be modified")
	})
	t.Run("no MAC option", func(t *testing.T) {
		req := macQuery("example.org.", true, nil)
		answer := new(dns.Msg)
		answer.SetReply(req)
		answer.SetEdns0(1232, false)
		require.Same(t, answer, clientReply(req, answer), "no copy when nothing changes")
	})
}

// Neither cache path keeps the MAC option of the client that filled it.
func TestCachedResponseStripsMacOption(t *testing.T) {
	mac := net.HardwareAddr{0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa}
	newAnswer := func() (*dns.Msg, *dns.Msg) {
		req := macQuery("example.org.", true, mac)
		answer := new(dns.Msg)
		answer.SetReply(req)
		rr, _ := dns.NewRR("example.org. 60 IN A 192.0.2.30")
		answer.Answer = append(answer.Answer, rr)
		answer.SetEdns0(1232, false)
		answer.IsEdns0().Option = append(answer.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: EDNS0_OPTION_MAC, Data: mac})
		return req, answer
	}
	check := func(t *testing.T, cache dnscache.Cacher, req *dns.Msg) {
		t.Helper()
		v := cache.Get(dnscache.NewKey(req, "upstream.0"))
		require.NotNil(t, v, "the answer was not cached")
		require.Empty(t, macOption(v.Msg))
		require.NotNil(t, v.Msg.IsEdns0(), "the OPT record stays in the cache")
	}

	t.Run("addCachedResponse", func(t *testing.T) {
		cache, err := dnscache.NewLRUCache(16)
		require.NoError(t, err)
		p := &prog{cfg: &ctrld.Config{}, cache: cache}
		req, answer := newAnswer()
		p.addCachedResponse(dnscache.NewKey(req, "upstream.0"), answer)
		check(t, cache, req)
	})
	t.Run("addVPNDNSCachedResponse", func(t *testing.T) {
		cache, err := dnscache.NewLRUCache(16)
		require.NoError(t, err)
		p := &prog{cfg: &ctrld.Config{}, cache: cache}
		req, answer := newAnswer()
		p.addVPNDNSCachedResponse(cache, req, []string{"upstream.0"}, answer)
		check(t, cache, req)
	})
}
