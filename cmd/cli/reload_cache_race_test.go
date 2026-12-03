package cli

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"

	"github.com/Control-D-Inc/ctrld"
)

// A reload replaces the response cache and the cache flush domains while the
// listener keeps serving. Queries sent during the reloads must not race with
// them, and after the last reload the cache and the flush domains of the new
// config apply. The run sets package globals, so the case runs in a
// subprocess.
func TestReloadWithCacheFlushDomainsWhileServing(t *testing.T) {
	const env = "CTRLD_TEST_RELOAD_CACHE_RACE"
	if os.Getenv(env) == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReloadWithCacheFlushDomainsWhileServing$", "-test.v")
		cmd.Env = append(os.Environ(), env+"=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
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

	var upstreamQueries atomic.Int64
	upstream := countingUpstream(t, "192.0.2.20", &upstreamQueries)
	port := freeLocalPort(t)
	configText := func(flushDomain string) string {
		return "[service]\nlog_path = '" + filepath.Join(dir, "ctrld.log") + "'\n" +
			"cache_enable = true\ncache_size = 64\ncache_flush_domains = [\"" + flushDomain + "\"]\n" +
			"[network.0]\ncidrs = [\"127.0.0.0/8\"]\n" +
			"[upstream.0]\ntype = \"legacy\"\nendpoint = \"" + upstream + "\"\n" +
			"[listener.0]\nip = \"127.0.0.1\"\nport = " + strconv.Itoa(port) + "\n"
	}
	cfg = parseTestConfig(t, configText("flush-a.test"))
	configFile := filepath.Join(dir, "ctrld.toml")
	require.NoError(t, os.WriteFile(configFile, []byte(configText("flush-a.test")), 0o600))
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

	reload := func(flushDomain string) {
		t.Helper()
		newCfg := parseTestConfig(t, configText(flushDomain))
		p.apiReloadCh <- &newCfg
		select {
		case done := <-p.reloadDoneCh:
			require.False(t, done.restartNeeded)
		case <-time.After(5 * time.Second):
			t.Fatal("the reload did not finish")
		}
	}

	// Queries for a cached name and for both flush domains, sent while the
	// reloads run.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, name := range []string{"cached.test.", "flush-a.test.", "flush-b.test."} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &dns.Client{Net: "udp", Timeout: time.Second}
			for {
				select {
				case <-stop:
					return
				default:
				}
				m := new(dns.Msg)
				m.SetQuestion(name, dns.TypeA)
				_, _, _ = c.Exchange(m, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			}
		}()
	}
	for i := range 20 {
		if i%2 == 0 {
			reload("flush-b.test")
		} else {
			reload("flush-a.test")
		}
	}
	close(stop)
	wg.Wait()
	// runWait reports a reload done before the next run publishes the cache
	// and the flush domains. The run before the last one published
	// flush-b.test, so flush-a.test means the last run has published.
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		_, ok := p.cacheFlushDomainsMap["flush-a.test"]
		return ok
	}, 5*time.Second, time.Millisecond)

	// The last reload names flush-a.test. A cached answer stays cached until
	// a query for flush-a.test purges the cache; flush-b.test no longer does.
	query := func(name string) {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		answer, _, err := (&dns.Client{Net: "udp", Timeout: 5 * time.Second}).Exchange(m, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		require.NoError(t, err)
		require.Len(t, answer.Answer, 1)
	}
	query("after-reload.test.")
	before := upstreamQueries.Load()
	query("after-reload.test.")
	require.Equal(t, before, upstreamQueries.Load(), "the second query must come from the cache")
	query("flush-b.test.")
	before = upstreamQueries.Load()
	query("after-reload.test.")
	require.Equal(t, before, upstreamQueries.Load(), "flush-b.test is not a flush domain of the new config")
	query("flush-a.test.")
	before = upstreamQueries.Load()
	query("after-reload.test.")
	require.Equal(t, before+1, upstreamQueries.Load(), "a query for flush-a.test must purge the cache")

	// A reload that turns caching off stops the cache of the previous run.
	noCache := parseTestConfig(t, strings.Replace(configText("flush-a.test"), "cache_enable = true", "cache_enable = false", 1))
	p.apiReloadCh <- &noCache
	select {
	case done := <-p.reloadDoneCh:
		require.False(t, done.restartNeeded)
	case <-time.After(5 * time.Second):
		t.Fatal("the reload did not finish")
	}
	require.Eventually(t, func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.cache == nil
	}, 5*time.Second, time.Millisecond, "a reload with cache_enable = false must clear the cache")
	before = upstreamQueries.Load()
	query("after-reload.test.")
	require.Equal(t, before+1, upstreamQueries.Load(), "with caching off, the query must go to the upstream")

	close(p.stopCh)
	finished := make(chan struct{})
	go func() { p.finishRun(); close(finished) }()
	awaitShutdown(t, p.runDone)
	awaitShutdown(t, finished)
}

// countingUpstream starts a DNS server that answers each A query with ip and
// counts the A queries for after-reload.test, and returns its address. ctrld
// sends its own queries to the upstream too, such as the loop check, so the
// count covers only the name that the test checks.
func countingUpstream(t *testing.T, ip string, count *atomic.Int64) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		if q := m.Question[0]; q.Qtype == dns.TypeA && strings.EqualFold(q.Name, "after-reload.test.") {
			count.Add(1)
		}
		answer := new(dns.Msg)
		answer.SetReply(m)
		if rr, err := dns.NewRR(m.Question[0].Name + " 60 IN A " + ip); err == nil {
			answer.Answer = append(answer.Answer, rr)
		}
		_ = w.WriteMsg(answer)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}
