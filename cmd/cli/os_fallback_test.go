package cli

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/spf13/viper"
	ctrld "github.com/Control-D-Inc/ctrld"
)

// osFallbackHarness serves upstream.0 (os_fallback unset) and upstream.3
// (os_fallback = false) from loopback resolvers, beside the scope harness's
// OS resolver. queryRecoveryFn only counts, so no recovery touches the host.
type osFallbackHarness struct {
	*scopeTestHarness
	markedAnswers atomic.Bool
	markedCalls   atomic.Int64
	recoveries    atomic.Int64
}

func newOSFallbackHarness(t *testing.T) *osFallbackHarness {
	t.Helper()
	h := &osFallbackHarness{scopeTestHarness: newScopeTestHarness(t)}
	marked := scopeTestResolver(t, &h.markedAnswers, &h.markedCalls)
	off := false
	marked.OSFallback = &off
	h.prog.cfg.Upstream["3"] = marked
	h.prog.um = newUpstreamMonitor(h.prog.cfg)
	h.prog.um.after = func(time.Duration, func()) {}
	queryRecoveryFn = func(*prog, RecoveryReason) { h.recoveries.Add(1) }
	h.osAnswers.Store(true)
	return h
}

// markDown marks upstreams down, so a failure would request recovery under
// the usual rules.
func (h *osFallbackHarness) markDown(upstreams ...string) {
	h.prog.um.mu.Lock()
	defer h.prog.um.mu.Unlock()
	for _, u := range upstreams {
		h.prog.um.markDown(u, 1, "test")
	}
}

func (h *osFallbackHarness) ask(upstreams ...string) *proxyResponse {
	m := new(dns.Msg)
	m.SetQuestion("host.tailnet.ts.net.", dns.TypeA)
	return h.prog.proxy(context.Background(), &proxyRequest{msg: m, ufr: &upstreamForResult{upstreams: upstreams, matched: true}})
}

func TestOSFallbackFalseUpstreamFailureGetsServfail(t *testing.T) {
	h := newOSFallbackHarness(t)
	h.markDown("upstream.3")
	res := h.ask("upstream.3")
	if res.answer == nil || res.answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answer = %v, want SERVFAIL", res.answer)
	}
	if h.markedCalls.Load() == 0 {
		t.Fatal("marked upstream was not asked")
	}
	if got := h.osCalls.Load(); got != 0 {
		t.Fatalf("OS resolver asked %d times, want 0", got)
	}
	if got := h.recoveries.Load(); got != 0 {
		t.Fatalf("recovery requested %d times, want 0", got)
	}
	if !strings.Contains(h.logs.String(), "os_fallback = false unreachable") {
		t.Fatal("missing log line for the blocked catch all")
	}
}

func TestOSFallbackMixedUpstreamsKeepCatchAll(t *testing.T) {
	for _, upstreams := range [][]string{{"upstream.0"}, {"upstream.3", "upstream.0"}, {"upstream.0", "upstream.3"}} {
		t.Run(strings.Join(upstreams, ","), func(t *testing.T) {
			h := newOSFallbackHarness(t)
			h.defaultAnswers.Store(false)
			h.markDown(upstreams...)
			res := h.ask(upstreams...)
			if res.answer == nil || res.answer.Rcode != dns.RcodeSuccess {
				t.Fatalf("answer = %v, want the OS resolver's answer", res.answer)
			}
			if h.osCalls.Load() == 0 {
				t.Fatal("OS resolver catch all was not used")
			}
			if h.recoveries.Load() != 1 {
				t.Fatalf("recovery requested %d times, want 1", h.recoveries.Load())
			}
		})
	}
}

func TestOSFallbackFalseSkipsRecoveryBypass(t *testing.T) {
	h := newOSFallbackHarness(t)
	h.prog.recoveryBypass.Store(true)

	h.markedAnswers.Store(true)
	if res := h.ask("upstream.3"); res.answer == nil || res.answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("answer = %v, want the marked upstream's answer", res.answer)
	}
	if h.osCalls.Load() != 0 || h.markedCalls.Load() == 0 {
		t.Fatalf("bypass: os calls=%d marked calls=%d, want 0 and >0", h.osCalls.Load(), h.markedCalls.Load())
	}

	h.markedAnswers.Store(false)
	if res := h.ask("upstream.3"); res.answer == nil || res.answer.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answer = %v, want SERVFAIL", res.answer)
	}
	if h.osCalls.Load() != 0 {
		t.Fatalf("OS resolver asked %d times during bypass, want 0", h.osCalls.Load())
	}

	// An unmarked upstream still goes through the bypass.
	if res := h.ask("upstream.0"); res.answer == nil || res.answer.Rcode != dns.RcodeSuccess {
		t.Fatalf("answer = %v, want the OS resolver's answer", res.answer)
	}
	if h.osCalls.Load() != 1 {
		t.Fatalf("OS resolver asked %d times, want 1 for the unmarked query", h.osCalls.Load())
	}
}

func TestNoOSFallbackUpstreams(t *testing.T) {
	off, on := false, true
	p := &prog{cfg: &ctrld.Config{Upstream: map[string]*ctrld.UpstreamConfig{
		"0": {},
		"1": {OSFallback: &on},
		"2": {OSFallback: &off},
		"3": {OSFallback: &off},
	}}}
	for _, tc := range []struct {
		in   []string
		want bool
	}{
		{nil, false},
		{[]string{"upstream.0"}, false},
		{[]string{"upstream.1"}, false},
		{[]string{"upstream.2"}, true},
		{[]string{"upstream.2", "upstream.3"}, true},
		{[]string{"upstream.2", "upstream.0"}, false},
		{[]string{"upstream.2", "upstream.missing"}, false},
		{[]string{upstreamOS}, false},
	} {
		if got := p.noOSFallbackUpstreams(tc.in); got != tc.want {
			t.Errorf("noOSFallbackUpstreams(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestOSFallbackConfigKey(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"[upstream.0]\ntype = \"legacy\"\nendpoint = \"100.100.100.100\"\n", true},
		{"[upstream.0]\ntype = \"legacy\"\nendpoint = \"100.100.100.100\"\nos_fallback = true\n", true},
		{"[upstream.0]\ntype = \"legacy\"\nendpoint = \"100.100.100.100\"\nos_fallback = false\n", false},
	} {
		v := viper.New()
		v.SetConfigType("toml")
		if err := v.ReadConfig(strings.NewReader(tc.body)); err != nil {
			t.Fatal(err)
		}
		var cfg ctrld.Config
		if err := v.Unmarshal(&cfg); err != nil {
			t.Fatal(err)
		}
		if got := cfg.Upstream["0"].AllowsOSFallback(); got != tc.want {
			t.Errorf("%q: AllowsOSFallback() = %v, want %v", tc.body, got, tc.want)
		}
	}
}
