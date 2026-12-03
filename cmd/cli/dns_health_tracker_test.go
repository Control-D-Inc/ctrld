//go:build unix && !darwin

package cli

import (
	"testing"

	"tailscale.com/health"
)

var testDNSWarnable = health.Register(&health.Warnable{
	Code:     "ctrld-test-dns-configurator-warnable",
	Severity: health.SeverityMedium,
	Title:    "test",
	Text:     health.StaticMessage("test"),
})

// The DNS OS configurators report problems through the tracker, for example
// when another program rewrites /etc/resolv.conf. A zero-value
// &health.Tracker{} panics on SetUnhealthy in tailscale.com v1.104.
func TestDNSHealthTrackerSurvivesWarnings(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("health tracker given to the DNS configurators panicked: %v", r)
		}
	}()
	// A nil tracker would not panic, but it prints a stack trace to stderr in
	// CI on every call, which corrupted the output of ctrld --version.
	if dnsHealthTracker() == nil {
		t.Fatal("dnsHealthTracker() is nil")
	}
	dnsHealthTracker().SetUnhealthy(testDNSWarnable, nil)
	dnsHealthTracker().SetUnhealthy(testDNSWarnable, health.Args{health.ArgError: "x"})
	dnsHealthTracker().SetHealthy(testDNSWarnable)
}
