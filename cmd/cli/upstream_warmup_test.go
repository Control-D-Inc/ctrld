package cli

import (
	"testing"
	"time"
)

// TestWaitUpstreamWarmUp_ReturnsWhenWarmUpsFinish checks that the first start
// takes over the DNS of the host as soon as the warm-ups finish.
func TestWaitUpstreamWarmUp_ReturnsWhenWarmUpsFinish(t *testing.T) {
	p := &prog{stopCh: make(chan struct{}), runAbortCh: make(chan struct{})}
	p.upstreamWarmUp.Add(1)
	go func() {
		time.Sleep(50 * time.Millisecond)
		p.upstreamWarmUp.Done()
	}()
	start := time.Now()
	p.waitUpstreamWarmUp(5 * time.Second)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("waited %s after the warm-ups finished", d)
	}
}

// TestWaitUpstreamWarmUp_Bounded checks that an upstream that never answers
// cannot hold the start for longer than the timeout.
func TestWaitUpstreamWarmUp_Bounded(t *testing.T) {
	p := &prog{stopCh: make(chan struct{}), runAbortCh: make(chan struct{})}
	p.upstreamWarmUp.Add(1)
	t.Cleanup(p.upstreamWarmUp.Done)
	start := time.Now()
	p.waitUpstreamWarmUp(100 * time.Millisecond)
	if d := time.Since(start); d < 100*time.Millisecond || d > 2*time.Second {
		t.Fatalf("waited %s, want about 100ms", d)
	}
}

// TestWaitUpstreamWarmUp_Stop checks that a stop does not wait for the
// warm-ups.
func TestWaitUpstreamWarmUp_Stop(t *testing.T) {
	p := &prog{stopCh: make(chan struct{}), runAbortCh: make(chan struct{})}
	p.upstreamWarmUp.Add(1)
	t.Cleanup(p.upstreamWarmUp.Done)
	close(p.stopCh)
	start := time.Now()
	p.waitUpstreamWarmUp(5 * time.Second)
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("waited %s after a stop", d)
	}
}
