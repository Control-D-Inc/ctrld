package cli

import (
	"errors"
	"testing"
	"time"
)

// Test_queryHealthFailsWhenRouterSetupFailed proves that a failed router setup
// grades the run failing although no query arrived. With the setup rolled
// back, the router's DNS server does not forward to ctrld, so zero queries
// are the symptom and not a quiet network.
func Test_queryHealthFailsWhenRouterSetupFailed(t *testing.T) {
	q := newQueryHealth()
	q.setRouterSetup(errors.New("Merlin dnsmasq integration was not applied"))

	event, emit := q.evaluate(queryHealthBase, 0, false)
	if !emit {
		t.Fatal("the first evaluate did not emit")
	}
	if event.Class != queryHealthFailing || event.RouterSetup != routerSetupFailed {
		t.Fatalf("got class %q, router setup %q; want %q, %q", event.Class, event.RouterSetup, queryHealthFailing, routerSetupFailed)
	}
	if event.Queries != 0 {
		t.Fatalf("queries: got %d, want 0", event.Queries)
	}

	// The grade holds for the whole run, also across a window end.
	event, emit = q.evaluate(queryHealthBase.Add(15*time.Minute), 0, false)
	if !emit || event.Class != queryHealthFailing {
		t.Fatalf("window end: emit %v, class %q", emit, event.Class)
	}
}

// Test_queryHealthReportsRouterSetupAtOnce proves that a setup result which
// arrives after the first report goes out on the next tick. The class change
// rules need a sample and two ticks, and a failed setup brings no queries.
func Test_queryHealthReportsRouterSetupAtOnce(t *testing.T) {
	q := newQueryHealth()
	if event, emit := q.evaluate(queryHealthBase, 0, false); !emit || event.Class != queryHealthHealthy {
		t.Fatalf("first report: emit %v, class %q", emit, event.Class)
	}

	q.setRouterSetup(errors.New("restart_dnsmasq did not finish"))
	event, emit := q.evaluate(queryHealthBase.Add(time.Minute), 0, false)
	if !emit {
		t.Fatal("no emit on the tick after the router setup failed")
	}
	if event.Class != queryHealthFailing || event.RouterSetup != routerSetupFailed {
		t.Fatalf("got class %q, router setup %q", event.Class, event.RouterSetup)
	}
	if _, emit := q.evaluate(queryHealthBase.Add(2*time.Minute), 0, false); emit {
		t.Fatal("a second emit without a change")
	}
}

// Test_queryHealthRouterSetupOKKeepsQueryGrade proves that a working router
// setup changes nothing in the grade: it still follows the queries.
func Test_queryHealthRouterSetupOKKeepsQueryGrade(t *testing.T) {
	q := newQueryHealth()
	q.setRouterSetup(nil)
	feedQueryHealth(q, 20, nil)

	event, emit := q.evaluate(queryHealthBase, 0, false)
	if !emit || event.Class != queryHealthHealthy || event.RouterSetup != routerSetupOK {
		t.Fatalf("got emit %v, class %q, router setup %q", emit, event.Class, event.RouterSetup)
	}

	feedQueryHealth(q, 0, map[string]int{sampleClassResolveFailed: 50})
	q.evaluate(queryHealthBase.Add(time.Minute), 0, false)
	event, emit = q.evaluate(queryHealthBase.Add(2*time.Minute), 0, false)
	if !emit || event.Class != queryHealthFailing {
		t.Fatalf("query failures: emit %v, class %q", emit, event.Class)
	}
}

// Test_queryHealthLogsRouterSetup proves that the journal line names the
// router setup result, and that a host without a router setup logs no field.
func Test_queryHealthLogsRouterSetup(t *testing.T) {
	logs := captureDebugMainLog(t)

	plain := newQueryHealth()
	event, _ := plain.evaluate(queryHealthBase, 0, false)
	plain.log(event)

	router := newQueryHealth()
	router.setRouterSetup(errors.New("setup failed"))
	event, _ = router.evaluate(queryHealthBase, 0, false)
	router.log(event)

	events := jsonLogEvents(t, logs, queryHealthMessage)
	if len(events) != 2 {
		t.Fatalf("health lines: got %d, want 2 (captured %q)", len(events), logs.String())
	}
	if _, ok := events[0]["router_setup"]; ok {
		t.Fatalf("a host without router setup logged router_setup: %v", events[0])
	}
	wantField(t, events[0], "class", queryHealthHealthy)
	wantField(t, events[1], "router_setup", routerSetupFailed)
	wantField(t, events[1], "class", queryHealthFailing)
}

// Test_queryHealthSetRouterSetupNilTracker proves that a prog outside a run,
// which holds no tracker, accepts the setup result.
func Test_queryHealthSetRouterSetupNilTracker(t *testing.T) {
	var q *queryHealth
	q.setRouterSetup(errors.New("setup failed"))
}
