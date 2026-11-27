package ctrld

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// drainDOH3Server answers DoH3 queries. "slow.example." is never answered;
// "sibling.example." is answered once release is closed; anything else at once.
// siblingIn is closed when the sibling query reaches the server, and
// siblingCanceled if the client cancels it.
func drainDOH3Server(t *testing.T) (uc *UpstreamConfig, siblingIn, release, siblingCanceled chan struct{}) {
	t.Helper()
	siblingIn, release, siblingCanceled = make(chan struct{}), make(chan struct{}), make(chan struct{})
	srv := newTestHTTP3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		q := new(dns.Msg)
		if err != nil || q.Unpack(data) != nil || len(q.Question) != 1 {
			http.Error(w, "bad DNS query", http.StatusBadRequest)
			return
		}
		switch q.Question[0].Name {
		case "slow.example.":
			<-r.Context().Done()
			return
		case "sibling.example.":
			close(siblingIn)
			select {
			case <-r.Context().Done():
				close(siblingCanceled)
				return
			case <-release:
			}
		}
		a := new(dns.Msg)
		a.SetReply(q)
		data, _ = a.Pack()
		w.Header().Set("Content-Type", headerApplicationDNS)
		_, _ = w.Write(data)
	}))
	roots := x509.NewCertPool()
	roots.AddCert(srv.cert)
	u, err := url.Parse("https://" + srv.addr + "/dns-query")
	if err != nil {
		t.Fatal(err)
	}
	uc = &UpstreamConfig{Type: ResolverTypeDOH3, Endpoint: u.String(), u: u, BootstrapIP: "127.0.0.1", certPool: roots, Timeout: 1000}
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
		uc.CloseTransports()
	})
	return uc, siblingIn, release, siblingCanceled
}

func drainQuery(name string) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	return q
}

// A query that hits its own timeout on a healthy DoH3 connection re-bootstraps
// the upstream, but the other queries already on that connection still get
// their answers. Then the old transport is retired.
func TestDoH3TimeoutReBootstrapKeepsInFlightSiblings(t *testing.T) {
	uc, siblingIn, release, siblingCanceled := drainDOH3Server(t)
	r := newDohResolver(uc)

	// A sibling query in flight on the shared connection.
	siblingCtx, cancel := uc.Context(context.Background())
	defer cancel()
	sibling := make(chan error, 1)
	go func() {
		a, err := r.Resolve(siblingCtx, drainQuery("sibling.example."))
		if err == nil && (a == nil || !a.Response) {
			err = io.ErrUnexpectedEOF
		}
		sibling <- err
	}()
	retirementWait(t, siblingIn, "sibling DoH3 query")
	old := uc.currentTransports().http3RoundTripper

	// The slow query on the same connection hits its deadline.
	slowCtx, slowCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer slowCancel()
	_, err := r.Resolve(slowCtx, drainQuery("slow.example."))
	// The proxy re-bootstraps on exactly this check.
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("slow query: want a timeout, got %v", err)
	}
	// What the proxy does for a timeout, then the next query rebuilds.
	uc.ReBootstrapAfterTimeout()
	replacementAnswer(t, r.Resolve)
	if uc.currentTransports().http3RoundTripper == old {
		t.Fatal("HTTP/3 transport was not replaced after the timeout")
	}

	close(release)
	select {
	case err := <-sibling:
		if err != nil {
			t.Fatalf("in-flight sibling query failed after the re-bootstrap: %v", err)
		}
	case <-siblingCanceled:
		t.Fatal("re-bootstrap after one query timeout cancelled an in-flight sibling query")
	case <-time.After(3 * time.Second):
		t.Fatal("sibling query did not finish")
	}

	// After the drain time, the old transport is retired and takes no work.
	deadline := time.Now().Add(uc.transportDrainTime() + 3*time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, uc.Endpoint+"?dns=", nil)
		resp, err := old.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		ctxErr := ctx.Err()
		cancel()
		if err != nil && ctxErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("replaced HTTP/3 transport was not retired after draining")
		}
		time.Sleep(100 * time.Millisecond)
	}
	replacementAnswer(t, r.Resolve)
}

// A hard ReBootstrap (network change, sleep, broken connection) still retires
// the old transport at once and cancels what is on it (#469), including a
// transport still draining after a query timeout.
func TestDoH3HardReBootstrapCancelsInFlight(t *testing.T) {
	for _, draining := range []bool{false, true} {
		name := "current"
		if draining {
			name = "draining"
		}
		t.Run(name, func(t *testing.T) {
			uc, siblingIn, _, siblingCanceled := drainDOH3Server(t)
			uc.Timeout = 10000 // The drain timer must not be what retires it.
			r := newDohResolver(uc)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			sibling := make(chan error, 1)
			go func() { _, err := r.Resolve(ctx, drainQuery("sibling.example.")); sibling <- err }()
			retirementWait(t, siblingIn, "sibling DoH3 query")
			if draining {
				uc.ReBootstrapAfterTimeout()
				replacementAnswer(t, r.Resolve)
			}
			uc.ReBootstrap()
			// A timeout reported at the same time does not soften it.
			uc.ReBootstrapAfterTimeout()
			replacementAnswer(t, r.Resolve)
			retirementWait(t, siblingCanceled, "in-flight query cancellation by hard re-bootstrap")
			if err := replacementResult(t, sibling); err == nil || ctx.Err() != nil {
				t.Fatalf("in-flight query not aborted by hard re-bootstrap: %v (context: %v)", err, ctx.Err())
			}
			uc.drainMu.Lock()
			n := len(uc.draining)
			uc.drainMu.Unlock()
			if n != 0 {
				t.Fatalf("%d transports still draining after a hard re-bootstrap", n)
			}
		})
	}
}

// DoT shares the re-bootstrap path: a query timeout must not close the pool's
// other in-flight connections either.
func TestDoTTimeoutReBootstrapKeepsInFlight(t *testing.T) {
	uc, entered, release, _ := replacementDOTServer(t)
	uc.Timeout = 1000
	old := uc.currentTransports().dotClientPool
	r := &dotResolver{uc: uc}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := r.Resolve(ctx, drainQuery("held.example.")); result <- err }()
	retirementWait(t, entered, "active DoT query")

	uc.ReBootstrapAfterTimeout()
	replacementAnswer(t, r.Resolve)
	if uc.currentTransports().dotClientPool == old {
		t.Fatal("DoT pool was not replaced after the timeout")
	}
	release()
	if err := replacementResult(t, result); err != nil {
		t.Fatalf("in-flight DoT query failed after the re-bootstrap: %v", err)
	}
	deadline := time.Now().Add(uc.transportDrainTime() + 3*time.Second)
	for {
		old.mu.Lock()
		closed := old.closed
		old.mu.Unlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("replaced DoT pool was not retired after draining")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Sustained loss can time out a query, and so replace the transports, on every
// query. The replaced transports that drain stay bounded, and the oldest are
// retired.
func TestTimeoutReBootstrapDrainingIsBounded(t *testing.T) {
	uc, _, _, _ := drainDOH3Server(t)
	uc.Timeout = 60000 // Only the bound may retire them during the test.
	r := newDohResolver(uc)
	replacementAnswer(t, r.Resolve)
	var replaced []http.RoundTripper
	for range maxDrainingTransports + 3 {
		replaced = append(replaced, uc.currentTransports().http3RoundTripper)
		uc.ReBootstrapAfterTimeout()
		replacementAnswer(t, r.Resolve)
	}
	uc.drainMu.Lock()
	n := len(uc.draining)
	uc.drainMu.Unlock()
	if n != maxDrainingTransports {
		t.Fatalf("%d transports draining, want %d", n, maxDrainingTransports)
	}
	for i, rt := range replaced {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, uc.Endpoint+"?dns=", nil)
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			resp.Body.Close()
		}
		retired := err != nil && ctx.Err() == nil
		cancel()
		if want := i < len(replaced)-maxDrainingTransports; retired != want {
			t.Fatalf("replaced transport %d: retired=%v, want %v (err %v)", i, retired, want, err)
		}
	}
	uc.CloseTransports()
	uc.drainMu.Lock()
	n = len(uc.draining)
	uc.drainMu.Unlock()
	if n != 0 {
		t.Fatalf("%d transports still draining after CloseTransports", n)
	}
}

// A hard ReBootstrap that lands while a timeout rebuild is in progress is not
// lost: the next query retires everything at once, and the hard flag does not
// stay set for a later, unrelated query timeout.
func TestHardReBootstrapDuringTimeoutRebuildIsKept(t *testing.T) {
	uc, siblingIn, _, siblingCanceled := drainDOH3Server(t)
	uc.Timeout = 10000 // The drain timer must not be what retires it.
	r := newDohResolver(uc)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sibling := make(chan error, 1)
	go func() { _, err := r.Resolve(ctx, drainQuery("sibling.example.")); sibling <- err }()
	retirementWait(t, siblingIn, "sibling DoH3 query")

	// A timeout rebuild, stopped after it chose the draining path: the old
	// generation, with the sibling on it, is draining.
	uc.ReBootstrapAfterTimeout()
	if !uc.rebootstrap.CompareAndSwap(rebootstrapStarted, rebootstrapInProgress) {
		t.Fatal("timeout re-bootstrap was not started")
	}
	if uc.rebootstrapHard.Swap(false) {
		t.Fatal("timeout re-bootstrap asked for a hard rebuild")
	}
	uc.replaceTransportsDraining()
	// A network change while the rebuild is still in progress.
	uc.ReBootstrap()
	uc.endReBootstrap()

	// The next query does the hard rebuild.
	replacementAnswer(t, r.Resolve)
	retirementWait(t, siblingCanceled, "in-flight query cancellation by the kept hard re-bootstrap")
	if err := replacementResult(t, sibling); err == nil || ctx.Err() != nil {
		t.Fatalf("in-flight query not aborted by the kept hard re-bootstrap: %v (context: %v)", err, ctx.Err())
	}
	uc.drainMu.Lock()
	n := len(uc.draining)
	uc.drainMu.Unlock()
	if n != 0 {
		t.Fatalf("%d transports still draining after the kept hard re-bootstrap", n)
	}
	if uc.rebootstrapHard.Load() || uc.rebootstrap.Load() != rebootstrapNotStarted {
		t.Fatalf("re-bootstrap state not clean: hard=%v state=%d", uc.rebootstrapHard.Load(), uc.rebootstrap.Load())
	}

	// A later timeout drains again rather than doing a leftover hard rebuild.
	current := uc.currentTransports().http3RoundTripper
	uc.ReBootstrapAfterTimeout()
	replacementAnswer(t, r.Resolve)
	uc.drainMu.Lock()
	n = len(uc.draining)
	uc.drainMu.Unlock()
	if n != 1 || uc.currentTransports().http3RoundTripper == current {
		t.Fatalf("later timeout did not drain the replaced transport: draining=%d", n)
	}
}
