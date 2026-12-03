package cli

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/Control-D-Inc/ctrld/internal/controld"
)

// holdFetchUntilCancelled stands for an API that drops every packet: the fetch
// returns only when its context ends, or when the test ends.
func holdFetchUntilCancelled(t *testing.T) {
	t.Helper()
	testDone := make(chan struct{})
	t.Cleanup(func() { close(testDone) })
	fetchResolverConfig = func(ctx context.Context, _ *controld.ResolverConfigRequest, _ bool) (*controld.ResolverConfig, error) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-testDone:
			return nil, errors.New("test ended")
		}
	}
}

func shortenDeactivationRefresh(t *testing.T, d time.Duration) {
	t.Helper()
	old := deactivationPinRefreshTimeout
	deactivationPinRefreshTimeout = d
	t.Cleanup(func() { deactivationPinRefreshTimeout = old })
}

// A run that knows the endpoint has no PIN must allow a stop while the API
// never answers, and answer before the CLI gives up (#781).
func TestDeactivationWithNoPinDoesNotWaitForSilentAPI(t *testing.T) {
	isolateDeactivationPinState(t)
	cdDeactivationPin.Store(defaultDeactivationPin)
	deactivationPinKnown.Store(true)
	holdFetchUntilCancelled(t)
	shortenDeactivationRefresh(t, 200*time.Millisecond)

	_, sock := startDeactivationTestServer(t)

	start := time.Now()
	status, err := postDeactivationPin(sock, defaultDeactivationPin)
	elapsed := time.Since(start)
	require.NoError(t, err, "the deactivation check got no answer while the API was silent")
	require.Equal(t, http.StatusOK, status, "a device with no PIN could not be stopped while the API was silent")
	require.Less(t, elapsed, 5*time.Second, "the deactivation check waited on the silent API")
	require.True(t, deactivationPinKnown.Load(), "a failed refresh forgot the PIN answer of this run")
}

// The bound must not weaken a PIN: with a PIN known from this run, a silent API
// still lets the right PIN through and refuses a wrong or missing one.
func TestDeactivationWithPinWhileAPISilent(t *testing.T) {
	isolateDeactivationPinState(t)
	const pin = int64(4242)
	cdDeactivationPin.Store(pin)
	deactivationPinKnown.Store(true)
	holdFetchUntilCancelled(t)
	shortenDeactivationRefresh(t, 200*time.Millisecond)

	_, sock := startDeactivationTestServer(t)

	status, err := postDeactivationPin(sock, pin+1)
	require.NoError(t, err)
	require.Equal(t, http.StatusForbidden, status, "a wrong PIN was accepted while the API was silent")

	status, err = postDeactivationPin(sock, defaultDeactivationPin)
	require.NoError(t, err)
	require.Equal(t, http.StatusBadRequest, status, "a missing PIN was accepted while the API was silent")

	status, err = postDeactivationPin(sock, pin)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status, "the right PIN was refused while the API was silent")
}

// A run that never had an API answer still refuses, now in time: the bound
// must not turn an unknown PIN into "no PIN".
func TestDeactivationWithUnknownPinWhileAPISilent(t *testing.T) {
	isolateDeactivationPinState(t)
	cdDeactivationPin.Store(defaultDeactivationPin)
	deactivationPinKnown.Store(false)
	holdFetchUntilCancelled(t)
	shortenDeactivationRefresh(t, 200*time.Millisecond)

	_, sock := startDeactivationTestServer(t)

	status, err := postDeactivationPin(sock, defaultDeactivationPin)
	require.NoError(t, err, "the deactivation check got no answer while the API was silent")
	require.Equal(t, http.StatusServiceUnavailable, status, "an unknown PIN authorized deactivation")
}

// The production bound must leave the handler time to answer before the
// control client gives up.
func TestDeactivationRefreshBoundBelowClientTimeout(t *testing.T) {
	clientTimeout := newControlClient("unused").c.Timeout
	require.Positive(t, clientTimeout)
	require.Less(t, deactivationPinRefreshTimeout, clientTimeout/2,
		"the PIN refresh may outlast the control client, so a stop is refused before the handler answers")
}

// A daemon that does not answer must not be reported as a wrong PIN, and must
// not exit 126, which callers read as "ask for the PIN".
func TestDeactivationCheckWithNoAnswerIsNotAnInvalidPin(t *testing.T) {
	require.True(t, isCheckDeactivationPinErr(errUnverifiableDeactivationPin), "a check with no answer let the stop go on")
	require.Equal(t, deactivationPinUnverifiableExitCode, deactivationPinExitCode(errUnverifiableDeactivationPin))
	require.NotEqual(t, deactivationPinInvalidExitCode, deactivationPinExitCode(errUnverifiableDeactivationPin))
}
