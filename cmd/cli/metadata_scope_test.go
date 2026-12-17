package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/controld"
)

// requireRuntimeMetadata asserts the runtime half of the startup-versus-runtime
// wire contract in docs/username-detection.md: no username discovery and no
// hostname hints.
func requireRuntimeMetadata(t *testing.T, caller string, req *controld.ResolverConfigRequest) {
	t.Helper()
	if req == nil {
		t.Fatalf("%s did not send a resolver config request", caller)
	}
	if _, ok := req.Metadata["username"]; ok {
		t.Errorf("%s request included username", caller)
	}
	if req.IncludeHostnameHints {
		t.Errorf("%s request asked for hostname hints", caller)
	}
}

// The reload worker sends a request at every refresh interval, so it is the
// runtime caller where repeated username discovery would cost the most.
func TestAPIConfigReloadUsesRuntimeMetadata(t *testing.T) {
	oldFetch, oldUID := fetchResolverConfigForReload, cdUID
	t.Cleanup(func() { fetchResolverConfigForReload, cdUID = oldFetch, oldUID })
	cdUID = "test-uid"

	captured := make(chan *controld.ResolverConfigRequest, 1)
	fetchResolverConfigForReload = func(_ context.Context, req *controld.ResolverConfigRequest, _ bool) (*controld.ResolverConfig, error) {
		select {
		case captured <- req:
		default:
		}
		return nil, errors.New("stop after capturing metadata")
	}

	p := &prog{
		cfg:              &ctrld.Config{Service: ctrld.ServiceConfig{RefetchTime: ptrTo(3600)}},
		stopCh:           make(chan struct{}),
		runAbortCh:       make(chan struct{}),
		apiForceReloadCh: make(chan struct{}),
		apiReloadCh:      make(chan *ctrld.Config),
	}
	done := make(chan struct{})
	go func() { defer close(done); p.apiConfigReload() }()
	t.Cleanup(func() {
		close(p.stopCh)
		<-done
	})

	select {
	case p.apiForceReloadCh <- struct{}{}:
	case <-time.After(5 * time.Second):
		t.Fatal("the reload worker did not accept a forced reload")
	}
	select {
	case req := <-captured:
		requireRuntimeMetadata(t, "API config reload", req)
	case <-time.After(5 * time.Second):
		t.Fatal("the forced reload did not fetch resolver config")
	}
}

func TestDeactivationPinRefreshUsesRuntimeMetadata(t *testing.T) {
	isolateDeactivationPinState(t)

	var captured *controld.ResolverConfigRequest
	fetchResolverConfig = func(_ context.Context, req *controld.ResolverConfigRequest, _ bool) (*controld.ResolverConfig, error) {
		captured = req
		return &controld.ResolverConfig{}, nil
	}

	p := &prog{cs: &controlServer{mux: http.NewServeMux()}, pinCodeValidCh: make(chan struct{}, 1)}
	p.registerControlServerHandler()
	body, _ := json.Marshal(&deactivationRequest{Pin: defaultDeactivationPin})
	req := httptest.NewRequest(http.MethodPost, deactivationPath, strings.NewReader(string(body)))
	p.cs.mux.ServeHTTP(httptest.NewRecorder(), req)

	requireRuntimeMetadata(t, "deactivation-PIN refresh", captured)
}

func TestSelfUninstallCheckUsesRuntimeMetadata(t *testing.T) {
	oldFetch, oldUID := fetchResolverConfig, cdUID
	t.Cleanup(func() { fetchResolverConfig, cdUID = oldFetch, oldUID })
	cdUID = "test-uid"

	var captured *controld.ResolverConfigRequest
	fetchResolverConfig = func(_ context.Context, req *controld.ResolverConfigRequest, _ bool) (*controld.ResolverConfig, error) {
		captured = req
		// A generic failure is not a device-deleted answer, so no uninstall runs.
		return nil, errors.New("stop after capturing metadata")
	}

	p := &prog{}
	p.checkDeviceStatus()

	requireRuntimeMetadata(t, "self-uninstall check", captured)
}

// reloadRequest starts the reload worker, fires one reload and returns the
// request of that reload, with the number of times the reload asked for the
// metadata of the refetch_time tick. That source is replaced with one that
// names a user, so the result does not depend on who is logged in on the
// host.
func reloadRequest(t *testing.T, setup func(*prog), fire func(*testing.T, *prog)) (*controld.ResolverConfigRequest, int32) {
	t.Helper()
	captured := make(chan *controld.ResolverConfigRequest, 1)
	stubReload(t, false, func(_ context.Context, req *controld.ResolverConfigRequest, _ bool) (*controld.ResolverConfig, error) {
		select {
		case captured <- req:
		default:
		}
		return nil, errors.New("stop after capturing metadata")
	})
	oldRefresh := refreshMetadata
	t.Cleanup(func() { refreshMetadata = oldRefresh })
	var lookups atomic.Int32
	refreshMetadata = func(context.Context) map[string]string {
		lookups.Add(1)
		return map[string]string{"username": "session-user"}
	}

	p := newReloadRun(nil)
	setup(p)
	startReload(t, p)
	fire(t, p)
	select {
	case req := <-captured:
		return req, lookups.Load()
	case <-time.After(5 * time.Second):
		t.Fatal("the reload did not fetch the resolver config")
		return nil, 0
	}
}

// The user lookup runs on the refetch_time tick only. A DNS query can force a
// reload, and a maintenance retry repeats every few minutes, so neither may
// start it.
func TestAPIConfigReloadLooksUpTheUserOnTheTickOnly(t *testing.T) {
	t.Run("the refetch_time tick sends the session user", func(t *testing.T) {
		req, _ := reloadRequest(t,
			func(p *prog) { p.cfg.Service.RefetchTime = ptrTo(1) },
			func(*testing.T, *prog) {},
		)
		if got := req.Metadata["username"]; got != "session-user" {
			t.Errorf("tick request username = %q, want the session user", got)
		}
		if req.IncludeHostnameHints {
			t.Error("tick request asked for hostname hints")
		}
	})

	t.Run("a forced reload does not look up the user", func(t *testing.T) {
		req, lookups := reloadRequest(t, func(*prog) {}, forceReload)
		if _, ok := req.Metadata["username"]; ok || lookups != 0 {
			t.Errorf("forced reload sent username or ran the lookup (%d times)", lookups)
		}
	})

	t.Run("a maintenance retry does not look up the user", func(t *testing.T) {
		oldDelay := maintenanceReloadDelay
		t.Cleanup(func() { maintenanceReloadDelay = oldDelay })
		maintenanceReloadDelay = func() time.Duration { return time.Millisecond }
		req, lookups := reloadRequest(t,
			func(p *prog) { p.startedInAPIMaintenance.Store(true) },
			func(*testing.T, *prog) {},
		)
		if _, ok := req.Metadata["username"]; ok || lookups != 0 {
			t.Errorf("maintenance retry sent username or ran the lookup (%d times)", lookups)
		}
	})
}

// fakeLoginSession makes session discovery find user, or nobody when user is
// "". It puts fakes of the tools that discovery starts first in PATH. The
// fake that reports the session fails when its arguments are not the ones
// that discovery passes today. The other fakes are tools that the refresh
// must not start, and each writes its name to the returned file when it
// starts. Session discovery starts no tool on Windows, which asks the WTS
// API, so the test is skipped there.
func fakeLoginSession(t *testing.T, user string) (started string) {
	t.Helper()
	dir := t.TempDir()
	started = filepath.Join(dir, "started")
	var tools map[string]string
	var mustNotStart []string
	switch runtime.GOOS {
	case "darwin":
		// The console belongs to root while the login window shows.
		owner := user
		if owner == "" {
			owner = "root"
		}
		tools = map[string]string{"stat": `[ "$*" = "-f %Su /dev/console" ] || exit 64` + "\necho " + owner}
		mustNotStart = []string{"scutil", "dscl"}
	case "linux":
		list := `[ "$*" = "list-users --no-legend" ] || exit 64`
		if user != "" {
			list += "\necho 1000 " + user
		}
		tools = map[string]string{"loginctl": list}
		mustNotStart = []string{"groups"}
	default:
		t.Skipf("session discovery starts no tool on %s; discover_user_windows_test.go covers the Windows session", runtime.GOOS)
	}
	for _, tool := range mustNotStart {
		tools[tool] = "echo " + tool + " >> " + started
	}
	for tool, script := range tools {
		body := "#!/bin/sh\n" + script + "\n"
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return started
}

// The metadata of the refetch_time tick, as the build sets it, names the user
// of the login session and no other. It runs the real lookup against fakes of
// the host tools.
func TestRefreshMetadataFindsTheSessionUser(t *testing.T) {
	for _, tt := range []struct{ name, user string }{
		{"a user is logged in", "session-user"},
		{"nobody is logged in", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			started := fakeLoginSession(t, tt.user)
			m := refreshMetadata(context.Background())
			if _, ok := m["os"]; !ok {
				t.Errorf("refresh metadata has no os key: %v", m)
			}
			got, ok := m["username"]
			if tt.user == "" && ok {
				t.Errorf("refresh metadata sent username %q with no login session; the API would overwrite the stored value", got)
			}
			if tt.user != "" && got != tt.user {
				t.Errorf("refresh metadata username = %q, want the session user %q", got, tt.user)
			}
			if tools, err := os.ReadFile(started); err == nil {
				t.Errorf("the refresh started %q, want the session lookup only", tools)
			}
		})
	}
}
