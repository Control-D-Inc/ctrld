package cli

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"

	"github.com/Control-D-Inc/ctrld"
)

func TestErrNetworkErrorTreatsNoRouteAsNetworkError(t *testing.T) {
	err := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}
	assert.True(t, errNetworkError(err))
	assert.True(t, errUrlNetworkError(&url.Error{Op: "Get", URL: "https://dns.controld.com", Err: err}))
}

// Only a failed IPv6 dial turns IPv6 off. On an IPv6-only network the IPv4
// bootstrap IP is unreachable, and treating that as an IPv6 failure switched
// off the only family that works (#752).
func TestErrIPv6NetworkError(t *testing.T) {
	v4 := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("76.76.2.22"), Port: 443}, Err: syscall.ENETUNREACH}
	v6 := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("2606:1a40::22"), Port: 443}, Err: syscall.ENETUNREACH}
	mapped := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("::ffff:76.76.2.22"), Port: 443}, Err: syscall.ENETUNREACH}
	noAddr := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}
	wrap := func(err error) error {
		return &url.Error{Op: "Get", URL: "https://dns.controld.com", Err: err}
	}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"IPv4 dial", wrap(v4), false},
		{"IPv4-mapped dial", wrap(mapped), false},
		{"no address", wrap(noAddr), false},
		{"IPv6 dial", wrap(v6), true},
		{"IPv4 then IPv6 in a joined fallback error", wrap(errors.Join(v4, v6)), true},
		{"IPv6 refused is not unreachable but still a network error", wrap(&net.OpError{Op: "dial", Net: "tcp", Addr: v6.Addr, Err: syscall.ECONNREFUSED}), true},
		{"nil", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := errIPv6NetworkError(tc.err); got != tc.want {
				t.Fatalf("errIPv6NetworkError() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSleepWithContext(t *testing.T) {
	assert.True(t, sleepWithContext(context.Background(), time.Millisecond))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	assert.False(t, sleepWithContext(ctx, time.Minute))
	assert.Less(t, time.Since(start), 100*time.Millisecond)
}

func TestUnreachableRecoveryBackoff(t *testing.T) {
	// Streak starts at the base cadence and doubles each attempt, capped at the max.
	assert.Equal(t, checkUpstreamBackoffSleep, unreachableRecoveryBackoff(0))
	assert.Equal(t, checkUpstreamBackoffSleep, unreachableRecoveryBackoff(1))
	assert.Equal(t, 2*checkUpstreamBackoffSleep, unreachableRecoveryBackoff(2))
	assert.Equal(t, 4*checkUpstreamBackoffSleep, unreachableRecoveryBackoff(3))
	assert.Equal(t, checkUpstreamUnreachableBackoffMax, unreachableRecoveryBackoff(100))
}

func Test_prog_dnsWatchdogEnabled(t *testing.T) {
	p := &prog{cfg: &ctrld.Config{}}

	// Default value is true.
	assert.True(t, p.dnsWatchdogEnabled())

	tests := []struct {
		name    string
		enabled bool
	}{
		{"enabled", true},
		{"disabled", false},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p.cfg.Service.DnsWatchdogEnabled = &tc.enabled
			assert.Equal(t, tc.enabled, p.dnsWatchdogEnabled())
		})
	}
}

func Test_prog_dnsWatchdogInterval(t *testing.T) {
	p := &prog{cfg: &ctrld.Config{}}

	// Default value is 20s.
	assert.Equal(t, dnsWatchdogDefaultInterval, p.dnsWatchdogDuration())

	tests := []struct {
		name     string
		duration time.Duration
		expected time.Duration
	}{
		{"valid", time.Minute, time.Minute},
		{"zero", 0, dnsWatchdogDefaultInterval},
		{"nagative", time.Duration(-1 * time.Minute), dnsWatchdogDefaultInterval},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			p.cfg.Service.DnsWatchdogInvterval = &tc.duration
			assert.Equal(t, tc.expected, p.dnsWatchdogDuration())
		})
	}
}

func Test_shouldUpgrade(t *testing.T) {
	// Helper function to create a version
	makeVersion := func(v string) *semver.Version {
		ver, err := semver.NewVersion(v)
		if err != nil {
			t.Fatalf("failed to create version %s: %v", v, err)
		}
		return ver
	}

	tests := []struct {
		name           string
		versionTarget  string
		currentVersion *semver.Version
		shouldUpgrade  bool
		description    string
	}{
		{
			name:           "empty version target",
			versionTarget:  "",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  false,
			description:    "should skip upgrade when version target is empty",
		},
		{
			name:           "invalid version target",
			versionTarget:  "invalid-version",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  false,
			description:    "should skip upgrade when version target is invalid",
		},
		{
			name:           "same version",
			versionTarget:  "v1.0.0",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  false,
			description:    "should skip upgrade when target version equals current version",
		},
		{
			name:           "older version",
			versionTarget:  "v1.0.0",
			currentVersion: makeVersion("v1.1.0"),
			shouldUpgrade:  false,
			description:    "should skip upgrade when target version is older than current version",
		},
		{
			name:           "patch upgrade allowed",
			versionTarget:  "v1.0.1",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  true,
			description:    "should allow patch version upgrade within same major version",
		},
		{
			name:           "minor upgrade allowed",
			versionTarget:  "v1.1.0",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  true,
			description:    "should allow minor version upgrade within same major version",
		},
		{
			name:           "major upgrade blocked",
			versionTarget:  "v2.0.0",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  false,
			description:    "should block major version upgrade",
		},
		{
			name:           "major downgrade blocked",
			versionTarget:  "v1.0.0",
			currentVersion: makeVersion("v2.0.0"),
			shouldUpgrade:  false,
			description:    "should block major version downgrade",
		},
		{
			name:           "version without v prefix",
			versionTarget:  "1.0.1",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  true,
			description:    "should handle version target without v prefix",
		},
		{
			name:           "complex version upgrade allowed",
			versionTarget:  "v1.5.3",
			currentVersion: makeVersion("v1.4.2"),
			shouldUpgrade:  true,
			description:    "should allow complex version upgrade within same major version",
		},
		{
			name:           "complex major upgrade blocked",
			versionTarget:  "v3.1.0",
			currentVersion: makeVersion("v2.5.3"),
			shouldUpgrade:  false,
			description:    "should block complex major version upgrade",
		},
		{
			name:           "pre-release version upgrade allowed",
			versionTarget:  "v1.0.1-beta.1",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  true,
			description:    "should allow pre-release version upgrade within same major version",
		},
		{
			name:           "pre-release major upgrade blocked",
			versionTarget:  "v2.0.0-alpha.1",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  false,
			description:    "should block pre-release major version upgrade",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// Create test logger
			testLogger := zerolog.New(zerolog.NewTestWriter(t)).With().Logger()

			// Call the function and capture the result
			result := shouldUpgrade(tc.versionTarget, tc.currentVersion, &testLogger)

			// Assert the expected result
			assert.Equal(t, tc.shouldUpgrade, result, tc.description)
		})
	}
}

func Test_selfUpgradeCheck(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipped due to Windows file locking issue on Github Action runners")
	}

	// Helper function to create a version
	makeVersion := func(v string) *semver.Version {
		ver, err := semver.NewVersion(v)
		if err != nil {
			t.Fatalf("failed to create version %s: %v", v, err)
		}
		return ver
	}

	tests := []struct {
		name           string
		versionTarget  string
		currentVersion *semver.Version
		shouldUpgrade  bool
		description    string
	}{
		{
			name:           "upgrade allowed",
			versionTarget:  "v1.0.1",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  true,
			description:    "should allow upgrade and attempt to perform it",
		},
		{
			name:           "upgrade blocked",
			versionTarget:  "v2.0.0",
			currentVersion: makeVersion("v1.0.0"),
			shouldUpgrade:  false,
			description:    "should block upgrade and not attempt to perform it",
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// Create test logger
			testLogger := zerolog.New(zerolog.NewTestWriter(t)).With().Logger()

			// Call the function and capture the result
			result := selfUpgradeCheck(tc.versionTarget, tc.currentVersion, &testLogger)

			// Assert the expected result
			assert.Equal(t, tc.shouldUpgrade, result, tc.description)
		})
	}
}

func Test_performUpgrade(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipped due to Windows file locking issue on Github Action runners")
	}

	tests := []struct {
		name           string
		versionTarget  string
		expectedResult bool
		description    string
	}{
		{
			name:           "valid version target",
			versionTarget:  "v1.0.1",
			expectedResult: true,
			description:    "should attempt to perform upgrade with valid version target",
		},
		{
			name:           "empty version target",
			versionTarget:  "",
			expectedResult: true,
			description:    "should attempt to perform upgrade even with empty version target",
		},
	}

	// newUpgradeCmd is stubbed in TestMain so performUpgrade does not re-exec
	// (and fork-bomb) the test binary; see the comment there.
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			// Call the function and capture the result
			result := performUpgrade(tc.versionTarget)
			assert.Equal(t, tc.expectedResult, result, tc.description)
		})
	}
}

// On mobile the app store updates ctrld with the app, and the sandbox does not
// let ctrld start the upgrade command.
func Test_selfUpgradeCheckSkipsMobile(t *testing.T) {
	oldIsMobile, oldUpgradeCmd := isMobile, newUpgradeCmd
	t.Cleanup(func() { isMobile, newUpgradeCmd = oldIsMobile, oldUpgradeCmd })
	isMobile = func() bool { return true }
	started := false
	newUpgradeCmd = func(string) *exec.Cmd { started = true; return exec.Command("true") }
	logger := zerolog.Nop()

	upgraded := selfUpgradeCheck("v1.0.1", semver.MustParse("v1.0.0"), &logger)

	assert.False(t, upgraded)
	assert.False(t, started, "the upgrade command was made on mobile")
}
