package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Masterminds/semver/v3"
	"github.com/kardianos/service"
	"github.com/rs/zerolog"
	"github.com/spf13/viper"
	"golang.org/x/sync/singleflight"
	"tailscale.com/net/netmon"
	"tailscale.com/net/tsaddr"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/clientinfo"
	"github.com/Control-D-Inc/ctrld/internal/controld"
	"github.com/Control-D-Inc/ctrld/internal/dnscache"
	"github.com/Control-D-Inc/ctrld/internal/mobile"
	ctrldnet "github.com/Control-D-Inc/ctrld/internal/net"
	"github.com/Control-D-Inc/ctrld/internal/router"
	"github.com/Control-D-Inc/ctrld/internal/router/dnsmasq"
	"github.com/Control-D-Inc/ctrld/internal/router/openwrt"
)

const (
	defaultSemaphoreCap  = 256
	ctrldLogUnixSock     = "ctrld_start.sock"
	ctrldControlUnixSock = "ctrld_control.sock"
	// iOS unix socket name max length is 11.
	ctrldControlUnixSockMobile = "cd.sock"
	upstreamPrefix             = "upstream."
	upstreamOS                 = upstreamPrefix + "os"
	upstreamOSLocal            = upstreamOS + ".local"
	dnsWatchdogDefaultInterval = 20 * time.Second
	ctrldServiceName           = "ctrld"
)

// RecoveryReason provides context for why we are waiting for recovery.
// recovery involves removing the listener IP from the interface and
// waiting for the upstreams to work before returning
type RecoveryReason int

const (
	RecoveryReasonNetworkChange RecoveryReason = iota
	RecoveryReasonRegularFailure
	RecoveryReasonOSFailure
)

// ControlSocketName returns name for control unix socket.
func ControlSocketName() string {
	if isMobile() {
		return ctrldControlUnixSockMobile
	} else {
		return ctrldControlUnixSock
	}
}

// logf is a function variable used for logging formatted debug messages with optional arguments.
// This is used only when creating a new DNS OS configurator.
var logf = func(format string, args ...any) {
	mainLog.Load().Debug().Msgf(format, args...)
}

var svcConfig = &service.Config{
	Name:        ctrldServiceName,
	DisplayName: "Control-D Helper Service",
	Description: "A highly configurable, multi-protocol DNS forwarding proxy",
	Option:      service.KeyValue{},
}

var useSystemdResolved = false

type pfAnchorCheckResult uint8

const (
	pfAnchorCheckSkipped pfAnchorCheckResult = iota
	pfAnchorCheckIntact
	pfAnchorCheckRestored
	pfAnchorCheckDeferred
	pfAnchorCheckFailed
)

type prog struct {
	mu                  sync.Mutex
	waitCh              chan struct{}
	stopCh              chan struct{}
	pinCodeValidCh      chan struct{}
	reloadCh            chan struct{} // For Windows.
	reloadDoneCh        chan reloadDone
	apiReloadCh         chan *ctrld.Config
	apiForceReloadCh    chan struct{}
	apiForceReloadGroup singleflight.Group
	logConn             net.Conn
	logConnMu           sync.Mutex
	cs                  *controlServer
	csSetDnsDone        chan struct{}
	csSetDnsOk          bool
	dnsWg               sync.WaitGroup
	// upstreamWarmUp tracks the upstream warm-ups that setupUpstream starts.
	upstreamWarmUp       sync.WaitGroup
	dnsWatcherClosedOnce sync.Once
	dnsWatcherStopCh     chan struct{}
	rc                   *controld.ResolverConfig
	// networkBound decides whether a Network Bound profile is enforced on
	// the current network.
	networkBound networkBoundState
	// dnsRoutingFlush flushes the DNS caches after a change of which server
	// answers a name (dns_routing_flush.go), made once by dnsRoutingFlusherFor.
	dnsRoutingFlush     *dnsRoutingFlusher
	dnsRoutingFlushOnce sync.Once

	cfg                       *ctrld.Config
	localUpstreams            []string
	ptrNameservers            []string
	appCallback               *AppCallback
	cache                     dnscache.Cacher
	cacheFlushDomainsMap      map[string]struct{}
	sema                      semaphore
	ciTable                   *clientinfo.Table
	um                        *upstreamMonitor
	router                    router.Router
	ptrLoopGuard              *loopGuard
	lanLoopGuard              *loopGuard
	metricsQueryStats         atomic.Bool
	queryFromSelfMap          sync.Map
	initInternalLogWriterOnce sync.Once
	internalLogWriter         *logWriter
	internalJournalWriter     *logWriter
	querySampler              errorSampler
	internalDomainProbes      internalDomainProber
	lastNetworkState          atomic.Pointer[netmon.State]
	logUpload                 logUploadGate
	logSendMu                 sync.Mutex
	logSendStopped            bool
	logSend                   *logSendServer
	runningIface              string
	requiredMultiNICsConfig   bool
	// serviceInterceptMode is the intercept mode the running service reported
	// ("dns", "hard" or "") when a CLI command read its interface over the
	// control socket. Commands that stop the service use it to pick their DNS
	// cleanup; the CLI process has no intercept state of its own.
	serviceInterceptMode      string
	adDomain                  string
	hasLocalDNS               bool
	runningOnDomainController bool

	// The network journal state. The value fields here hold a mutex, so no
	// code may copy a prog. Every user of a prog holds a pointer to it.
	networkNoise    noiseCoalescer
	wake            wakeReporter
	repeats         repeatLogger //lint:ignore U1000 used on darwin
	dnsConfig       *dnsConfigPoller
	health          *queryHealth
	snapshotWrites  snapshotLimiter
	lastNAT64Mu     sync.Mutex
	lastNAT64Logged string

	// selfUninstallMu is held for the whole device check, so endDeviceCheck
	// waits for a check in progress. The answers of the DNS handler never take
	// it.
	selfUninstallMu   sync.Mutex
	refusedQueryCount atomic.Int64
	canSelfUninstall  atomic.Bool
	// selfUninstalling is set while a desktop uninstall runs, so a second one
	// does not start next to it.
	selfUninstalling atomic.Bool

	// startedInAPIMaintenance records that this run began on the configuration
	// already on disk because the API was in maintenance, so it holds no answer
	// from the API at all. The reload loop retries faster while it is set, and
	// clears it once a recovered configuration has been applied - not when a
	// fetch returns, because the reload receiver fetches again and can fail.
	startedInAPIMaintenance atomic.Bool
	// checkingSelfUninstall is set by the answer that starts a device check,
	// and the end of the cool-off clears it. A check that ends with its run
	// leaves it set, so late answers start no other check.
	checkingSelfUninstall atomic.Bool
	// deviceCheckEnded stops device checks after finishRun. Only mobile sets
	// it. Each mobile run has its own prog, so it never reaches the next run.
	// Guarded by selfUninstallMu.
	deviceCheckEnded bool
	// coolOff replaces deviceCheckCoolOff for this prog when it is set. Only
	// tests set it, before the run starts. A package variable would be read by
	// the cool-off goroutine of an earlier test while the next test writes it.
	coolOff time.Duration

	loopMu sync.Mutex
	loop   map[string]bool
	// selfLoops reports ctrld's own DNS queries that came back to the listener.
	selfLoops selfLoopReporter
	// selfLoopSuspects reports copies that matched a question, not an ID.
	selfLoopSuspects selfLoopReporter

	recoveryCancelMu sync.Mutex
	recoveryCancel   context.CancelFunc
	recoveryRunning  atomic.Bool
	// recoveryGen counts handleRecovery invocations that reached the
	// recovery-context stage; each recovery captures its own generation and
	// only touches shared recovery state if it is still the newest (#597).
	recoveryGen atomic.Uint64

	// OS-only failures can refresh the resolver without owning global recovery.
	osRecoveryRefreshMu    sync.Mutex
	osRecoveryRefreshAt    time.Time
	osRecoverySkipLogAt    time.Time
	osRecoverySkipUpstream string

	// All deltas get an ID. Only accepted deltas replace recovery ownership.
	networkTransitionGen    atomic.Uint64
	networkAcceptedGen      atomic.Uint64
	networkSourceMu         sync.Mutex
	networkSourceState      *netmon.State
	networkSourceEpoch      *netmon.State
	networkSourceReadFailed bool
	// netmon hands a minor callback the cached major snapshot in Old, so the
	// diff keeps the state that the callback before it reported.
	networkDeltaState *netmon.State
	networkDeltaEpoch *netmon.State

	// recoveryDebounceTimer coalesces rapid NetworkChange recovery triggers
	// into a single handleRecovery call. Only handleRecovery is debounced —
	// all other state updates (IP, pf anchor, VPN DNS) run immediately.
	recoveryDebounceMu    sync.Mutex
	recoveryDebounceTimer *time.Timer

	// recoveryBypass is set when dns-intercept mode enters recovery.
	// When true, proxy() forwards all queries to OS/DHCP resolver
	// instead of using the normal upstream flow.
	recoveryBypass atomic.Bool

	// osResolverStaleUntil is when the OS resolver's nameservers stop being
	// treated as read before the last network change, in Unix nanoseconds.
	// See os_resolver_stale.go.
	osResolverStaleUntil atomic.Int64

	// networkEpoch counts the events after which the upstream connections
	// may predate the network: accepted network changes and wakes. See
	// fresh_connection.go.
	networkEpoch atomic.Uint64
	connRenewMu  sync.Mutex
	// sleepWatch finds a sleep of the host between two queries.
	sleepWatch sleepWatch

	// dns64 tracks DNS64/NAT64 synthesis state for IPv6-only networks
	// without client-side 464XLAT. See cmd/cli/dns64.go.
	dns64 dns64State

	// interceptDNSTargetService names the macOS network service on which
	// ctrld set a loopback DNS value because the service provided no usable
	// IPv4 DNS while DNS intercept mode was active (issue #533);
	// interceptDNSTargetSetValue records the exact value set. Both empty when
	// no target is set. Guarded by interceptDNSTargetMu.
	//
	interceptDNSTargetMu sync.Mutex
	//lint:ignore U1000 used in Darwin code.
	interceptDNSTargetService  string
	interceptDNSTargetSetValue string
	//lint:ignore U1000 used in Darwin code.
	interceptDNSTargetLoaded bool
	// interceptIPv6OnlySeen and interceptIPv6OnlyTimer track an IPv6-only
	// observation that has not yet held long enough to admit a target
	// (issue #629). Guarded by interceptDNSTargetMu.
	//lint:ignore U1000 used in Darwin code.
	interceptIPv6OnlySeen ipv6OnlyObservation
	//lint:ignore U1000 used in Darwin code.
	interceptIPv6OnlyTimer *time.Timer

	// interceptTargetMirror holds the same value as interceptDNSTargetSetValue
	// for readers that must not wait: the mutex above covers networksetup
	// calls that take seconds.
	interceptTargetMirror atomic.Value // holds string

	// DNS intercept mode state (platform-specific).
	// On Windows: *wfpState, on macOS: *pfState, nil on other platforms.
	dnsInterceptState any

	// lanFallback answers LAN names from NetBIOS/mDNS in Windows Intercept
	// mode when DNS has none (issue #674). Created on first use; nil on other
	// platforms.
	lanFallback     *lanNameFallback
	lanFallbackOnce sync.Once

	// dnsInterceptMu serializes DNS intercept lifecycle transitions - start, stop and
	// the health monitor's rebuild - and guards every write to dnsInterceptState, so a
	// service stop can never interleave with a monitor-driven rebuild.
	dnsInterceptMu sync.Mutex //lint:ignore U1000 used on windows

	// dnsInterceptStopRequested is set while a stop waits for dnsInterceptMu. The
	// health and recovery flows read it as a shutdown signal and abandon their work,
	// rather than making the stop wait out their probe backoffs.
	dnsInterceptStopRequested atomic.Bool //lint:ignore U1000 used on windows

	// nrptTransitionMu makes one NRPT ownership transition - observe, mutate, signal,
	// record owner - atomic against shutdown and against another transition. It is
	// deliberately finer-grained than dnsInterceptMu: it is taken for the duration of a
	// single transition, never across the recovery flows' probe backoffs.
	nrptTransitionMu sync.Mutex //lint:ignore U1000 used on windows

	// lastTunnelIfaces tracks the tunnel set included in the last successfully loaded
	// pf anchor. Pending tunnel state is kept separately so failed PF work is retried
	// instead of being mistaken for an applied update. Protected by mu.
	lastTunnelIfaces []string //lint:ignore U1000 used on darwin
	// lastLoggedTunnelIfaces is the tunnel set of the last logged event. The
	// reconcile retries a set until it succeeds, so a diff of the applied set
	// repeats one event at every retry.
	lastLoggedTunnelIfaces []string //lint:ignore U1000 used on darwin
	pendingTunnelIfaces    []string //lint:ignore U1000 used on darwin
	hasPendingTunnelIfaces bool     //lint:ignore U1000 used on darwin

	// pfStabilizing is true while we're waiting for a VPN's pf ruleset to settle.
	// While true, the watchdog and network change callbacks do NOT restore our rules.
	pfStabilizing atomic.Bool

	// pfStabilizeCancel cancels the active stabilization goroutine, if any.
	// Protected by mu.
	pfStabilizeCancel context.CancelFunc //lint:ignore U1000 used on darwin

	// pfLastRestoreTime records when we last restored our anchor (unix millis).
	// Used to detect immediate re-wipes (VPN reconnect cycle).
	pfLastRestoreTime atomic.Int64 //lint:ignore U1000 used on darwin

	// pfBackoffMultiplier tracks exponential backoff for stabilization.
	// Resets to 0 when rules survive for >60s.
	pfBackoffMultiplier atomic.Int32 //lint:ignore U1000 used on darwin

	// pfMonitorRunning ensures only one pfInterceptMonitor goroutine runs at a time.
	// When an interface appears/disappears, we spawn a monitor that probes pf
	// interception with exponential backoff and auto-heals if broken.
	pfMonitorRunning atomic.Bool //lint:ignore U1000 used on darwin

	// pfEnsureRunning ensures only one pf validation or mutation runs at a time.
	// Network callbacks, VPN exemption updates, delayed rechecks, probes, and the
	// watchdog can converge during macOS churn; concurrent pfctl/scutil work can
	// exhaust process/file limits or interleave anchor snapshots.
	pfEnsureRunning atomic.Bool //lint:ignore U1000 used on darwin

	// pfExecBackoffUntil suppresses pf anchor validation after pfctl/scutil execs
	// fail due host resource exhaustion (fork unavailable, too many open files).
	pfExecBackoffUntil atomic.Int64 //lint:ignore U1000 used on darwin

	// pfDelayedRecheckTimers coalesces delayed DNS-intercept rechecks after noisy
	// network changes. Protected by pfDelayedRecheckMu.
	pfDelayedRecheckMu     sync.Mutex    //lint:ignore U1000 used on darwin
	pfDelayedRecheckTimers []*time.Timer //lint:ignore U1000 used on darwin

	// pfSettleFollowupTimer is the pending post-settle VPN DNS refresh, if any.
	// Tracked so teardown can cancel it and a later stabilization replaces it
	// instead of stacking another copy of the same refresh. Protected by
	// pfDelayedRecheckMu.
	pfSettleFollowupTimer *time.Timer //lint:ignore U1000 used on darwin

	// pfIgnoredChangeLastReconcile bounds immediate pf/VPN-DNS work for noisy
	// ignored macOS network deltas. Tunnel changes bypass this limit, and the
	// existing delayed checks provide a trailing reconciliation after churn.
	pfIgnoredChangeLastReconcile atomic.Int64 //lint:ignore U1000 used on darwin

	// interceptProbes maps the domain of each pending interception probe to the channel
	// that probe waits on. A probe verifies that interception is actually translating or
	// redirecting packets, not merely present in rule text: the DNS handler looks up
	// incoming queries here and signals the matching waiter.
	//
	// It holds one entry per in-flight probe rather than a single slot, because probes do
	// overlap - the health monitor, a handback and a heal cycle can each have one out at
	// the same time - and a single slot means the last registration wins and the loser
	// waits out its timeout for a query that was answered. A false failure then triggers
	// recovery work that was not needed.
	//
	// Registrations are rare and lookups happen on every query, so the map is stored as
	// an immutable snapshot behind an atomic: readers never take a lock, writers copy
	// under interceptProbeMu.
	interceptProbes  atomic.Value // map[string]chan struct{}
	interceptProbeMu sync.Mutex   //lint:ignore U1000 written only by registerInterceptProbe, used on darwin/windows

	// VPN DNS manager for split DNS routing when intercept mode is active.
	vpnDNS *vpnDNSManager
	// Serializes journal reads with publication after an intercept startup retry.
	vpnDNSJournalMu sync.Mutex

	started       chan struct{}
	onStartedDone chan struct{}
	// servedListeners holds the keys of the listeners that have a DNS
	// server. A reload does not start or stop DNS servers.
	servedListeners []string
	// servedAs maps the key of a served listener to the key of the listener
	// config that its DNS server serves, when a reload on mobile changed it.
	// It is guarded by mu.
	servedAs  map[string]string
	onStarted []func()
	onStopped []func()

	netMonitorMu     sync.Mutex
	netMonitor       networkChangeMonitor
	netMonitorClosed bool
	netMonitorStopCh chan struct{}
	restoreOnce      sync.Once
	restoreErr       error
	releaseOnce      sync.Once
	csStopOnce       sync.Once
	runDone          chan struct{}
	runAbortCh       chan struct{}
	listenerWg       sync.WaitGroup
	apiReloadWg      sync.WaitGroup
	osStateMu        sync.Mutex
	osStateRestored  bool

	// netMonitorWG tracks admitted callbacks and their recovery work. Admission
	// is serialized with shutdown under netMonitorMu; no Add races with Wait.
	netMonitorWG        sync.WaitGroup
	netMonitorCloseOnce sync.Once
	// tunnelResolverRecheckTimer is the pending route table recheck of the
	// Tailscale tunnel resolvers. Protected by tunnelResolverRecheckMu.
	tunnelResolverRecheckMu    sync.Mutex
	tunnelResolverRecheckTimer *time.Timer
	// Published by the joined initializer; read only after runDone.
	waitNetworkJournal func()
}

// setNetMonitor publishes mon as the active network monitor, closing any
// predecessor. It reports false if shutdown already ran, in which case the
// caller owns mon and must not start it.
func (p *prog) setNetMonitor(mon networkChangeMonitor) bool {
	p.netMonitorMu.Lock()
	defer p.netMonitorMu.Unlock()
	if p.netMonitorClosed {
		return false
	}
	old := p.netMonitor
	p.netMonitor = mon
	if old != nil {
		_ = old.Close()
	}
	return true
}

// beginNetworkActivity admits a callback or recovery before shutdown. Every
// successful admission must be paired with netMonitorWG.Done.
func (p *prog) beginNetworkActivity() bool {
	p.netMonitorMu.Lock()
	defer p.netMonitorMu.Unlock()
	if p.netMonitorClosed {
		return false
	}
	p.netMonitorWG.Add(1)
	return true
}

// retryVPNDNSRefresh returns the refresh that a Tailscale route retry of m
// runs. Like other background refreshes it is admitted through the network
// activity gate, and it does nothing once m is no longer the live manager.
func (p *prog) retryVPNDNSRefresh(m *vpnDNSManager) func() {
	return func() {
		if !p.beginNetworkActivity() {
			return
		}
		defer p.netMonitorWG.Done()
		p.vpnDNSJournalMu.Lock()
		live := p.vpnDNS == m
		p.vpnDNSJournalMu.Unlock()
		if live {
			m.Refresh(true)
		}
	}
}

func (p *prog) networkActivityClosed() bool {
	p.netMonitorMu.Lock()
	defer p.netMonitorMu.Unlock()
	return p.netMonitorClosed
}

// networkActivityDone cancels admitted work before service Stop closes stopCh.
func (p *prog) networkActivityDone() <-chan struct{} {
	p.netMonitorMu.Lock()
	defer p.netMonitorMu.Unlock()
	if p.netMonitorStopCh == nil {
		p.netMonitorStopCh = make(chan struct{})
		if p.netMonitorClosed {
			close(p.netMonitorStopCh)
		}
	}
	return p.netMonitorStopCh
}

// closeNetMonitor fences publications and callbacks, cancels recovery, and
// drains admitted work before OS state restoration. netmon.Close alone does
// not join change callbacks. Never hold an admission/state mutex while waiting:
// callbacks and canceled recoveries need those mutexes to finish.
func (p *prog) closeNetMonitor() {
	p.netMonitorCloseOnce.Do(func() {
		p.netMonitorMu.Lock()
		mon := p.netMonitor
		p.netMonitor = nil
		p.netMonitorClosed = true
		if p.netMonitorStopCh != nil {
			close(p.netMonitorStopCh)
		}
		p.netMonitorMu.Unlock()

		p.recoveryDebounceMu.Lock()
		if p.recoveryDebounceTimer != nil {
			p.recoveryDebounceTimer.Stop()
			p.recoveryDebounceTimer = nil
		}
		p.recoveryDebounceMu.Unlock()

		p.recoveryCancelMu.Lock()
		if p.recoveryCancel != nil {
			p.recoveryCancel()
		}
		p.recoveryCancelMu.Unlock()

		if mon != nil {
			_ = mon.Close()
			mainLog.Load().Debug().Msg("network monitor stopped")
		}
		p.netMonitorWG.Wait()
	})
}

func (p *prog) Start(s service.Service) error {
	go p.runWait()
	return nil
}

// runWait runs ctrld components, waiting for signal to reload.
func (p *prog) runWait() {
	if p.runDone != nil {
		defer close(p.runDone)
	}
	reloadSigCh := make(chan os.Signal, 1)
	defer stopNotifyReloadSigCh(reloadSigCh)
	notifyReloadSigCh(reloadSigCh)

	reload := false
	logger := mainLog.Load()
	for {
		reloadCh := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			p.run(reload, reloadCh)
			reload = true
		}()

		var newCfg *ctrld.Config
		select {
		case sig := <-reloadSigCh:
			logger.Notice().Msgf("got signal: %s, reloading...", sig.String())
		case <-p.reloadCh:
			logger.Notice().Msg("reloading...")
		case apiCfg := <-p.apiReloadCh:
			newCfg = apiCfg
		case <-p.stopCh:
			close(reloadCh)
			<-done
			return
		case <-p.runAbortCh:
			close(reloadCh)
			<-done
			return
		}

		waitOldRunDone := func() {
			close(reloadCh)
			<-done
		}

		if newCfg == nil {
			newCfg = &ctrld.Config{}
			// After a start that wrote the default config, viper names no
			// file, so only configFileForWrite finds it.
			confFile := configFileForWrite()
			v := viper.NewWithOptions(viper.KeyDelimiter("::"))
			ctrld.InitConfig(v, "ctrld")
			v.SetConfigFile(confFile)
			if err := v.ReadInConfig(); err != nil {
				logger.Err(err).Msg("could not read new config")
				waitOldRunDone()
				continue
			}
			if err := v.Unmarshal(&newCfg); err != nil {
				logger.Err(err).Msg("could not unmarshal new config")
				waitOldRunDone()
				continue
			}
			if cdUID != "" {
				rc, err := p.fetchCDConfigBoundedByLifetime(newCfg)
				if err != nil {
					logger.Err(err).Msg("could not fetch ControlD config")
					waitOldRunDone()
					continue
				} else {
					p.mu.Lock()
					p.rc = rc
					p.mu.Unlock()
					p.applyNetworkBound(rc)
				}
			}
		}

		// Though the log configuration could not be changed during reloading, we still need to
		// process the current flags here, so runtime internal logs can be used correctly.
		processLogAndCacheFlags(v, newCfg)

		waitOldRunDone()

		p.mu.Lock()
		curListener := p.cfg.Listener
		p.mu.Unlock()

		for n, lc := range newCfg.Listener {
			curLc := curListener[n]
			if curLc == nil {
				continue
			}
			if lc.IP == "" {
				lc.IP = curLc.IP
			}
			if lc.Port == 0 {
				lc.Port = curLc.Port
			}
		}
		if err := validateConfig(newCfg); err != nil {
			logger.Err(err).Msg("invalid config")
			continue
		}
		// As at a start, the whole config must be valid before the mobile
		// rule drops all listeners but the first.
		var servedAs map[string]string
		if isMobile() && cdUID != "" {
			servedAs = p.keepMobileListener(newCfg, logger)
		}
		if dropped := droppedListeners(p.servedListeners, servedAs, newCfg); len(dropped) > 0 {
			// The DNS server of a dropped listener keeps running, and its
			// handler needs the config of that listener.
			logger.Error().Msgf("reload refused: the new config has no %s, which is running; restart ctrld to apply the new config", strings.Join(dropped, ", "))
			p.maintenanceConfigNeedsRestart(*logger)
			p.reportReloadDone(reloadDone{restartNeeded: true})
			continue
		}

		addExtraSplitDnsRule(newCfg)
		persistManagedConfig(newCfg, logger)

		// This needs to be done here, otherwise, the DNS handler may observe an invalid
		// upstream config because its initialization function have not been called yet.
		mainLog.Load().Debug().Msg("setup upstream with new config")
		p.setupUpstream(newCfg)
		// The configuration is in effect now. Every failure above continues the
		// loop without applying anything, so a run that started in maintenance
		// stays pending and keeps retrying until one gets this far. A config
		// that drops a running listener is the exception: a retry gets the same
		// config, so its refusal ends the pending state.
		p.maintenanceConfigApplied(*logger)

		// The DNS handlers read the listener configs without a lock once they
		// are published, so they are complete before that.
		for _, lc := range newCfg.Listener {
			lc.Init()
		}
		initNetworkIPNets(newCfg)
		p.mu.Lock()
		oldUpstreams := p.cfg.Upstream
		*p.cfg = *newCfg
		p.servedAs = servedAs
		// In DNS-intercept mode on macOS, the DNS listener is bound once at startup and is
		// NOT re-bound on reload (see prog.run: serveDNS is started only when !reload). When
		// the configured/generated port (e.g. 127.0.0.1:53) is unavailable at startup because
		// mDNSResponder owns *:53, ctrld falls back to an alternate local port (e.g. 5354).
		// The on-disk config still declares 53, so adopting it here would revert p.cfg to a
		// port nothing is listening on, and the pf rdr rules/probes rebuilt from p.cfg would
		// target a dead port. Since a reload cannot move the running listener anyway, keep
		// p.cfg pointing at the actual bound listener. The on-disk config (written above) is
		// left unchanged. See #551.
		if dnsIntercept && runtime.GOOS == "darwin" {
			preserveBoundListeners(p.cfg.Listener, curListener)
		}
		p.mu.Unlock()

		closeReplacedUpstreams(oldUpstreams, newCfg.Upstream)
		p.applyDebugLogBudget(debugLogBudget(&newCfg.Service, router.Name() != ""))
		// The header names the mode, the listeners, and the upstreams, so the
		// open files take the values of the config that now runs.
		p.refreshLogHeader()

		logger.Notice().Msg("reloading config successfully")
		p.reportReloadDone(reloadDone{})
	}
}

// reloadDone is what runWait tells the reload handler of the control server.
type reloadDone struct {
	// restartNeeded is set when runWait refused the new config, because only
	// a restart of ctrld can apply it.
	restartNeeded bool
}

// reportReloadDone does not block, because a reload from a signal or from the
// API has no control server request that waits for it.
func (p *prog) reportReloadDone(done reloadDone) {
	select {
	case p.reloadDoneCh <- done:
	default:
	}
}

// keepMobileListener gives a reload on mobile in Control D mode the listener
// of a start. A start serves only the first listener of the config, at a
// fixed address. So the DNS server of the run keeps its address and serves
// the first listener of newCfg, with the settings and the default upstream
// of that listener. newCfg loses its other listeners, as at a start. The
// result maps the served key to the key of that listener. It is nil when the
// run does not serve one listener or newCfg has no first listener.
func (p *prog) keepMobileListener(newCfg *ctrld.Config, logger *zerolog.Logger) map[string]string {
	if len(p.servedListeners) != 1 {
		return nil
	}
	servedKey := p.servedListeners[0]
	curKey, running := p.listenerConfig(servedKey)
	if running == nil {
		return nil
	}
	firstKey, ok := newCfg.FirstListenerKey()
	lc := newCfg.Listener[firstKey]
	if !ok || lc == nil {
		return nil
	}
	lc.IP, lc.Port = running.IP, running.Port
	newCfg.Listener = map[string]*ctrld.ListenerConfig{firstKey: lc}
	if firstKey != curKey {
		logger.Notice().Msgf("reload: the DNS server of [listener.%s] serves [listener.%s] of the new config from now on, at the same address", servedKey, firstKey)
	}
	return map[string]string{servedKey: firstKey}
}

// configKey returns the key of the listener config that the DNS server of
// the served listener key serves.
func configKey(served string, servedAs map[string]string) string {
	if key, ok := servedAs[served]; ok {
		return key
	}
	return served
}

// droppedListeners returns, as "[listener.N]", each served listener whose
// config the new config does not have. servedAs is as in configKey.
func droppedListeners(served []string, servedAs map[string]string, newCfg *ctrld.Config) []string {
	var dropped []string
	for _, key := range served {
		if newCfg.Listener[configKey(key, servedAs)] == nil {
			dropped = append(dropped, "[listener."+key+"]")
		}
	}
	return dropped
}

// preserveBoundListeners overrides the IP/Port of each listener in newListeners with the
// actual bound address from curListeners when they differ, logging the divergence. It is used
// on config reload in DNS-intercept mode where the running listener is never re-bound, so a
// port change on disk (e.g. reverting a fallback 5354 back to the generated 53) must not be
// applied to the in-memory config that drives pf rdr rules and probes.
//
// Preservation is limited to fallback-eligible (default/unset, i.e. 127.0.0.1:53) listeners.
// An explicit, non-default listener in the reloaded config is an intentional change that must
// be applied: tryUpdateListenerConfigIntercept binds explicit listeners exactly (no fallback),
// and the control-server reload handler detects the IP/port diff to trigger a restart that
// re-binds. Reverting an explicit change here would make that comparison return 200 instead of
// 201, silently dropping the new listener. See #551.
func preserveBoundListeners(newListeners, curListeners map[string]*ctrld.ListenerConfig) {
	for n, curLc := range curListeners {
		newLc := newListeners[n]
		if newLc == nil || curLc == nil {
			continue
		}
		if newLc.IP == curLc.IP && newLc.Port == curLc.Port {
			continue
		}
		if isExplicitInterceptListener(newLc.IP, newLc.Port) {
			continue
		}
		mainLog.Load().Info().
			Str("configured", net.JoinHostPort(newLc.IP, strconv.Itoa(newLc.Port))).
			Str("actual", net.JoinHostPort(curLc.IP, strconv.Itoa(curLc.Port))).
			Msg("DNS intercept: preserving actual bound listener across reload; on-disk config port not applied to running listener")
		newLc.IP = curLc.IP
		newLc.Port = curLc.Port
	}
}

func (p *prog) preRun() {
	if iface == autoIface {
		iface = defaultIfaceName()
		p.requiredMultiNICsConfig = requiredMultiNICsConfig()
	}
	p.runningIface = iface
}

// ownsDeviceDNS reports whether ctrld may change the DNS settings of the
// device. The iOS app owns them, and an iOS extension runs under launchd, so a
// check for a service run does not exclude it. Android keeps the earlier
// behavior.
//
// On OpenWrt, GL.iNet included, the router's dnsmasq owns them: router Setup
// points dnsmasq at ctrld, and /etc/resolv.conf already names dnsmasq. Taking
// over that file as on a Linux host replaced OpenWrt's symlink, and a stop
// then wrote the WAN's DHCP DNS into it, so the router bypassed dnsmasq.
func (p *prog) ownsDeviceDNS() bool {
	return !mobile.IsIOS() && !dnsmasqOwnsDeviceDNSFn()
}

// dnsmasqOwnsDeviceDNSFn reports whether the router's dnsmasq owns the DNS
// settings of the device. A variable so tests can act as an OpenWrt router.
var dnsmasqOwnsDeviceDNSFn = func() bool { return router.Name() == openwrt.Name }

// releaseResolvConfFn hands /etc/resolv.conf back to the system when an earlier
// ctrld run replaced it. A variable so tests do not touch the host's file.
var releaseResolvConfFn = releaseResolvConf

func (p *prog) postRun() {
	if runningAsService() {
		if runtime.GOOS == "windows" {
			isDC, roleInt := isRunningOnDomainController()
			p.runningOnDomainController = isDC
			mainLog.Load().Debug().Msgf("running on domain controller: %t, role: %d", p.runningOnDomainController, roleInt)
		}
		ownsDeviceDNS := p.ownsDeviceDNS()
		// A Windows organization can install a GP-owned NRPT catch-all before
		// starting ctrld. Detect that policy before resetDNS touches adapter DNS;
		// startDNSIntercept will then prove the rule functionally before adopting it.
		if ownsDeviceDNS && !p.skipInitialDNSReset() {
			resetDNSAtStartFn(p)
		}
		// A router upgraded from a release that took over /etc/resolv.conf
		// can still have ctrld's file in place, naming the WAN's DNS.
		if dnsmasqOwnsDeviceDNSFn() {
			releaseResolvConfFn()
		}
		ns, systemNameservers := initializeOsResolverWithSystemNameserversFn(false, osResolverReasonStart)
		mainLog.Load().Debug().Msgf("initialized OS resolver with nameservers: %v", ns)
		if ownsDeviceDNS {
			p.setDNS(systemNameservers)
		}
		p.csSetDnsDone <- struct{}{}
		close(p.csSetDnsDone)
	}
}

type resolverConfigFetch = func(context.Context, *controld.ResolverConfigRequest, bool) (*controld.ResolverConfig, error)

var fetchResolverConfigForReload = controld.FetchResolverConfig

// updateCustomLastFailed tells the API that the custom config is invalid.
// Tests replace it.
var updateCustomLastFailed = controld.UpdateCustomLastFailed

// startAPIConfigReload starts one program-lifetime worker, not one per reload.
func (p *prog) startAPIConfigReload() {
	p.apiReloadWg.Add(1)
	go func() {
		defer p.apiReloadWg.Done()
		p.apiConfigReload()
	}()
}

// refreshMetadata collects the metadata of the reload request that the
// refetch_time ticker sends. It adds the user of the active login session, so
// the API learns who is logged in once per refetch interval. A forced reload
// and a maintenance retry send ctrld.SystemMetadataRuntime: a DNS query can
// force a reload, and the user lookup must not run as often as that. Tests
// replace it.
var refreshMetadata = ctrld.SystemMetadataRefresh

// fetchUntilDone fills req.Metadata and runs the fetch on its own goroutine.
// It returns the answer, or ctx.Err() when ctx ends first. The metadata
// collection queries the system (WMI, system_profiler) without the context,
// so it does not stop at the cancel, and the stop must not wait for it. The
// caller reads the globals into metadata, fetch, req and dev, because the
// goroutine can outlive the run, and the next run writes them. The goroutine
// touches nothing else of the run.
// fetchGoroutines counts the goroutines of fetchUntilDone. A test waits for
// them before another test changes a global that they read.
var fetchGoroutines sync.WaitGroup

func fetchUntilDone(ctx context.Context, metadata func(context.Context) map[string]string, fetch resolverConfigFetch, req *controld.ResolverConfigRequest, dev bool) (*controld.ResolverConfig, error) {
	type answer struct {
		rc  *controld.ResolverConfig
		err error
	}
	fetched := make(chan answer, 1)
	fetchGoroutines.Add(1)
	go func() {
		defer fetchGoroutines.Done()
		req.Metadata = metadata(ctx)
		rc, err := fetch(ctx, req, dev)
		fetched <- answer{rc, err}
	}()
	select {
	case a := <-fetched:
		return a.rc, a.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// apiConfigReload calls API to check for latest config update then reload ctrld if necessary.
func (p *prog) apiConfigReload() {
	if cdUID == "" {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	watcherDone := make(chan struct{})
	defer func() {
		cancel()
		<-watcherDone
	}()
	go func() {
		defer close(watcherDone)
		select {
		case <-p.stopCh:
		case <-p.runAbortCh:
		case <-ctx.Done():
		}
		cancel()
	}()

	p.mu.Lock()
	refetchInterval := timeDurationOrDefault(p.cfg.Service.RefetchTime, 3600) * time.Second
	p.mu.Unlock()
	ticker := time.NewTicker(refetchInterval)
	defer ticker.Stop()

	logger := mainLog.Load().With().Str("mode", "api-reload").Logger()
	logger.Debug().Msg("starting custom config reload timer")
	lastUpdated := time.Now().Unix()
	curVerStr := curVersion()
	curVer, err := semver.NewVersion(curVerStr)
	isStable := curVer != nil && curVer.Prerelease() == ""
	if err != nil || !isStable {
		l := mainLog.Load().Warn()
		if err != nil {
			l = l.Err(err)
		}
		l.Msgf("current version is not stable, skipping self-upgrade: %s", curVerStr)
	}

	doReloadApiConfig := func(forced bool, metadata func(context.Context) map[string]string, logger zerolog.Logger) {
		if ctx.Err() != nil {
			return
		}
		req := &controld.ResolverConfigRequest{RawUID: cdUID, Version: rootCmd.Version}
		resolverConfig, err := fetchUntilDone(ctx, metadata, fetchResolverConfigForReload, req, cdDev)
		if ctx.Err() != nil {
			return
		}
		selfUninstallCheck(err, p, logger)
		if err != nil {
			logResolverConfigFetchFailure(&logger, err)
			return
		}

		vt := resolverConfig.Ctrld.VersionTarget
		cdVersionTarget.Store(&vt)
		// Performing self-upgrade check for production version.
		if isStable {
			_ = selfUpgradeCheck(resolverConfig.Ctrld.VersionTarget, curVer, &logger)
		}

		deactivationPinKnown.Store(true)
		if resolverConfig.DeactivationPin != nil {
			newDeactivationPin := *resolverConfig.DeactivationPin
			curDeactivationPin := cdDeactivationPin.Load()
			switch {
			case curDeactivationPin != defaultDeactivationPin:
				logger.Debug().Msg("saving deactivation pin")
			case curDeactivationPin != newDeactivationPin:
				logger.Debug().Msg("update deactivation pin")
			}
			cdDeactivationPin.Store(newDeactivationPin)
		} else {
			cdDeactivationPin.Store(defaultDeactivationPin)
		}

		p.mu.Lock()
		rc := p.rc
		p.rc = resolverConfig
		p.mu.Unlock()
		// Network Bound changes only where queries go, so it applies at once
		// without a reload.
		p.applyNetworkBound(resolverConfig)
		noCustomConfig := resolverConfig.Ctrld.CustomConfig == ""
		noExcludeListChanged := true
		// Internal Domains are regenerated from the API response, so an add, a
		// resolver change, a domain change and a removal all reach the endpoint
		// through the same reload as an exclude-list change.
		noInternalDomainsChanged := true
		// A run that started on the configuration on disk has applied no answer
		// from the API yet, so nothing here is known to be current and the
		// response has to reach the apply path instead of being compared
		// against a configuration that was never applied. This holds until the
		// apply lands, not until a fetch returns: the receiver fetches again
		// and can fail, and p.rc is already replaced above, so comparing would
		// make every later response equal the stored one and leave the excludes
		// and Internal Domains of the previous run in place for good.
		pendingRecovery := p.startedInAPIMaintenance.Load()
		if rc != nil && !pendingRecovery {
			slices.Sort(rc.Exclude)
			slices.Sort(resolverConfig.Exclude)
			noExcludeListChanged = slices.Equal(rc.Exclude, resolverConfig.Exclude)
			noInternalDomainsChanged = internalDomainsEqual(rc.SplitDNS, resolverConfig.SplitDNS)
		} else {
			noExcludeListChanged, noInternalDomainsChanged = false, false
		}
		if noCustomConfig && noExcludeListChanged && noInternalDomainsChanged {
			return
		}

		if noCustomConfig && (!noExcludeListChanged || !noInternalDomainsChanged) {
			if !noExcludeListChanged {
				logger.Debug().Msg("exclude list changes detected, reloading...")
			}
			if !noInternalDomainsChanged {
				logger.Info().Msg("internal domain changes detected, reloading...")
			}
			select {
			case p.apiReloadCh <- nil:
			case <-ctx.Done():
			}
			return
		}

		if resolverConfig.Ctrld.CustomLastUpdate > lastUpdated || forced || pendingRecovery {
			lastUpdated = time.Now().Unix()
			cfg := &ctrld.Config{}
			var cfgErr error
			if cfgErr = validateCdRemoteConfig(resolverConfig, cfg); cfgErr == nil {
				setListenerDefaultValue(cfg)
				setNetworkDefaultValue(cfg)
				cfgErr = validateConfig(cfg)
			}
			if cfgErr != nil {
				logger.Warn().Err(cfgErr).Msg("skipping invalid custom config")
				if _, err := updateCustomLastFailed(ctx, cdUID, rootCmd.Version, cdDev, true); err != nil {
					logger.Error().Err(err).Msg("could not mark custom last update failed")
				}
				return
			}
			logger.Debug().Msg("custom config changes detected, reloading...")
			select {
			case p.apiReloadCh <- cfg:
			case <-ctx.Done():
			}
		} else {
			logger.Debug().Msg("custom config does not change")
		}
	}
	// A run that started in maintenance holds no answer from the API, so it
	// waits out the whole refetch interval before it has one. Retry faster
	// until it does, without touching refetch_time: that interval governs
	// every endpoint, and shortening it fleet-wide would multiply load on an
	// API that is by definition already struggling.
	var maintenanceRetry *time.Timer
	var maintenanceRetryC <-chan time.Time
	if p.startedInAPIMaintenance.Load() {
		maintenanceRetry = time.NewTimer(maintenanceReloadDelay())
		defer maintenanceRetry.Stop()
		maintenanceRetryC = maintenanceRetry.C
		logger.Debug().Msg("started on the configuration on disk, retrying the API faster until it answers")
	}
	for {
		select {
		case <-p.apiForceReloadCh:
			doReloadApiConfig(true, ctrld.SystemMetadataRuntime, logger.With().Bool("forced", true).Logger())
		case <-ticker.C:
			doReloadApiConfig(false, refreshMetadata, logger)
		case <-maintenanceRetryC:
			// The normal ticker or a forced reload may have recovered first.
			if !p.startedInAPIMaintenance.Load() {
				maintenanceRetryC = nil
				continue
			}
			doReloadApiConfig(false, ctrld.SystemMetadataRuntime, logger.With().Bool("maintenance_retry", true).Logger())
			if p.startedInAPIMaintenance.Load() {
				maintenanceRetry.Reset(maintenanceReloadDelay())
				continue
			}
			maintenanceRetryC = nil
		case <-ctx.Done():
			return
		}
	}
}

func (p *prog) setupUpstream(cfg *ctrld.Config) {
	localUpstreams := make([]string, 0, len(cfg.Upstream))
	ptrNameservers := make([]string, 0, len(cfg.Upstream))
	isControlDUpstream := false
	for n := range cfg.Upstream {
		uc := cfg.Upstream[n]
		sdns := uc.Type == ctrld.ResolverTypeSDNS
		uc.Init()
		if sdns {
			mainLog.Load().Debug().Msgf("initialized DNS Stamps with endpoint: %s, type: %s", uc.Endpoint, uc.Type)
		}
		isControlDUpstream = isControlDUpstream || uc.IsControlD()
		// uc.Init copies an IP endpoint straight into BootstrapIP, so for a
		// generated Internal Domain upstream these lines would publish the
		// organization's private resolver address at info level. Detail for
		// those upstreams stays at debug; the summary reports counts instead.
		bootstrapEvent := func() *zerolog.Event {
			if strings.HasPrefix(n, internalDomainUpstreamPrefix) {
				return mainLog.Load().Debug()
			}
			return mainLog.Load().Info()
		}
		if uc.BootstrapIP == "" {
			uc.SetupBootstrapIP()
			bootstrapEvent().Msgf("bootstrap IPs for upstream.%s: %q", n, uc.BootstrapIPs())
		} else {
			bootstrapEvent().Str("bootstrap_ip", uc.BootstrapIP).Msgf("using bootstrap IP for upstream.%s", n)
		}
		uc.SetCertPool(rootCertPool)
		p.upstreamWarmUp.Add(1)
		go func() {
			defer p.upstreamWarmUp.Done()
			uc.Ping()
		}()

		if canBeLocalUpstream(uc.Domain) {
			localUpstreams = append(localUpstreams, upstreamPrefix+n)
		}
		if uc.IsDiscoverable() {
			ptrNameservers = append(ptrNameservers, uc.Endpoint)
		}
	}
	// Self-uninstallation is ok If there is only 1 ControlD upstream, and no remote config.
	//
	// Generated Internal Domain resolvers do not count: they come from the
	// managed configuration itself, so counting them would read an ordinary
	// managed install as a custom multi-upstream one and cost the endpoint the
	// REFUSED-triggered deletion check. The value is recomputed rather than
	// only raised, so removing the last Internal Domain - or gaining a real
	// second upstream on reload - is reflected too. The uninstall itself stays
	// gated on the API confirming the device is gone.
	managedUpstreams := 0
	for n := range cfg.Upstream {
		if isGeneratedInternalDomainUpstream(cfg.Upstream[n]) {
			continue
		}
		managedUpstreams++
	}
	p.canSelfUninstall.Store(managedUpstreams == 1 && isControlDUpstream)
	// The DNS handler reads localUpstreams while a reload runs.
	p.mu.Lock()
	p.localUpstreams = localUpstreams
	p.mu.Unlock()
	p.ptrNameservers = ptrNameservers
}

// notifyExitToLogServer writes msgExit to the log connection, if one is
// open, so a waiting "ctrld start" sees this run ended instead of waiting
// out the full timeout. A terminal provisioning path calls this right
// before failing.
func (p *prog) notifyExitToLogServer() {
	p.logConnMu.Lock()
	conn := p.logConn
	p.logConnMu.Unlock()
	if conn != nil {
		_, _ = conn.Write([]byte(msgExit))
	}
}

func (p *prog) closeLogConn() {
	p.logConnMu.Lock()
	conn := p.logConn
	p.logConn = nil
	p.logConnMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}

// reportServeDNSFailure classifies a listener that bound successfully - the
// LISTENER_* codes already rule out a bind conflict - but failed to actually
// serve DNS. No dedicated code exists for this, so it falls back to
// UNCLASSIFIED. notifyExitToLogServer unblocks a waiting "ctrld start"
// before the process exits.
func (p *prog) reportServeDNSFailure(listenerNum string, err error) {
	failRunUnclassified(mainLog.Load().Error().Err(err), fmt.Sprintf("unable to start dns proxy on listener.%s: %v", listenerNum, err), p.notifyExitToLogServer)
	// On mobile the run is already up and waiting for the host app, so report
	// now: the app stops the run, as it would have done for an exit.
	abortOnProvisionFailure(p.appCallback)
}

// run runs the ctrld main components.
//
// The reload boolean indicates that the function is run when ctrld first start
// or when ctrld receive reloading signal. Platform specifics setup is only done
// on started, mean reload is "false".
//
// The reloadCh is used to signal ctrld listeners that ctrld is going to be reloaded,
// so all listeners could be terminated and re-spawned again.
func (p *prog) run(reload bool, reloadCh chan struct{}) {
	// Wait the caller to signal that we can do our logic.
	select {
	case <-p.waitCh:
	case <-p.stopCh:
		return
	case <-p.runAbortCh:
		return
	}
	if stopRequested(p.stopCh) || stopRequested(p.runAbortCh) {
		return
	}
	if !reload {
		p.preRun()
	}
	numListeners := len(p.cfg.Listener)
	if !reload {
		p.started = make(chan struct{}, numListeners)
		if p.cs != nil {
			p.csSetDnsDone = make(chan struct{}, 1)
			p.registerControlServerHandler()
			if err := p.cs.start(); err != nil {
				mainLog.Load().Warn().Err(err).Msg("could not start control server")
			}
			mainLog.Load().Debug().Msgf("control server started: %s", p.cs.addr)
		}
		p.startLogSendServer()
	}
	p.onStartedDone = make(chan struct{})
	// The DNS handler of the running listeners reads these fields for each
	// query while a reload runs, so the reload publishes them under the lock
	// that the handler reads them under.
	p.loopMu.Lock()
	p.loop = make(map[string]bool)
	p.loopMu.Unlock()
	// A loop guard only records the queries in flight, and a reload keeps
	// them in flight. Keep the guards of the first run, so the handler never
	// reads a guard that a reload replaces.
	if p.lanLoopGuard == nil {
		p.lanLoopGuard = newLoopGuard()
	}
	if p.ptrLoopGuard == nil {
		p.ptrLoopGuard = newLoopGuard()
	}
	p.metricsQueryStats.Store(p.cfg.Service.MetricsQueryStats)
	var cacher dnscache.Cacher
	var flushDomains map[string]struct{}
	if p.cfg.Service.CacheEnable {
		lru, err := dnscache.NewLRUCache(p.cfg.Service.CacheSize)
		if err != nil {
			mainLog.Load().Error().Err(err).Msg("failed to create cacher, caching is disabled")
		} else {
			cacher = lru
			// Fill the map before it is published: the handler reads it with
			// no copy.
			flushDomains = make(map[string]struct{}, len(p.cfg.Service.CacheFlushDomains))
			for _, domain := range p.cfg.Service.CacheFlushDomains {
				flushDomains[canonicalName(domain)] = struct{}{}
			}
		}
	}
	// A reload that turns caching off, or a cache that could not be created,
	// publishes no cache, so the cache of the previous run stops serving.
	p.mu.Lock()
	p.cache = cacher
	p.cacheFlushDomainsMap = flushDomains
	p.mu.Unlock()
	if domain, err := getActiveDirectoryDomain(); err == nil && domain != "" {
		mainLog.Load().Debug().Msgf("active directory domain: %s", domain)
		hasLocalDNS := hasLocalDnsServerRunning()
		if hasLocalDNS {
			mainLog.Load().Debug().Msg("local DNS server detected (Domain Controller)")
		}
		// The DNS handler reads these while a reload runs.
		p.mu.Lock()
		p.adDomain = domain
		p.hasLocalDNS = p.hasLocalDNS || hasLocalDNS
		p.mu.Unlock()
	}

	var wg sync.WaitGroup

	// A reload parses the networks of the new config before it publishes it.
	if !reload {
		initNetworkIPNets(p.cfg)
	}

	p.replaceUpstreamMonitor()

	if !reload {
		p.sema = &chanSemaphore{ready: make(chan struct{}, defaultSemaphoreCap)}
		if mcr := p.cfg.Service.MaxConcurrentRequests; mcr != nil {
			n := *mcr
			if n == 0 {
				p.sema = &noopSemaphore{}
			} else {
				p.sema = &chanSemaphore{ready: make(chan struct{}, n)}
			}
		}
		p.setupUpstream(p.cfg)
		p.setupClientInfoDiscover(defaultRouteIP())
	}

	// context for managing spawn goroutines.
	ctx, cancelFunc := context.WithCancel(context.Background())
	defer func() {
		cancelFunc()
		wg.Wait()
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-p.stopCh:
		case <-p.runAbortCh:
		case <-reloadCh:
		case <-ctx.Done():
		}
		cancelFunc()
	}()

	// Newer versions of android and iOS denies permission which breaks connectivity.
	if !isMobile() && !reload {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.runClientInfoDiscover(ctx)
		}()
	}

	if !reload {
		p.newNetworkJournal()
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.waitNetworkJournal = p.startNetworkMonitorAndJournal()
		}()
	}

	if !reload {
		p.servedListeners = slices.Sorted(maps.Keys(p.cfg.Listener))
	}
	for listenerNum := range p.cfg.Listener {
		// A reload initializes its listener configs before it publishes them.
		if !reload {
			p.cfg.Listener[listenerNum].Init()
			p.listenerWg.Add(1)
			go func(listenerNum string) {
				defer p.listenerWg.Done()
				listenerConfig := p.cfg.Listener[listenerNum]
				upstreamConfig := p.cfg.Upstream[listenerNum]
				if upstreamConfig == nil {
					mainLog.Load().Warn().Msgf("no default upstream for: [listener.%s]", listenerNum)
				}
				addr := net.JoinHostPort(listenerConfig.IP, strconv.Itoa(listenerConfig.Port))
				mainLog.Load().Info().Msgf("starting DNS server on listener.%s: %s", listenerNum, addr)
				if err := serveDNSFn(p, listenerNum); err != nil {
					p.reportServeDNSFailure(listenerNum, err)
				}
				mainLog.Load().Debug().Msgf("end of serveDNS listener.%s: %s", listenerNum, addr)
			}(listenerNum)
		}
	}

	if !reload {
		for i := 0; i < numListeners; i++ {
			select {
			case <-p.started:
			case <-p.stopCh:
				return
			case <-p.runAbortCh:
				return
			}
		}
		if !p.startOSState(func() {
			for _, f := range p.onStarted {
				f()
			}
		}) {
			return
		}
	}

	close(p.onStartedDone)

	wg.Add(1)
	go func() {
		defer wg.Done()
		// Check for possible DNS loop.
		p.checkDnsLoop()
		// Start check DNS loop ticker.
		p.checkDnsLoopTicker(ctx)
	}()

	wg.Add(1)
	// Prometheus exporter goroutine.
	go func() {
		defer wg.Done()
		p.runMetricsServer(ctx, reloadCh)
	}()

	if !reload {
		// Stop writing log to unix socket.
		consoleWriter.Out = os.Stdout
		p.initLogging(false)
		p.closeLogConn()
		p.startAPIConfigReload()
		p.waitUpstreamWarmUp(upstreamWarmUpTimeout)
		p.startOSState(func() { postRunFn(p) })
	}
	wg.Wait()
}

// upstreamWarmUpTimeout bounds how long the first start waits for the
// upstream warm-ups before it takes over the DNS of the host.
const upstreamWarmUpTimeout = 5 * time.Second

// waitUpstreamWarmUp waits up to timeout for the upstream warm-ups, or until a
// stop is requested. The first handshake to an encrypted upstream verifies its
// certificate, and on Windows that can make the OS look up hosts such as
// ctldl.windowsupdate.com. Once ctrld has taken over the DNS of the host those
// lookups come back to ctrld, which cannot answer them until the same
// handshake completes, so the first queries stall until they time out. Doing
// the handshake while the original DNS is still in place avoids that.
func (p *prog) waitUpstreamWarmUp(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		p.upstreamWarmUp.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		mainLog.Load().Debug().Msgf("upstream warm-up still running after %s; continuing", timeout)
	case <-p.stopCh:
	case <-p.runAbortCh:
	}
}

// dnsConfigChangedMessage names the journal event of the resolver table of the
// host. A log tool selects every resolver change of a run by this message.
const dnsConfigChangedMessage = "DNS configuration changed"

// runSCUtilDNSFn reads the resolver table of the host. A test replaces it,
// because the configuration daemon of the host is not a fixture.
var runSCUtilDNSFn = runSCUtilDNS

// initNetworkIPNets parses the CIDRs of each network of cfg. The DNS handler
// reads them with no lock, so a reload parses them before it publishes cfg.
func initNetworkIPNets(cfg *ctrld.Config) {
	for _, nc := range cfg.Network {
		for _, cidr := range nc.Cidrs {
			_, ipNet, err := net.ParseCIDR(cidr)
			if err != nil {
				mainLog.Load().Error().Err(err).Str("network", nc.Name).Str("cidr", cidr).Msg("invalid cidr")
				continue
			}
			nc.IPNets = append(nc.IPNets, ipNet)
		}
	}
}

// replaceUpstreamMonitor puts a new upstream monitor in place of the one of
// the run before. The new monitor starts with every upstream up, so the old one
// closes its open outages first. Without this the journal holds a down event
// that no up event ever follows.
func (p *prog) replaceUpstreamMonitor() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.um != nil {
		p.um.retire()
	}
	p.um = newUpstreamMonitor(p.cfg)
	p.um.onUp = p.upstreamMarkedUp
}

// upstreamMonitorNow reads the monitor of this run under the lock that a
// replacement takes, because a reload swaps it while the journal loops run.
func (p *prog) upstreamMonitorNow() *upstreamMonitor {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.um
}

// newNetworkJournal creates the trackers that follow the host network. The
// query path reads them without a lock, so they exist before a listener starts.
func (p *prog) newNetworkJournal() {
	p.health = newQueryHealth()
	p.querySampler.onFailure = p.health.countFailure
	if runtime.GOOS == "darwin" {
		p.dnsConfig = newDNSConfigPoller(runSCUtilDNSFn)
	}
}

// startNetworkMonitorAndJournal starts the network monitor and then opens the
// journal. The trackers do not depend on the monitor, so a monitor that cannot
// start leaves them running. It passes on the wait function of the journal.
func (p *prog) startNetworkMonitorAndJournal() func() {
	if err := monitorNetworkChangesFn(p); err != nil {
		mainLog.Load().Error().Err(err).Msg("Failed to start network monitoring")
	}
	go p.networkBoundLoop()
	return p.startNetworkJournal()
}

// startNetworkJournal runs the trackers and opens the journal of this run with
// one snapshot. Support reads the grade of the query path and the resolver
// table of each moment after an incident. It returns a function that waits for
// both loops, so a caller that closed the stop channel knows when they ended.
func (p *prog) startNetworkJournal() func() {
	// Journal trackers persist across reloads, but not a stop or startup abort.
	stop := make(chan struct{})
	go func() {
		select {
		case <-p.stopCh:
		case <-p.runAbortCh:
		}
		close(stop)
	}()
	healthDone := p.health.startLoop(stop, func() (int, bool) {
		return p.upstreamMonitorNow().countDownExcept(p.isInternalDomainUpstream), p.recoveryBypass.Load()
	})
	var configDone <-chan struct{}
	if p.dnsConfig != nil {
		configDone = p.dnsConfig.startLoop(stop, p.logDNSConfigChanges)
	}
	p.logNetworkSnapshot("start")
	return func() {
		<-healthDone
		if configDone != nil {
			<-configDone
		}
	}
}

// logDNSConfigChanges puts each changed resolver of the host in the journal. A
// resolver that vanished comes without a nameserver, so the reader sees the
// drop. The search suffixes name the organization of the endpoint, so the
// journal holds their number only.
func (p *prog) logDNSConfigChanges(entries []dnsResolverEntry) {
	// The poller emits one batch per changed snapshot (at most once per poll),
	// not one discovery per resolver. Late DNS publication on an unchanged
	// tunnel otherwise has no network event to refresh split routing.
	// Join the existing shutdown fence before touching the manager or PF/WFP:
	// closeNetMonitor drains this callback before restoring the host's DNS.
	if len(entries) > 0 && p.beginNetworkActivity() {
		defer p.netMonitorWG.Done()
		// setDNS publishes the manager before signalling completion. The journal
		// starts earlier; never race initial manager publication or initialize a
		// manager in traditional/hard intercept mode.
		select {
		case <-p.csSetDnsDone:
			p.vpnDNSJournalMu.Lock()
			manager := p.vpnDNS
			p.vpnDNSJournalMu.Unlock()
			if manager != nil {
				manager.Refresh(true)
			}
		default:
		}
	}
	if len(entries) > 0 {
		// A DHCP search domain can be published after the link event.
		p.reevaluateNetworkBound()
	}
	for _, entry := range entries {
		journal(mainLog.Load().Info()).
			Strs("nameservers", entry.Nameservers).
			Int("if_index", entry.IfIndex).
			Str("interface", entry.Interface).
			Bool("scoped", entry.Scoped).
			Str("action", entry.Action).
			Str("flags", entry.Flags).
			Int("search_domain_count", len(entry.SearchDomains)).
			Int("order", entry.Order).
			Str("reachable", entry.Reachable).
			Msg(dnsConfigChangedMessage)
	}
}

// setupClientInfoDiscover performs necessary works for running client info discover.
func (p *prog) setupClientInfoDiscover(selfIP string) {
	p.ciTable = clientinfo.NewTable(&cfg, selfIP, cdUID, p.ptrNameservers)
	if leaseFile := p.cfg.Service.DHCPLeaseFile; leaseFile != "" {
		mainLog.Load().Debug().Msgf("watching custom lease file: %s", leaseFile)
		if leaseFileNotCreatedYet(p.cfg.Service) {
			mainLog.Load().Warn().Str("file", leaseFile).Msg("DHCP lease file does not exist yet; client names from it appear once it is created")
		}
		format := ctrld.LeaseFileFormat(p.cfg.Service.DHCPLeaseFileFormat)
		p.ciTable.AddLeaseFile(leaseFile, format)
	}
	if leaseFiles := dnsmasq.AdditionalLeaseFiles(); len(leaseFiles) > 0 {
		mainLog.Load().Debug().Msgf("watching additional lease files: %v", leaseFiles)
		for _, leaseFile := range leaseFiles {
			p.ciTable.AddLeaseFile(leaseFile, ctrld.Dnsmasq)
		}
	}
}

// leaseFileNotCreatedYet reports whether the configured lease file is missing
// while DHCP discovery is on. With discover_dhcp = false the file is never
// read, so a missing file needs no warning.
func leaseFileNotCreatedYet(svc ctrld.ServiceConfig) bool {
	if svc.DHCPLeaseFile == "" || (svc.DiscoverDHCP != nil && !*svc.DiscoverDHCP) {
		return false
	}
	_, err := os.Stat(svc.DHCPLeaseFile)
	return errors.Is(err, os.ErrNotExist)
}

// runClientInfoDiscover runs the client info discover.
func (p *prog) runClientInfoDiscover(ctx context.Context) {
	p.ciTable.Init()
	p.ciTable.RefreshLoop(ctx)
}

// metricsEnabled reports whether prometheus exporter is enabled/disabled.
func (p *prog) metricsEnabled() bool {
	return p.cfg.Service.MetricsQueryStats || p.cfg.Service.MetricsListener != ""
}

// reloadWaitWarning is how long a mobile stop waits for the reload worker
// before it logs that it waits.
var reloadWaitWarning = shutdownTimeout

// finishRun also cancels workers waiting for startup when preflight returns early.
// The caller's stop channel belongs to the mobile controller, not to this cleanup.
func (p *prog) finishRun() {
	// Keep the files open through final diagnostics, including mobile exits
	// that never invoke the service Stop callback.
	defer p.closeInternalLogs()
	close(p.runAbortCh)
	select {
	case <-p.runDone:
	case <-time.After(shutdownTimeout):
		mainLog.Load().Warn().Msg("timeout waiting for ctrld components to stop")
		// A timeout is not proof that workers stopped. Never release resources
		// still owned by the run, or allow a mobile restart to overlap it.
		<-p.runDone
	}
	// Listeners live across config reloads, so they belong to prog rather
	// than the per-run wait group. runDone closes after their final Add.
	p.waitAPIReload()
	p.listenerWg.Wait()
	p.endDeviceCheck()
	if p.waitNetworkJournal != nil {
		p.waitNetworkJournal()
	}
	if err := p.shutdown(); err != nil {
		mainLog.Load().Warn().Err(err).Msg("error during shutdown")
	}
}

// waitAPIReload waits for the reload worker. On mobile, a reload that found
// a deleted device waits in the Exit callback of the app. The usual cause of
// a long wait is an Exit that waits for the run to end. Without the warning,
// the app sees only a slow stop.
func (p *prog) waitAPIReload() {
	if isMobile() {
		slow := time.AfterFunc(reloadWaitWarning, func() {
			mainLog.Load().Warn().Msg("the stop waits for the configuration reload: the Exit callback of the app must not wait for the run to end")
		})
		defer slow.Stop()
	}
	p.apiReloadWg.Wait()
}

// startOSState serializes startup's OS mutations with restoration. A stop
// either restores an already-completed action or prevents it from starting.
func (p *prog) startOSState(f func()) bool {
	p.osStateMu.Lock()
	defer p.osStateMu.Unlock()
	if p.osStateRestored || stopRequested(p.stopCh) || stopRequested(p.runAbortCh) {
		return false
	}
	f()
	return true
}

// restoreOSState puts back what ctrld changed outside the process: the DNS
// settings, the router configuration and the allocated listener IPs. It runs
// while the listeners are still serving, so the OS is never left pointing at a
// resolver that is already gone. Safe to call multiple times.
func (p *prog) restoreOSState() error {
	p.restoreOnce.Do(func() {
		p.stopLogSendServer()
		p.osStateMu.Lock()
		p.osStateRestored = true
		p.osStateMu.Unlock()
		p.closeNetMonitor()
		p.stopDnsWatchers()
		mainLog.Load().Debug().Msg("dns watchers stopped")
		for _, f := range p.onStopped {
			f()
		}
		mainLog.Load().Debug().Msg("finish running onStopped functions")
		if derr := p.deAllocateIP(); derr != nil {
			mainLog.Load().Error().Err(derr).Msg("de-allocate ip failed")
			p.restoreErr = derr
		}
	})
	return p.restoreErr
}

// releaseResources releases the control server and upstream transports. It must run after
// the listeners stopped, since retiring an upstream a listener still answers
// queries on would fail those queries. Safe to call multiple times.
func (p *prog) releaseResources() {
	p.releaseOnce.Do(func() {
		p.stopControlServer()
		p.closeLogConn()
		p.mu.Lock()
		upstreams := p.cfg.Upstream
		p.mu.Unlock()
		closeReplacedUpstreams(upstreams, nil)
	})
}

// stopControlServer closes the control socket. Stop calls it as soon as the stop
// is accepted, and releaseResources again for the stop paths that never call
// Stop. Safe to call multiple times.
//
// It must not wait for the run to finish. A stopping process that still answers
// on the socket answers for the service that replaces it: `ctrld upgrade` and
// restart take a 200 from /started as "the new binary is ready", and the old
// process, which was ready, answers 200. So an upgrade to a build that never
// became ready was reported successful instead of rolled back. Closing late
// also unlinks the socket path after the new process has bound its own there.
func (p *prog) stopControlServer() {
	p.csStopOnce.Do(func() {
		if p.cs == nil {
			return
		}
		if err := p.cs.stop(); err != nil {
			mainLog.Load().Warn().Err(err).Msg("could not stop control server")
		}
	})
}

// shutdown runs the full teardown, in the order both halves require. It is
// called once the listeners stopped, on every stop path including the mobile
// one where the OS never terminates the process.
func (p *prog) shutdown() error {
	err := p.restoreOSState()
	p.releaseResources()
	return err
}

// closeReplacedUpstreams releases the transports of upstreams that cur no longer
// refers to, or all of them when cur is nil. Requests in flight on them fail
// fast and are retried, the same way a re-bootstrap treats connections it
// replaces.
func closeReplacedUpstreams(old, cur map[string]*ctrld.UpstreamConfig) {
	inUse := make(map[*ctrld.UpstreamConfig]struct{}, len(cur))
	for _, uc := range cur {
		inUse[uc] = struct{}{}
	}
	for _, uc := range old {
		if uc == nil {
			continue
		}
		if _, ok := inUse[uc]; !ok {
			uc.CloseTransports()
		}
	}
}

func (p *prog) Stop(s service.Service) error {
	defer func() {
		mainLog.Load().Info().Msg("Service stopped")
		p.closeInternalLogs()
	}()
	// Only the OS level state is restored here. The listeners are still serving
	// at this point, so releasing the upstreams they answer queries on has to
	// wait until run observes stopCh and they have stopped.
	err := p.restoreOSState()
	if deactivationPinSet() {
		select {
		case <-p.pinCodeValidCh:
			// Allow stopping the service, pinCodeValidCh is only filled
			// after control server did validate the pin code.
		case <-time.After(time.Millisecond * 100):
			// No valid pin code was checked, that mean we are stopping
			// because of OS signal sent directly from someone else.
			// In this case, restarting ctrld service by ourselves.
			mainLog.Load().Debug().Msgf("receiving stopping signal without valid pin code")
			mainLog.Load().Debug().Msgf("self restarting ctrld service")
			if exe, err := os.Executable(); err == nil {
				cmd := exec.Command(exe, "restart")
				cmd.SysProcAttr = sysProcAttrForDetachedChildProcess()
				if err := cmd.Start(); err != nil {
					mainLog.Load().Error().Err(err).Msg("failed to run self restart command")
				}
			} else {
				mainLog.Load().Error().Err(err).Msg("failed to self restart ctrld service")
			}
			os.Exit(deactivationPinInvalidExitCode)
		}
	}
	// The pin check above is the last use of the control server. From here on
	// this process is going away and must not answer for its successor.
	p.stopControlServer()
	close(p.stopCh)
	return err
}

func (p *prog) stopDnsWatchers() {
	// Ensure all DNS watchers goroutine are terminated,
	// so it won't mess up with other DNS changes.
	p.dnsWatcherClosedOnce.Do(func() {
		close(p.dnsWatcherStopCh)
	})
	p.dnsWg.Wait()
}

func (p *prog) allocateIP(ip string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.cfg.Service.AllocateIP {
		return nil
	}
	return allocateIP(ip)
}

func (p *prog) deAllocateIP() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.cfg.Service.AllocateIP {
		return nil
	}
	for _, lc := range p.cfg.Listener {
		if err := deAllocateIPFn(lc.IP); err != nil {
			return err
		}
	}
	return nil
}

// Seams for the intercept-start failure lifecycle. Choosing between the interface-DNS
// fallback and refusing it has side effects - restoring the host's DNS, then
// terminating - which a test has to observe without reconfiguring the host or exiting
// the test binary. The intercept start itself is indirected for the same reason: it is
// the real platform interceptor, which on macOS mutates pf and on Windows installs an
// NRPT rule, so a test of what happens *after* it fails must not be the thing that
// runs it.
var (
	deAllocateIPFn                              = deAllocateIP
	serveDNSFn                                  = (*prog).serveDNS
	monitorNetworkChangesFn                     = (*prog).monitorNetworkChanges
	postRunFn                                   = (*prog).postRun
	localResolverIPFn                           = router.LocalResolverIP
	rfc1918AddressesFn                          = ctrld.Rfc1918Addresses
	startDNSInterceptFn                         = (*prog).startDNSIntercept
	ensureInterceptDNSTargetFn                  = (*prog).ensureInterceptDNSTarget
	removeInterceptDNSTargetFn                  = (*prog).removeInterceptDNSTarget
	initializeOsResolverWithSystemNameserversFn = ctrld.InitializeOsResolverWithSystemNameserversReason
	newResolverFn                               = ctrld.NewResolver
	setDnsForRunningIfaceFn                     = (*prog).setDnsForRunningIface
	resetDNSFn                                  = (*prog).resetDNS
	resetDNSAtStartFn                           = (*prog).resetDNSAtStart
	// refuseFallbackFatal reports a startup failure the interface-DNS fallback
	// cannot safely paper over, then exits. No dedicated code exists for this,
	// so it falls back to UNCLASSIFIED.
	refuseFallbackFatal = func(p *prog, format string, v ...any) {
		failRunUnclassified(mainLog.Load().Error(), fmt.Sprintf(format, v...), p.notifyExitToLogServer)
	}
)

// interfaceDNSFallbackViable reports whether the interface-DNS fallback can actually
// direct queries to ctrld's listener.
//
// Interface DNS names a resolver by IP and has no port field - true of macOS interface
// settings and of Windows NRPT rules - so pointing the system straight at a listener
// that did not bind :53 sends queries to whatever owns :53 instead, and that resolver's
// upstream is ctrld's address: a loop, not a fallback.
//
// A nil or portless listener is treated as viable: the port is resolved elsewhere and
// defaults to 53, so there is nothing to refuse yet.
//
// A non-53 listener is still viable where a local resolver owns :53 and forwards to
// ctrld's port. That is the arrangement on the router platforms with a dnsmasq of their
// own: ctrld writes "server=<listener ip>#<listener port>", so the forward follows
// whatever port ctrld actually bound. setDNS then points the interface at that resolver
// rather than at the listener - see the lc.Port != 53 case there, which this mirrors.
// Refusing on port alone would turn a working configuration into a startup failure on
// those routers.
func interfaceDNSFallbackViable(lc *ctrld.ListenerConfig, localResolverIP string) bool {
	return lc == nil || lc.Port == 0 || lc.Port == 53 || localResolverIP != ""
}

func (p *prog) setDNS(systemNameservers []string) {
	setDnsOK := false
	defer func() {
		p.csSetDnsOk = setDnsOK
	}()
	if !p.ownsDeviceDNS() {
		return
	}

	// Validate and resolve intercept mode: --intercept-mode, then
	// service.intercept_mode, then the platform default (resolveInterceptMode).
	// Valid values: "off" (interface DNS mode), "dns" (with VPN split routing),
	// and "hard" (all DNS through ctrld).
	if interceptMode != "" && !validInterceptMode(interceptMode) {
		mainLog.Load().Fatal().Msgf("invalid --intercept-mode value %q: must be 'off', 'dns', or 'hard'", interceptMode)
	}
	if interceptMode == "" {
		mode, source := resolveInterceptMode("", p.cfg)
		interceptMode, interceptModeSource = mode, source
		switch {
		case source == interceptModeSourceDefault && mode == "":
			if _, reason := defaultInterceptMode(p.cfg); reason != nil {
				mainLog.Load().Info().Err(reason).Msg("Intercept mode default not applied; using interface DNS mode")
			}
		case mode == "" || mode == "off":
		case source == interceptModeSourceConfig:
			mainLog.Load().Info().Msgf("Intercept mode enabled via config (intercept_mode = %q)", mode)
		case source == interceptModeSourceDefault:
			mainLog.Load().Info().Msgf("Intercept mode %q is the default on this platform; use --intercept-mode off for interface DNS mode", mode)
		}
	} else if interceptModeSource == "" {
		interceptModeSource = interceptModeSourceFlag
	}

	// Derive convenience bools from interceptMode.
	switch interceptMode {
	case "dns":
		dnsIntercept = true
	case "hard":
		dnsIntercept = true
		hardIntercept = true
	}

	// DNS intercept mode: use OS-level packet interception (WFP/pf) instead of
	// modifying interface DNS settings. This eliminates race conditions with VPN
	// software that also manages DNS. See issue #489.
	if dnsIntercept {
		if err := startDNSInterceptFn(p); err != nil {
			removeInterceptDNSTargetFn(p, "DNS intercept unavailable")
			// This check comes first: it is the one failure where DNS already works
			// without ctrld touching anything else, so neither the refusal below nor the
			// fallback applies.
			//
			// An externally managed rule was proved - by probe, not by registry shape -
			// to be routing DNS to this listener. Falling through would rewrite adapter
			// DNS after explicitly preserving it, and DNS still works, so stop here.
			//
			// Only a verified route earns this. A rule that merely exists does not: if it
			// is not actually routing and intercept failed too, the machine would be left
			// with no NRPT, no WFP and no adapter fallback - that is, unfiltered - so
			// every other failure takes the paths below.
			if interceptFailedUnderExternalDNSPolicy(err) {
				if interceptFailedWithVerifiedExternalDNS(err) {
					mainLog.Load().Error().Err(err).Msg("DNS intercept mode failed but externally managed DNS policy is verified routing to ctrld — not falling back to interface DNS settings")
				} else {
					// Owned by external policy but not proved to route: DNS is not
					// reaching ctrld. Adapter DNS still stays as the organization set it,
					// and setDnsOK stays false, so this start reports as failed until a
					// probe succeeds.
					mainLog.Load().Error().Err(err).Msg("DNS intercept mode failed and externally managed DNS policy is not routing to ctrld — leaving interface DNS settings untouched; the service is not ready")
				}
				return
			}
			// Interface DNS cannot express a port: macOS interface settings and Windows
			// NRPT rules both name a resolver by IP alone. So it is only a usable
			// fallback when the listener actually bound :53. When something else owns
			// :53 - mDNSResponder on macOS, which is the whole reason the :5354 fallback
			// exists - pointing the system at 127.0.0.1 hands queries to that other
			// resolver, whose own upstream is now ctrld's address. That is a resolution
			// loop, not degraded operation: a healthy ctrld listener nothing on the host
			// can reach, no working DNS, and no recovery short of stopping the service.
			//
			// Refuse instead, after putting the host's own DNS back. A visible startup
			// failure beats DNS that is broken by design, and it stops a fallback that
			// cannot work from quietly undoing the fail-closed verification above.
			if lc := cfg.FirstListener(); !interfaceDNSFallbackViable(lc, localResolverIPFn()) {
				mainLog.Load().Error().Err(err).Msgf("DNS intercept mode failed with the listener on port %d", lc.Port)
				// Leave the host resolvable: restore static settings or DHCP rather than
				// exiting with an interface still pointed at a ctrld that is not serving.
				resetDNSFn(p, false, true)
				refuseFallbackFatal(p, "Refusing to fall back to interface DNS: it cannot direct queries to %s:%d, which would leave this host with no working resolver. Free port 53 for ctrld, or resolve the intercept failure, then start again.", lc.IP, lc.Port)
				// Unreachable in production - the line above exits - but returning
				// explicitly keeps the refusal from depending on that, so nothing can
				// fall through to installing the fallback this just rejected.
				return
			}
			mainLog.Load().Error().Err(err).Msg("DNS intercept mode failed — falling back to interface DNS settings")
			// Fall through to traditional setDNS behavior.
		} else {
			// Intercept installation alone is insufficient on a DNS-less network:
			// without an IPv4 DNS target macOS emits no packet for pf to redirect.
			// Do this on startup as well as network-change recovery so starting or
			// restarting while already tethered cannot leave DNS offline.
			ensureInterceptDNSTargetFn(p, systemNameservers)

			if hardIntercept {
				mainLog.Load().Info().Msg("Hard intercept mode active — all DNS through ctrld, no VPN split routing")
			} else {
				mainLog.Load().Info().Msg("DNS intercept mode active — skipping interface DNS configuration and watchdog")

				// Initialize VPN DNS manager for split DNS routing.
				// Discovers search domains from virtual/VPN interfaces and forwards
				// matching queries to the DNS server on that interface.
				// Skipped in --intercept-mode hard where all DNS goes through ctrld.
				p.vpnDNSJournalMu.Lock()
				p.vpnDNS.Close()
				p.vpnDNS = newVPNDNSManager(p.exemptVPNDNSServers)
				p.vpnDNS.retryRefresh = p.retryVPNDNSRefresh(p.vpnDNS)
				p.vpnDNS.onRoutesChanged = func() { p.dnsRoutingChanged(dnsRoutingVPNRoutes) }
				p.vpnDNS.Refresh(true)
				p.vpnDNSJournalMu.Unlock()
			}

			setDnsOK = true
			return
		}
	}
	if !dnsIntercept {
		removeInterceptDNSTargetFn(p, "intercept mode inactive")
	}

	if cfg.Listener == nil {
		return
	}
	lc := cfg.FirstListener()
	if lc == nil {
		return
	}
	nameservers := p.interfaceDNSNameservers(lc)

	netIfaceName := ""
	netIface := setDnsForRunningIfaceFn(p, nameservers)
	if netIface != nil {
		netIfaceName = netIface.Name
	}
	setDnsOK = true

	if p.requiredMultiNICsConfig {
		withEachPhysicalInterfaces(netIfaceName, "set DNS", func(i *net.Interface) error {
			return setDnsIgnoreUnusableInterface(i, nameservers)
		})
	}
	// resolvconf file is only useful when we have default route interface,
	// then set DNS on this interface will push change to /etc/resolv.conf file.
	if netIface != nil && shouldWatchResolvconf() {
		servers := make([]netip.Addr, len(nameservers))
		for i := range nameservers {
			servers[i] = netip.MustParseAddr(nameservers[i])
		}
		p.dnsWg.Add(1)
		go func() {
			defer p.dnsWg.Done()
			p.watchResolvConf(netIface, servers, setResolvConf)
		}()
	}
	if p.dnsWatchdogEnabled() {
		p.dnsWg.Add(1)
		go func() {
			defer p.dnsWg.Done()
			p.dnsWatchdog(netIface, nameservers)
		}()
	}
}

// interfaceDNSNameservers returns the addresses setDNS writes as the adapter
// DNS for the listener lc, sorted.
func (p *prog) interfaceDNSNameservers(lc *ctrld.ListenerConfig) []string {
	ns := lc.IP
	switch {
	case lc.IsDirectDnsListener():
		// If ctrld is direct listener, use 127.0.0.1 as nameserver.
		ns = "127.0.0.1"
	case lc.Port != 53:
		ns = "127.0.0.1"
		if resolver := localResolverIPFn(); resolver != "" {
			ns = resolver
		}
	default:
		// If we ever reach here, it means ctrld is running on lc.IP port 53,
		// so we could just use lc.IP as nameserver.
	}

	nameservers := []string{ns}
	if needRFC1918Listeners(lc) {
		nameservers = append(nameservers, rfc1918AddressesFn()...)
	}
	if needLocalIPv6Listener(p.cfg.Service.InterceptMode) {
		nameservers = append(nameservers, "::1")
	}

	slices.Sort(nameservers)
	return nameservers
}

// configuredInterceptMode resolves the service's effective intercept mode without
// mutating package state. An explicit flag value, including "off", takes priority
// over the persisted config value, and the platform default applies when neither
// is set.
func (p *prog) configuredInterceptMode() string {
	mode, _ := resolveInterceptMode(interceptMode, p.cfg)
	return mode
}

func (p *prog) setDnsForRunningIface(nameservers []string) (runningIface *net.Interface) {
	if p.runningIface == "" {
		return
	}

	logger := mainLog.Load().With().Str("iface", p.runningIface).Logger()

	const maxDNSRetryAttempts = 3
	const retryDelay = 1 * time.Second
	var netIface *net.Interface
	var err error
	for attempt := 1; attempt <= maxDNSRetryAttempts; attempt++ {
		netIface, err = netInterface(p.runningIface)
		if err == nil {
			break
		}
		if attempt < maxDNSRetryAttempts {
			// Try to find a different working interface
			newIface := findWorkingInterface(p.runningIface)
			if newIface != p.runningIface {
				p.runningIface = newIface
				logger = mainLog.Load().With().Str("iface", p.runningIface).Logger()
				logger.Info().Msg("switched to new interface")
				continue
			}

			logger.Warn().Err(err).Int("attempt", attempt).Msg("could not get interface, retrying...")
			time.Sleep(retryDelay)
			continue
		}
		logger.Error().Err(err).Msg("could not get interface after all attempts")
		return
	}
	if err := setupNetworkManager(); err != nil {
		logger.Error().Err(err).Msg("could not patch NetworkManager")
		return
	}

	runningIface = netIface
	logger.Debug().Msg("setting DNS for interface")
	if err := setDNS(netIface, nameservers); err != nil {
		logger.Error().Err(err).Msgf("could not set DNS for interface")
		return
	}
	logger.Debug().Msg("setting DNS successfully")
	return
}

// dnsWatchdogEnabled reports whether DNS watchdog is enabled.
func (p *prog) dnsWatchdogEnabled() bool {
	if ptr := p.cfg.Service.DnsWatchdogEnabled; ptr != nil {
		return *ptr
	}
	return true
}

// dnsWatchdogDuration returns the time duration between each DNS watchdog loop.
func (p *prog) dnsWatchdogDuration() time.Duration {
	if ptr := p.cfg.Service.DnsWatchdogInvterval; ptr != nil {
		if (*ptr).Seconds() > 0 {
			return *ptr
		}
	}
	return dnsWatchdogDefaultInterval
}

// dnsWatchdog watches for DNS changes on Darwin and Windows then re-applying ctrld's settings.
// This is only works when deactivation pin set.
func (p *prog) dnsWatchdog(iface *net.Interface, nameservers []string) {
	if !requiredMultiNICsConfig() {
		return
	}

	mainLog.Load().Debug().Msg("start DNS settings watchdog")

	ns := nameservers
	slices.Sort(ns)
	ticker := time.NewTicker(p.dnsWatchdogDuration())

	for {
		select {
		case <-p.dnsWatcherStopCh:
			return
		case <-p.stopCh:
			mainLog.Load().Debug().Msg("stop dns watchdog")
			return
		case <-ticker.C:
			if p.recoveryRunning.Load() {
				return
			}
			if dnsChanged(iface, ns) {
				mainLog.Load().Debug().Msg("DNS settings were changed, re-applying settings")
				// Check if the interface already has static DNS servers configured.
				// currentStaticDNS is an OS-dependent helper that returns the current static DNS.
				staticDNS, err := currentStaticDNS(iface)
				if err != nil {
					mainLog.Load().Debug().Err(err).Msgf("failed to get static DNS for interface %s", iface.Name)
				} else if len(staticDNS) > 0 {
					//filter out loopback addresses
					staticDNS = slices.DeleteFunc(staticDNS, func(s string) bool {
						return net.ParseIP(s).IsLoopback()
					})
					// if we have a static config and no saved IPs already, save them
					if len(staticDNS) > 0 && len(savedStaticNameservers(iface)) == 0 {
						// Save these static DNS values so that they can be restored later.
						if err := saveCurrentStaticDNS(iface); err != nil {
							mainLog.Load().Debug().Err(err).Msgf("failed to save static DNS for interface %s", iface.Name)
						}
					}
				}
				if err := setDNS(iface, ns); err != nil {
					mainLog.Load().Error().Err(err).Str("iface", iface.Name).Msgf("could not re-apply DNS settings")
				}
			}
			if p.requiredMultiNICsConfig {
				ifaceName := ""
				if iface != nil {
					ifaceName = iface.Name
				}
				withEachPhysicalInterfaces(ifaceName, "", func(i *net.Interface) error {
					if dnsChanged(i, ns) {

						// Check if the interface already has static DNS servers configured.
						// currentStaticDNS is an OS-dependent helper that returns the current static DNS.
						staticDNS, err := currentStaticDNS(i)
						if err != nil {
							mainLog.Load().Debug().Err(err).Msgf("failed to get static DNS for interface %s", i.Name)
						} else if len(staticDNS) > 0 {
							//filter out loopback addresses
							staticDNS = slices.DeleteFunc(staticDNS, func(s string) bool {
								return net.ParseIP(s).IsLoopback()
							})
							// if we have a static config and no saved IPs already, save them
							if len(staticDNS) > 0 && len(savedStaticNameservers(i)) == 0 {
								// Save these static DNS values so that they can be restored later.
								if err := saveCurrentStaticDNS(i); err != nil {
									mainLog.Load().Debug().Err(err).Msgf("failed to save static DNS for interface %s", i.Name)
								}
							}
						}

						if err := setDnsIgnoreUnusableInterface(i, nameservers); err != nil {
							mainLog.Load().Error().Err(err).Str("iface", i.Name).Msgf("could not re-apply DNS settings")
						} else {
							mainLog.Load().Debug().Msgf("re-applying DNS for interface %q successfully", i.Name)
						}
					}
					return nil
				})
			}
		}
	}
}

// resetDNS performs a DNS reset for all interfaces.
// In DNS intercept mode, this tears down the WFP/pf filters instead.
func (p *prog) resetDNS(isStart bool, restoreStatic bool) {
	if !p.ownsDeviceDNS() {
		return
	}
	// A previous crash can leave a persisted macOS intercept target even when
	// no live interceptor state exists. Cleanup must run for stop/uninstall and
	// traditional-mode startup as well as the normal intercept shutdown path.
	removeInterceptDNSTargetFn(p, "DNS reset")
	if dnsIntercept && p.dnsInterceptState != nil {
		if err := p.stopDNSIntercept(); err != nil {
			mainLog.Load().Error().Err(err).Msg("Failed to stop DNS intercept mode during reset")
		}

		// Clean up VPN DNS manager
		p.vpnDNSJournalMu.Lock()
		p.vpnDNS.Close()
		p.vpnDNS = nil
		p.vpnDNSJournalMu.Unlock()

		return
	}
	netIfaceName := ""
	if netIface := p.resetDNSForRunningIface(isStart, restoreStatic); netIface != nil {
		netIfaceName = netIface.Name
	}
	// See corresponding comments in (*prog).setDNS function.
	if p.requiredMultiNICsConfig {
		withEachPhysicalInterfaces(netIfaceName, "reset DNS", resetDnsIgnoreUnusableInterface)
	}
}

// The OS boundaries of the DNS reset path, as variables so tests can exercise
// its failure handling without changing the host's DNS or NetworkManager state.
var (
	netInterfaceFn          = netInterface
	restoreNetworkManagerFn = restoreNetworkManager
	setIfaceDNSFn           = setDNS
	resetIfaceDNSFn         = resetDNS
	currentStaticDNSFn      = currentStaticDNS
)

// resetDNSAtStart clears adapter DNS settings left by an earlier run before
// this run takes over DNS.
//
// Interface DNS mode ("off") resets the running interface and every physical
// one, as before: setDNS points them at the listener right after, so nothing a
// reset removes is lost.
//
// The intercept modes ("dns" and "hard") never write adapter DNS, so a blanket
// reset there only destroys settings ctrld does not own: the DNS a VPN client
// pushed to its own adapter (the running interface while the tunnel holds the
// default route), or static DNS an administrator put on a physical adapter. The
// only adapter setting an earlier run can have left behind is its own listener,
// from an interface DNS mode run or a crash, so only an adapter whose static DNS
// is a loopback address is reset. The Windows DNS Server forwarders that
// interface DNS mode writes on a domain controller are removed separately,
// because they do not depend on any adapter still holding the listener.
func (p *prog) resetDNSAtStart() {
	if !interceptModeKeepsAdapterDNS(startResetGOOS, p.configuredInterceptMode()) {
		resetDNSFn(p, false, false)
		return
	}
	p.resetLeftoverDNS(false)
}

// resetDNSAfterServiceStop is the DNS cleanup ctrld restart and the upgrade
// binary switch run in the CLI process, between stopping the service and
// starting it again (or rolling back).
//
// The CLI process has no intercept state, so a plain resetDNS there always
// takes the interface DNS mode branch: it reset the running interface and every
// physical adapter even when the stopped service ran in an intercept mode,
// which clears a full-tunnel VPN's adapter DNS on every restart and every
// self-upgrade, the same damage resetDNSAtStart avoids at the service start.
// When the service reported an intercept mode, only a leftover listener is
// cleared, restoring saved static DNS on the running interface as before. A
// service in interface DNS mode, or one that could not report its mode, keeps
// the full reset.
func (p *prog) resetDNSAfterServiceStop() {
	if !p.ownsDeviceDNS() {
		return
	}
	if !interceptModeKeepsAdapterDNS(startResetGOOS, p.serviceInterceptMode) {
		resetDNSFn(p, false, true)
		return
	}
	p.resetLeftoverDNS(true)
}

// setRunningIfaceFromService records what the running service reported over
// the control socket: its interface, whether it manages every physical
// adapter, and its intercept mode.
func (p *prog) setRunningIfaceFromService(ir *ifaceResponse) {
	p.runningIface = ir.Name
	p.requiredMultiNICsConfig = ir.All
	p.serviceInterceptMode = ir.InterceptMode
}

// resetLeftoverDNS is the intercept-mode reset shared by resetDNSAtStart and
// resetDNSAfterServiceStop: it clears only adapter DNS an earlier interface DNS
// mode run left behind. restoreStatic restores the running interface's saved
// static DNS instead of DHCP, as resetDNS(_, true) does.
func (p *prog) resetLeftoverDNS(restoreStatic bool) {
	// A previous crash can leave a persisted macOS intercept target; resetDNS
	// removes it on this path too.
	removeInterceptDNSTargetFn(p, "DNS reset")
	// Domain controller forwarders from an interface DNS mode run are removed
	// whether or not any adapter still has the listener.
	removeSavedDnsServerForwardersFn()
	runningName := ""
	if p.runningIface != "" {
		logger := mainLog.Load().With().Str("iface", p.runningIface).Logger()
		netIface, err := netInterfaceFn(p.runningIface)
		switch {
		case err != nil:
			logIfaceLookupFailure(&logger, "leftover DNS check", err)
		default:
			runningName = netIface.Name
			if hasLeftoverListenerDNS(netIface) {
				p.resetDNSForRunningIface(false, restoreStatic)
			}
		}
	}
	if p.requiredMultiNICsConfig {
		withEachPhysicalInterfacesFn(runningName, "", resetLeftoverListenerDNS)
	}
}

// startResetGOOS is the platform resetDNSAtStart and resetDNSAfterServiceStop
// decide for; tests set it so the Windows and macOS path runs on every CI
// platform.
var startResetGOOS = runtime.GOOS

// interceptModeKeepsAdapterDNS reports whether a start in mode on goos leaves
// adapter DNS it did not set alone. Only Windows and macOS implement intercept
// mode; elsewhere an intercept mode falls back to interface DNS mode, which
// keeps the blanket reset.
func interceptModeKeepsAdapterDNS(goos, mode string) bool {
	if goos != "windows" && goos != "darwin" {
		return false
	}
	return mode == "dns" || mode == "hard"
}

// resetLeftoverListenerDNS resets iface to DHCP DNS only when its static DNS
// still names a loopback listener.
func resetLeftoverListenerDNS(iface *net.Interface) error {
	if !hasLeftoverListenerDNS(iface) {
		return nil
	}
	if err := resetDnsIgnoreUnusableInterfaceFn(iface); err != nil {
		return err
	}
	mainLog.Load().Debug().Msgf("Ran reset DNS for interface %q successfully", iface.Name)
	return nil
}

// resetDnsIgnoreUnusableInterfaceFn is the reset used by resetLeftoverListenerDNS,
// so tests can observe it without changing the host's DNS.
var resetDnsIgnoreUnusableInterfaceFn = resetDnsIgnoreUnusableInterface

// removeSavedDnsServerForwardersFn is the domain controller forwarder cleanup
// used by resetDNSAtStart.
var removeSavedDnsServerForwardersFn = removeSavedDnsServerForwarders

// withEachPhysicalInterfacesFn walks the physical adapters for resetDNSAtStart;
// the real walk reads the host's adapter list, so tests replace it.
var withEachPhysicalInterfacesFn = withEachPhysicalInterfaces

// hasLeftoverListenerDNS reports whether iface's static DNS contains a loopback
// address, the only adapter setting an earlier ctrld run leaves behind. When the
// settings cannot be read it reports true, keeping the reset every start ran
// before intercept modes stopped resetting other adapters' DNS.
func hasLeftoverListenerDNS(iface *net.Interface) bool {
	logger := mainLog.Load().With().Str("iface", iface.Name).Logger()
	ns, err := currentStaticDNSFn(iface)
	if err != nil {
		logger.Debug().Err(err).Msg("could not read static DNS; resetting it as a possible leftover listener")
		return true
	}
	if slices.ContainsFunc(ns, func(s string) bool {
		ip := net.ParseIP(s)
		return ip != nil && ip.IsLoopback()
	}) {
		logger.Info().Strs("static_dns", ns).Msg("Interface DNS still names a loopback listener left by an earlier run; resetting it to DHCP")
		return true
	}
	logger.Debug().Int("static_dns_count", len(ns)).Msg("Interface DNS was not set by ctrld; leaving it unchanged in intercept mode")
	return false
}

// logIfaceLookupFailure reports a failed lookup of the interface the caller was
// about to work on, naming that work in skipping, e.g. "DNS restoration". An
// interface that no longer exists has nothing left to act on — an unplugged
// adapter or a torn down tether is gone along with the settings ctrld changed —
// so the skip is a debug diagnostic rather than a user-facing error: it
// otherwise makes a successful upgrade look broken. Every other lookup failure
// still says something went wrong and stays at error level, as does a failure
// on an interface that does exist.
func logIfaceLookupFailure(logger *zerolog.Logger, skipping string, err error) {
	if errors.Is(err, errInterfaceNotFound) {
		logger.Debug().Msgf("Skipping %s: previous interface is no longer present", skipping)
		return
	}
	logger.Error().Err(err).Msg("could not get interface")
}

// resetDNSForRunningIface performs a DNS reset on the running interface.
// The parameter isStart indicates whether this is being called as part of a start (or restart)
// command. When true, we check if the current static DNS configuration already differs from the
// service listener (127.0.0.1). If so, we assume that an admin has manually changed the interface's
// static DNS settings and we do not override them using the potentially out-of-date saved file.
// Otherwise, we restore the saved configuration (if any) or reset to DHCP.
func (p *prog) resetDNSForRunningIface(isStart bool, restoreStatic bool) (runningIface *net.Interface) {
	if p.runningIface == "" {
		mainLog.Load().Debug().Msg("no running interface, skipping resetDNS")
		return
	}
	logger := mainLog.Load().With().Str("iface", p.runningIface).Logger()
	netIface, err := netInterfaceFn(p.runningIface)
	if err != nil {
		logIfaceLookupFailure(&logger, "DNS restoration", err)
		return
	}
	runningIface = netIface
	if err := restoreNetworkManagerFn(); err != nil {
		logger.Error().Err(err).Msg("could not restore NetworkManager")
		return
	}

	// If starting, check the current static DNS configuration.
	if isStart {
		current, err := currentStaticDNS(netIface)
		if err != nil {
			logger.Warn().Err(err).Msg("unable to obtain current static DNS configuration; proceeding to restore saved config")
		} else if len(current) > 0 {
			// If any static DNS value is not our own listener, assume an admin override.
			hasManualConfig := false
			for _, ns := range current {
				if ns != "127.0.0.1" && ns != "::1" {
					hasManualConfig = true
					break
				}
			}
			if hasManualConfig {
				logger.Debug().Msgf("Detected manual DNS configuration on interface %q: %v; not overriding with saved configuration", netIface.Name, current)
				return
			}
		}
	}

	// Default logic: if there is a saved static DNS configuration, restore it.
	saved := savedStaticNameservers(netIface)
	if len(saved) > 0 && restoreStatic {
		logger.Debug().Msgf("Restoring interface %q from saved static config: %v", netIface.Name, saved)
		if err := setIfaceDNSFn(netIface, saved); err != nil {
			logger.Error().Err(err).Msgf("failed to restore static DNS config on interface %q", netIface.Name)
			return
		}
	} else {
		logger.Debug().Msgf("No saved static DNS config for interface %q; resetting to DHCP", netIface.Name)
		if err := resetIfaceDNSFn(netIface); err != nil {
			logger.Error().Err(err).Msgf("failed to reset DNS to DHCP on interface %q", netIface.Name)
			return
		}
	}
	return
}

// findWorkingInterface looks for a network interface with a valid IP configuration
func findWorkingInterface(currentIface string) string {
	// Helper to check if IP is valid (not link-local)
	isValidIP := func(ip net.IP) bool {
		return ip != nil &&
			!ip.IsLinkLocalUnicast() &&
			!ip.IsLinkLocalMulticast() &&
			!ip.IsLoopback() &&
			!ip.IsUnspecified()
	}

	// Helper to check if interface has valid IP configuration
	hasValidIPConfig := func(iface *net.Interface) bool {
		if iface == nil || iface.Flags&net.FlagUp == 0 {
			return false
		}

		addrs, err := iface.Addrs()
		if err != nil {
			mainLog.Load().Debug().
				Str("interface", iface.Name).
				Err(err).
				Msg("failed to get interface addresses")
			return false
		}

		for _, addr := range addrs {
			// Check for IP network
			if ipNet, ok := addr.(*net.IPNet); ok {
				if isValidIP(ipNet.IP) {
					return true
				}
			}
		}
		return false
	}

	// Get default route interface
	defaultRoute, err := netmon.DefaultRoute()
	if err != nil {
		mainLog.Load().Debug().
			Err(err).
			Msg("failed to get default route")
	} else {
		mainLog.Load().Debug().
			Str("default_route_iface", defaultRoute.InterfaceName).
			Msg("found default route")
	}

	// Get all interfaces
	ifaces, err := net.Interfaces()
	if err != nil {
		mainLog.Load().Error().Err(err).Msg("failed to list network interfaces")
		return currentIface // Return current interface as fallback
	}

	var firstWorkingIface string
	var currentIfaceValid bool

	// Single pass through interfaces
	for _, iface := range ifaces {
		// Must be physical (has MAC address)
		if len(iface.HardwareAddr) == 0 {
			continue
		}
		// Skip interfaces that are:
		// - Loopback
		// - Not up
		// - Point-to-point (like VPN tunnels)
		if iface.Flags&net.FlagLoopback != 0 ||
			iface.Flags&net.FlagUp == 0 ||
			iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}

		if !hasValidIPConfig(&iface) {
			continue
		}

		// Found working physical interface
		if err == nil && defaultRoute.InterfaceName == iface.Name {
			// Found interface with default route - use it immediately
			mainLog.Load().Info().
				Str("old_iface", currentIface).
				Str("new_iface", iface.Name).
				Msg("switching to interface with default route")
			return iface.Name
		}

		// Keep track of first working interface as fallback
		if firstWorkingIface == "" {
			firstWorkingIface = iface.Name
		}

		// Check if this is our current interface
		if iface.Name == currentIface {
			currentIfaceValid = true
		}
	}

	// Return interfaces in order of preference:
	// 1. Current interface if it's still valid
	if currentIfaceValid {
		mainLog.Load().Debug().
			Str("interface", currentIface).
			Msg("keeping current interface")
		return currentIface
	}

	// 2. First working interface found
	if firstWorkingIface != "" {
		mainLog.Load().Info().
			Str("old_iface", currentIface).
			Str("new_iface", firstWorkingIface).
			Msg("switching to first working physical interface")
		return firstWorkingIface
	}

	// 3. Fall back to current interface if nothing else works
	mainLog.Load().Warn().
		Str("current_iface", currentIface).
		Msg("no working physical interface found, keeping current")
	return currentIface
}

func randomLocalIP() string {
	n := rand.Intn(254-2) + 2
	return fmt.Sprintf("127.0.0.%d", n)
}

func randomPort() int {
	max := 1<<16 - 1
	min := 1025
	n := rand.Intn(max-min) + min
	return n
}

// runLogServer starts a unix listener, use by startCmd to gather log from runCmd.
func runLogServer(sockPath string) net.Conn {
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		mainLog.Load().Warn().Err(err).Msg("invalid log sock path")
		return nil
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		mainLog.Load().Warn().Err(err).Msg("could not listen log socket")
		return nil
	}
	defer ln.Close()

	server, err := ln.Accept()
	if err != nil {
		mainLog.Load().Warn().Err(err).Msg("could not accept connection")
		return nil
	}
	return server
}

// The unreachable winsock errnos (ENETUNREACH/EHOSTUNREACH) are matched via
// ctrldnet.IsUnreachable, which owns their definitions.
//
// https://learn.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2
var (
	windowsECONNREFUSED = syscall.Errno(10061)
	windowsEINVAL       = syscall.Errno(10022)
)

// errUrlNetworkError reports whether a failed HTTP attempt is worth retrying.
//
// The two-attempt paths compose one *url.Error per attempt - hostname first, then the
// direct-IP fallback - so this walks them in order rather than classifying only the first
// one errors.As happens to find. Each attempt can say one of three things:
//
//   - retryable (unreachable, refused, temporary): retry, whichever attempt said it;
//   - a name-resolution failure: no verdict. Only the hostname attempt resolves DNS, and
//     at boot behind a captive portal or before the router's forwarder is up it fails
//     this way while the network is merely not ready yet. Consult the next attempt;
//   - anything else, notably a locally denied socket (WSAEACCES from a firewall blocking
//     ctrld): definitive. Stop, because retrying cannot clear it - the Firewall Mode
//     incident spent 256 retry cycles against filters that were never going to clear.
func errUrlNetworkError(err error) bool {
	for _, attempt := range attemptErrors(err) {
		var urlErr *url.Error
		if !errors.As(attempt, &urlErr) {
			continue
		}
		switch {
		case errNetworkError(urlErr.Err):
			return true
		case errDNSResolutionFailure(urlErr.Err):
			// Neutral; let a later attempt decide.
		default:
			return false
		}
	}
	return false
}

// errIPv6NetworkError reports whether err records a network error on a
// connection to an IPv6 address. A joined fallback error is searched in full,
// so an IPv6 failure counts even when an IPv4 attempt failed first.
func errIPv6NetworkError(err error) bool {
	return anyError(err, func(e error) bool {
		opErr, ok := e.(*net.OpError)
		return ok && isIPv6Addr(opErr.Addr) && errNetworkError(opErr)
	})
}

// anyError reports whether f is true for err or any error that it wraps.
func anyError(err error, f func(error) bool) bool {
	if err == nil {
		return false
	}
	if f(err) {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		for _, inner := range e.Unwrap() {
			if anyError(inner, f) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return anyError(e.Unwrap(), f)
	}
	return false
}

// isIPv6Addr reports whether addr is an IPv6 address that is not an
// IPv4-mapped one.
func isIPv6Addr(addr net.Addr) bool {
	var ip net.IP
	switch a := addr.(type) {
	case *net.TCPAddr:
		if a != nil {
			ip = a.IP
		}
	case *net.UDPAddr:
		if a != nil {
			ip = a.IP
		}
	case *net.IPAddr:
		if a != nil {
			ip = a.IP
		}
	case nil:
		return false
	default:
		host, _, err := net.SplitHostPort(a.String())
		if err != nil {
			host = a.String()
		}
		ip = net.ParseIP(host)
	}
	return ip != nil && ip.To4() == nil
}

// attemptErrors returns the per-attempt errors recorded in err, in the order they were
// tried. A composed fallback error wraps one per attempt; anything else is a single
// attempt.
func attemptErrors(err error) []error {
	if multi, ok := err.(interface{ Unwrap() []error }); ok {
		return multi.Unwrap()
	}
	return []error{err}
}

// errDNSResolutionFailure reports whether err is a name-resolution failure. Go marks a
// *net.DNSError as temporary only for socket failures that reached the server, so a
// SERVFAIL or "no such host" answer is not temporary - but it is also not evidence that
// retrying is pointless, which is why callers treat it as no verdict.
func errDNSResolutionFailure(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr)
}

func errNetworkError(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Temporary() {
			return true
		}
		if ctrldnet.IsUnreachable(err) {
			return true
		}
		switch {
		case errors.Is(opErr.Err, syscall.ECONNREFUSED),
			errors.Is(opErr.Err, syscall.EINVAL),
			errors.Is(opErr.Err, windowsEINVAL),
			errors.Is(opErr.Err, windowsECONNREFUSED):
			return true
		}
	}
	return false
}

// errConnectionRefused reports whether err is connection refused.
func errConnectionRefused(err error) bool {
	var opErr *net.OpError
	if !errors.As(err, &opErr) {
		return false
	}
	return errors.Is(opErr.Err, syscall.ECONNREFUSED) || errors.Is(opErr.Err, windowsECONNREFUSED)
}

func ifaceFirstPrivateIP(iface *net.Interface) string {
	if iface == nil {
		return ""
	}
	do := func(addrs []net.Addr, v4 bool) net.IP {
		for _, addr := range addrs {
			if netIP, ok := addr.(*net.IPNet); ok && netIP.IP.IsPrivate() {
				if v4 {
					return netIP.IP.To4()
				}
				return netIP.IP
			}
		}
		return nil
	}
	addrs, _ := iface.Addrs()
	if ip := do(addrs, true); ip != nil {
		return ip.String()
	}
	if ip := do(addrs, false); ip != nil {
		return ip.String()
	}
	return ""
}

// defaultRouteIP returns private IP string of the default route if present, prefer IPv4 over IPv6.
func defaultRouteIP() string {
	dr, err := netmon.DefaultRoute()
	if err != nil {
		return ""
	}
	drNetIface, err := netInterface(dr.InterfaceName)
	if err != nil {
		return ""
	}
	mainLog.Load().Debug().Str("iface", drNetIface.Name).Msg("checking default route interface")
	if ip := ifaceFirstPrivateIP(drNetIface); ip != "" {
		mainLog.Load().Debug().Str("ip", ip).Msg("found ip with default route interface")
		return ip
	}

	// If we reach here, it means the default route interface is connected directly to ISP.
	// We need to find the LAN interface with the same Mac address with drNetIface.
	//
	// There could be multiple LAN interfaces with the same Mac address, so we find all private
	// IPs then using the smallest one.
	var addrs []netip.Addr
	netmon.ForeachInterface(func(i netmon.Interface, prefixes []netip.Prefix) {
		if i.Name == drNetIface.Name {
			return
		}
		if bytes.Equal(i.HardwareAddr, drNetIface.HardwareAddr) {
			for _, pfx := range prefixes {
				addr := pfx.Addr()
				if addr.IsPrivate() {
					addrs = append(addrs, addr)
				}
			}
		}
	})

	if len(addrs) == 0 {
		mainLog.Load().Warn().Msg("no default route IP found")
		return ""
	}
	sort.Slice(addrs, func(i, j int) bool {
		return addrs[i].Less(addrs[j])
	})

	ip := addrs[0].String()
	mainLog.Load().Debug().Str("ip", ip).Msg("found LAN interface IP")
	return ip
}

// canBeLocalUpstream reports whether the IP address can be used as a local upstream.
func canBeLocalUpstream(addr string) bool {
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || tsaddr.CGNATRange().Contains(ip)
	}
	return false
}

// withEachPhysicalInterfaces runs the function f with each physical interfaces, excluding
// the interface that matches excludeIfaceName. The context is used to clarify the
// log message when error happens.
func withEachPhysicalInterfaces(excludeIfaceName, context string, f func(i *net.Interface) error) {
	validIfacesMap := validInterfacesMap()
	netmon.ForeachInterface(func(i netmon.Interface, prefixes []netip.Prefix) {
		// Skip loopback/virtual/down interface.
		if i.IsLoopback() || len(i.HardwareAddr) == 0 {
			return
		}
		// Skip invalid interface.
		if !validInterface(i.Interface, validIfacesMap) {
			return
		}
		netIface := i.Interface
		if patched, err := patchNetIfaceName(netIface); err != nil {
			mainLog.Load().Debug().Err(err).Msg("failed to patch net interface name")
			return
		} else if !patched {
			// The interface is not functional, skipping.
			return
		}
		// Skip excluded interface.
		if netIface.Name == excludeIfaceName {
			return
		}
		// TODO: investigate whether we should report this error?
		if err := f(netIface); err == nil {
			if context != "" {
				mainLog.Load().Debug().Msgf("Ran %s for interface %q successfully", context, i.Name)
			}
		} else if !errors.Is(err, errSaveCurrentStaticDNSNotSupported) {
			mainLog.Load().Err(err).Msgf("%s for interface %q failed", context, i.Name)
		}
	})
}

// requiredMultiNicConfig reports whether ctrld needs to set/reset DNS for multiple NICs.
func requiredMultiNICsConfig() bool {
	switch runtime.GOOS {
	case "windows", "darwin":
		return true
	default:
		return false
	}
}

var errSaveCurrentStaticDNSNotSupported = errors.New("saving current DNS is not supported on this platform")

// saveCurrentStaticDNS saves the current static DNS settings for restoring later.
// Only works on Windows and Mac.
func saveCurrentStaticDNS(iface *net.Interface) error {
	if iface == nil {
		mainLog.Load().Debug().Msg("could not save current static DNS settings for nil interface")
		return nil
	}
	switch runtime.GOOS {
	case "windows", "darwin":
	default:
		return errSaveCurrentStaticDNSNotSupported
	}
	file := savedStaticDnsSettingsFilePath(iface)
	ns, err := currentStaticDNS(iface)
	if err != nil {
		mainLog.Load().Warn().Err(err).Msgf("could not get current static DNS settings for %q", iface.Name)
		return err
	}
	if len(ns) == 0 {
		mainLog.Load().Debug().Msgf("no static DNS settings for %q, removing old static DNS settings file", iface.Name)
		_ = os.Remove(file) // removing old static DNS settings
		return nil
	}
	//filter out loopback addresses
	ns = slices.DeleteFunc(ns, func(s string) bool {
		return net.ParseIP(s).IsLoopback()
	})
	//if we now have no static DNS settings and the file already exists
	// return and do not save the file
	if len(ns) == 0 {
		mainLog.Load().Debug().Msgf("loopback on %q, skipping saving static DNS settings", iface.Name)
		return nil
	}
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		mainLog.Load().Warn().Err(err).Msgf("could not remove old static DNS settings file: %s", file)
	}
	nss := strings.Join(ns, ",")
	mainLog.Load().Debug().Msgf("DNS settings for %q is static: %v, saving ...", iface.Name, nss)
	if err := os.WriteFile(file, []byte(nss), 0600); err != nil {
		mainLog.Load().Err(err).Msgf("could not save DNS settings for iface: %s", iface.Name)
		return err
	}
	mainLog.Load().Debug().Msgf("save DNS settings for interface %q successfully", iface.Name)
	return nil
}

// savedStaticDnsSettingsFilePath returns the path to saved DNS settings of the given interface.
func savedStaticDnsSettingsFilePath(iface *net.Interface) string {
	if iface == nil {
		return ""
	}
	return absHomeDir(".dns_" + iface.Name)
}

// savedStaticNameservers returns the static DNS nameservers of the given interface.
//
//lint:ignore U1000 use in os_windows.go and os_darwin.go
func savedStaticNameservers(iface *net.Interface) []string {
	if iface == nil {
		mainLog.Load().Debug().Msg("could not get saved static DNS settings for nil interface")
		return nil
	}
	file := savedStaticDnsSettingsFilePath(iface)
	if data, _ := os.ReadFile(file); len(data) > 0 {
		saveValues := strings.Split(string(data), ",")
		returnValues := []string{}
		// check each one, if its in loopback range, remove it
		for _, v := range saveValues {
			if net.ParseIP(v).IsLoopback() {
				continue
			}
			returnValues = append(returnValues, v)
		}
		return returnValues
	}
	return nil
}

// dnsChanged reports whether DNS settings for given interface was changed.
// It returns false for a nil iface.
//
// The caller must sort the nameservers before calling this function.
func dnsChanged(iface *net.Interface, nameservers []string) bool {
	if iface == nil {
		return false
	}
	curNameservers, _ := currentStaticDNS(iface)
	slices.Sort(curNameservers)
	if !slices.Equal(curNameservers, nameservers) {
		mainLog.Load().Debug().Msgf("interface %q current DNS settings: %v, expected: %v", iface.Name, curNameservers, nameservers)
		return true
	}
	return false
}

// selfUninstallFn is the uninstall itself, indirected so a test can prove what
// does and does not reach it. The real one ends in os.Exit, which a test cannot
// survive to make an assertion about.
var selfUninstallFn = selfUninstall

// selfUninstallCheck acts when the error says that the device was deleted
// (controld.InvalidConfigCode). On mobile it calls the Exit callback of the
// app and returns when Exit returns. On desktop it starts the uninstall and
// does not wait for it.
func selfUninstallCheck(uninstallErr error, p *prog, logger zerolog.Logger) {
	// Maintenance is the API being away; it establishes nothing about whether
	// this device still exists. Guarded here rather than at each caller because
	// this is the one place that acts, and acting would uninstall a working
	// install over a temporary outage.
	if controld.IsMaintenance(uninstallErr) {
		logger.Debug().Msg("API is in maintenance, skipping device status check")
		return
	}
	var uer *controld.ErrorResponse
	if errors.As(uninstallErr, &uer) && uer.ErrorField.Code == controld.InvalidConfigCode {
		p.stopDnsWatchers()
		// On mobile ctrld runs inside the app. It cannot start an uninstall,
		// and it must not end the process, so the app gets the code and
		// stops the run.
		if isMobile() {
			if p.appCallback != nil && p.appCallback.Exit != nil {
				p.appCallback.Exit(mobileAPIFailureLine(uninstallErr))
			}
			return
		}
		p.startSelfUninstall(logger)
	}
}

// startSelfUninstall starts the desktop uninstall and does not wait for it.
// The uninstall stops the service, and that stop waits for this process to
// exit. The caller can be work that the stop waits for, such as the
// configuration reload, so a wait here would hang the stop until the service
// manager kills the process. The flag lets one uninstall run at a time. It
// clears when the uninstall returns, so a failed uninstall can run again.
func (p *prog) startSelfUninstall(logger zerolog.Logger) {
	if !p.selfUninstalling.CompareAndSwap(false, true) {
		return
	}
	uninstall := selfUninstallFn
	go func() {
		defer p.selfUninstalling.Store(false)
		uninstall(p, logger)
	}()
}

// shouldUpgrade checks if the version target vt is greater than the current one cv.
// Major version upgrades are not allowed to prevent breaking changes.
//
// The callers must ensure curVer and logger are non-nil.
// Returns true if upgrade is allowed, false otherwise.
func shouldUpgrade(vt string, cv *semver.Version, logger *zerolog.Logger) bool {
	if vt == "" {
		logger.Debug().Msg("no version target set, skipped checking self-upgrade")
		return false
	}
	vts := vt
	if !strings.HasPrefix(vts, "v") {
		vts = "v" + vts
	}
	targetVer, err := semver.NewVersion(vts)
	if err != nil {
		logger.Warn().Err(err).Msgf("invalid target version, skipped self-upgrade: %s", vt)
		return false
	}

	// Prevent major version upgrades to avoid breaking changes
	if targetVer.Major() != cv.Major() {
		logger.Warn().
			Str("target", vt).
			Str("current", cv.String()).
			Msgf("major version upgrade not allowed (target: %d, current: %d), skipped self-upgrade", targetVer.Major(), cv.Major())
		return false
	}

	if !targetVer.GreaterThan(cv) {
		logger.Debug().
			Str("target", vt).
			Str("current", cv.String()).
			Msgf("target version is not greater than current one, skipped self-upgrade")
		return false
	}

	return true
}

// newUpgradeCmd builds the detached command used to self-upgrade. It is a
// package-level variable so tests can stub it. With the real implementation a
// *test* binary would re-exec itself — os.Executable() is the test binary, and
// because `go test` stops flag parsing at the first positional arg ("upgrade")
// it ignores the args and re-runs the entire suite. That child hits the same
// upgrade test and spawns another child, recursively: a fork bomb of detached
// processes that pins the host and locks the test binary's image file.
var newUpgradeCmd = func(exe string) *exec.Cmd {
	cmd := exec.Command(exe, "upgrade", "prod", "-vv")
	cmd.SysProcAttr = sysProcAttrForDetachedChildProcess()
	return cmd
}

// performUpgrade executes the self-upgrade command.
// Returns true if upgrade was initiated successfully, false otherwise.
func performUpgrade(vt string) bool {
	exe, err := os.Executable()
	if err != nil {
		mainLog.Load().Error().Err(err).Msg("failed to get executable path, skipped self-upgrade")
		return false
	}
	cmd := newUpgradeCmd(exe)
	if err := cmd.Start(); err != nil {
		mainLog.Load().Error().Err(err).Msg("failed to start self-upgrade")
		return false
	}
	mainLog.Load().Debug().Msgf("self-upgrade triggered, version target: %s", vt)
	return true
}

// selfUpgradeCheck checks if the version target vt is greater
// than the current one cv, perform self-upgrade then.
// Major version upgrades are not allowed to prevent breaking changes.
//
// The callers must ensure curVer and logger are non-nil.
// Returns true if upgrade is allowed and should proceed, false otherwise.
func selfUpgradeCheck(vt string, cv *semver.Version, logger *zerolog.Logger) bool {
	// On mobile ctrld updates with the app, and the sandbox does not let it
	// start the upgrade command.
	if isMobile() {
		return false
	}
	if shouldUpgrade(vt, cv, logger) {
		return performUpgrade(vt)
	}
	return false
}

// leakOnUpstreamFailure reports whether ctrld should initiate a recovery flow
// when upstream failures occur.
func (p *prog) leakOnUpstreamFailure() bool {
	// The query path calls this while a reload can replace p.cfg.
	p.mu.Lock()
	ptr := p.cfg.Service.LeakOnUpstreamFailure
	p.mu.Unlock()
	if ptr != nil {
		return *ptr
	}
	// Default is false on routers, since this leaking is only useful for devices that move between networks.
	if router.Name() != "" {
		return false
	}
	// if we are running on ADDC, we should not leak on upstream failure
	if p.runningOnDomainController {
		return false
	}
	return true
}

// Domain controller role values from Win32_ComputerSystem
// https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem
const (
	BackupDomainController  = 4
	PrimaryDomainController = 5
)

// isRunningOnDomainController checks if the current machine is a domain controller
// by querying the DomainRole property from Win32_ComputerSystem via WMI.
func isRunningOnDomainController() (bool, int) {
	if runtime.GOOS != "windows" {
		return false, 0
	}
	return isRunningOnDomainControllerWindows()
}
