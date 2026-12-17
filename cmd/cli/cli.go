package cli

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/Masterminds/semver/v3"
	"github.com/cuonglm/osinfo"
	"github.com/go-playground/validator/v10"
	"github.com/kardianos/service"
	"github.com/miekg/dns"
	"github.com/pelletier/go-toml/v2"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"tailscale.com/net/netmon"
	"tailscale.com/util/backoff"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/controld"
	"github.com/Control-D-Inc/ctrld/internal/mobile"
	ctrldnet "github.com/Control-D-Inc/ctrld/internal/net"
	"github.com/Control-D-Inc/ctrld/internal/router"
	"github.com/Control-D-Inc/ctrld/internal/router/merlin"
)

// selfCheckInternalTestDomain is used for testing ctrld self response to clients.
const selfCheckInternalTestDomain = "ctrld" + loopTestDomain
const (
	windowsForwardersFilename = ".forwarders.txt"
	oldBinSuffix              = "_previous"
	msgExit                   = "$$EXIT$$"
	shutdownTimeout           = 10 * time.Second
	// serviceRunExitTimeout bounds how long a finished run waits for s.Run
	// to report the stop to the service manager.
	serviceRunExitTimeout = 5 * time.Second
)

var (
	version = "dev"
	commit  = "none"
)

// defaultConfigFileName is the name of the config file that a start writes
// when it finds none.
const defaultConfigFileName = "ctrld.toml"

var (
	v                    = viper.NewWithOptions(viper.KeyDelimiter("::"))
	defaultConfigFile    = defaultConfigFileName
	rootCertPool         *x509.CertPool
	errSelfCheckNoAnswer = errors.New("no response from ctrld listener. You can try to re-launch with flag --skip_self_checks")
)

var basicModeFlags = []string{"listen", "primary_upstream", "secondary_upstream", "domains"}

func isNoConfigStart(cmd *cobra.Command) bool {
	for _, flagName := range basicModeFlags {
		if cmd.Flags().Lookup(flagName).Changed {
			return true
		}
	}
	return false
}

const rootShortDesc = `
        __         .__       .___
  _____/  |________|  |    __| _/
_/ ___\   __\_  __ \  |   / __ |
\  \___|  |  |  | \/  |__/ /_/ |
 \___  >__|  |__|  |____/\____ |
     \/ dns forwarding proxy  \/
`

var rootCmd = &cobra.Command{
	Use:     "ctrld",
	Short:   strings.TrimLeft(rootShortDesc, "\n"),
	Version: curVersion(),
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		storeLogSecrets()
		initConsoleLogging()
	},
}

func curVersion() string {
	if version != "dev" && !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	if version != "" && version != "dev" {
		return version
	}
	if len(commit) > 7 {
		commit = commit[:7]
	}
	return fmt.Sprintf("%s-%s", version, commit)
}

func initCLI() {
	// Enable opening via explorer.exe on Windows.
	// See: https://github.com/spf13/cobra/issues/844.
	cobra.MousetrapHelpText = ""
	cobra.EnableCommandSorting = false

	rootCmd.PersistentFlags().CountVarP(
		&verbose,
		"verbose",
		"v",
		`verbose log output, "-v" basic logging, "-vv" debug logging`,
	)
	rootCmd.PersistentFlags().BoolVarP(
		&silent,
		"silent",
		"s",
		false,
		`do not write any log output`,
	)
	rootCmd.SetHelpCommand(&cobra.Command{Hidden: true})
	rootCmd.CompletionOptions.HiddenDefaultCmd = true

	initRunCmd()
	startCmd := initStartCmd()
	stopCmd := initStopCmd()
	restartCmd := initRestartCmd()
	reloadCmd := initReloadCmd(restartCmd)
	statusCmd := initStatusCmd()
	uninstallCmd := initUninstallCmd()
	interfacesCmd := initInterfacesCmd()
	initServicesCmd(startCmd, stopCmd, restartCmd, reloadCmd, statusCmd, uninstallCmd, interfacesCmd)
	initClientsCmd()
	initUpgradeCmd()
	initRollbackCmd()
	initLogCmd()
	initDiagCmd()
}

// abortOnProvisionFailure reports a failure recorded instead of exited on, and
// reports whether startup must stop. Only mobile records one.
func abortOnProvisionFailure(appCallback *AppCallback) bool {
	r := pendingProvisionFailure.Swap(nil)
	if r == nil {
		return false
	}
	if appCallback != nil && appCallback.Exit != nil {
		appCallback.Exit(r.failureLine())
	}
	return true
}

// isMobile reports whether the current OS is a mobile platform.
var isMobile = func() bool {
	return runtime.GOOS == "android" || mobile.IsIOS()
}

// errNoHostTools is the error of a system tool that ctrld does not start on
// mobile. The iOS sandbox does not let an app start a process.
var errNoHostTools = errors.New("system network tools are not available on mobile")

var (
	networkUp = ctrldnet.UpUntil
	newRouter = router.New
)

// updateConfigInterceptMode persists an explicit --intercept-mode selection in
// service.intercept_mode. "off" is written as "off", not cleared: with an unset
// value meaning the platform default ("dns" on macOS and Windows desktop), a cleared
// value would turn interception back on at the next start without the flag.
func updateConfigInterceptMode(cfg *ctrld.Config, mode string) bool {
	var desired string
	switch mode {
	case "dns", "hard", "off":
		desired = mode
	default:
		return false
	}
	if cfg.Service.InterceptMode == desired {
		return false
	}
	cfg.Service.InterceptMode = desired
	return true
}

// isAndroid reports whether the current OS is Android.
func isAndroid() bool {
	return runtime.GOOS == "android"
}

// isStableVersion reports whether vs is a stable semantic version.
func isStableVersion(vs string) bool {
	v, err := semver.NewVersion(vs)
	if err != nil {
		return false
	}
	return v.Prerelease() == ""
}

// RunCobraCommand runs ctrld cli.
func RunCobraCommand(cmd *cobra.Command) {
	noConfigStart = isNoConfigStart(cmd)
	if !checkStrFlagEmpty(cmd, cdUidFlagName) {
		return
	}
	if !checkStrFlagEmpty(cmd, cdOrgFlagName) {
		return
	}
	run(nil, make(chan struct{}))
}

// RunMobile runs the ctrld cli on mobile platforms.
func RunMobile(appConfig *AppConfig, appCallback *AppCallback, stopCh chan struct{}) {
	if appConfig == nil {
		panic("appConfig is nil")
	}
	resetStartConfig()
	closeStartLogFile()
	// initConsoleLogging reads verbose for the lines before the log files
	// open, so the configuration of this start goes first.
	applyAppConfig(appConfig)
	initConsoleLogging()
	run(appCallback, stopCh)
}

// resetStartConfig drops the configuration of the start before this one.
// The run puts the [service] values in v with v.Set, and v.Set wins over a
// new configuration file. v.Unmarshal also keeps each field of cfg that the
// new values do not name. So both must start empty.
func resetStartConfig() {
	v = viper.NewWithOptions(viper.KeyDelimiter("::"))
	cfg = ctrld.Config{}
	lastConfigLogValues.Store(nil)
}

// closeStartLogFile closes the log file of the start before this one. A
// start with no log path must not write to it, and a start with the same log
// path opens it again, in case the app removed it.
func closeStartLogFile() {
	if old := logPathFile.Swap(nil); old != nil {
		if err := old.close(); err != nil {
			mainLog.Load().Warn().Err(err).Msg("could not close the log file of the earlier start")
		}
	}
	pendingLogPathRotation.Store(nil)
}

// CheckDeactivationPin checks if deactivation pin is valid
func CheckDeactivationPin(pin int64, stopCh chan struct{}) int {
	deactivationPin = pin
	if err := checkDeactivationPin(nil, stopCh); isCheckDeactivationPinErr(err) {
		return deactivationPinInvalidExitCode
	}
	return 0
}

// run runs ctrld cli with given app callback and stop channel.
func run(appCallback *AppCallback, stopCh chan struct{}) {
	// A failure belongs to the run that recorded it: drop one an earlier run
	// left behind, and report any this run records, whichever path it returns by.
	pendingProvisionFailure.Store(nil)
	defer abortOnProvisionFailure(appCallback)
	if stopCh == nil {
		failRunUnclassified(mainLog.Load().Error(), "run() called with a nil stop channel", nil)
		return
	}
	waitCh := make(chan struct{})
	p := &prog{
		waitCh:           waitCh,
		stopCh:           stopCh,
		pinCodeValidCh:   make(chan struct{}, 1),
		reloadCh:         make(chan struct{}),
		reloadDoneCh:     make(chan reloadDone),
		dnsWatcherStopCh: make(chan struct{}),
		apiReloadCh:      make(chan *ctrld.Config),
		apiForceReloadCh: make(chan struct{}),
		runDone:          make(chan struct{}),
		runAbortCh:       make(chan struct{}),
		cfg:              &cfg,
		appCallback:      appCallback,
	}
	if homedir == "" {
		if dir, err := userHomeDir(); err == nil {
			homedir = dir
		}
	}
	sockDir := homedir
	if d, err := socketDir(); err == nil {
		sockDir = d
	}
	sockPath := filepath.Join(sockDir, ctrldLogUnixSock)
	if addr, err := net.ResolveUnixAddr("unix", sockPath); err == nil {
		if conn, err := net.Dial(addr.Network(), addr.String()); err == nil {
			lc := &logConn{conn: conn}
			consoleWriter.Out = io.MultiWriter(os.Stdout, lc)
			p.logConn = lc
		} else {
			if !errors.Is(err, os.ErrNotExist) {
				mainLog.Load().Warn().Err(err).Msg("unable to create log ipc connection")
			}
		}
	} else {
		mainLog.Load().Warn().Err(err).Msgf("unable to resolve socket address: %s", sockPath)
	}

	if daemon && runtime.GOOS == "windows" {
		failRunUnclassified(mainLog.Load().Error(), "cannot run in daemon mode; please install a Windows service", p.notifyExitToLogServer)
		return
	}

	// serviceRunDone closes when s.Run returns, so the process exits only after
	// the service manager has the final status. Nil when there is no s.Run.
	var serviceRunDone chan struct{}
	switch {
	case isMobile():
		defer p.finishRun()
		// There is no OS service manager here, and s.Run parks a goroutine on a
		// signal that never arrives, leaking one per start/stop cycle.
		if err := p.Start(nil); err != nil {
			mainLog.Load().Fatal().Err(err).Msg("failed to start ctrld")
		}
	case !daemon:
		serviceRunDone = make(chan struct{})
		// We need to call s.Run() as soon as possible to response to the OS manager, so it
		// can see ctrld is running and don't mark ctrld as failed service.
		go func() {
			defer close(serviceRunDone)
			s, err := newService(p, svcConfig)
			if err != nil {
				failRunUnclassified(mainLog.Load().Error().Err(err), fmt.Sprintf("failed to create new service: %v", err), p.notifyExitToLogServer)
				return
			}
			if err := s.Run(); err != nil {
				mainLog.Load().Error().Err(err).Msg("failed to start service")
			}
		}()
	}
	writeDefaultConfig := !noConfigStart && configBase64 == ""
	tryReadingConfig(writeDefaultConfig)
	if abortOnProvisionFailure(appCallback) {
		return
	}

	if err := readBase64Config(configBase64); err != nil {
		failRunUnclassified(mainLog.Load().Error().Err(err), fmt.Sprintf("failed to read base64 config: %v", err), p.notifyExitToLogServer)
		return
	}
	processNoConfigFlags(noConfigStart)

	// After s.Run() was called, if ctrld is going to be terminated for any reason,
	// write msgExit to p.logConn so others (like "ctrld start") won't have to wait for timeout.
	p.mu.Lock()
	unmarshalErr := v.Unmarshal(&cfg)
	p.mu.Unlock()
	if unmarshalErr != nil {
		failRunUnclassified(mainLog.Load().Error(), fmt.Sprintf("failed to unmarshal config: %v", unmarshalErr), p.notifyExitToLogServer)
		return
	}

	if !validateLogLevelFlag(p.notifyExitToLogServer) {
		return
	}
	processLogAndCacheFlags(v, &cfg)

	// Log config do not have thing to validate, so it's safe to init log here,
	// so it's able to log information in processCDFlags.
	p.initLogging(true)

	mainLog.Load().Info().Msgf("starting ctrld %s", curVersion())
	mainLog.Load().Info().Msgf("os: %s", osVersion())

	// Wait for network up.
	if !networkUp(p.stopCh) {
		if stopRequested(p.stopCh) {
			mainLog.Load().Notice().Msg("stop requested while waiting for the network, shutting down")
			p.notifyExitToLogServer()
			return
		}
		failRunUnclassified(mainLog.Load().Error(), "network is not up yet", p.notifyExitToLogServer)
		return
	}

	p.router = newRouter(&cfg, cdUID != "")
	cs, err := newControlServer(filepath.Join(sockDir, ControlSocketName()))
	if err != nil {
		mainLog.Load().Warn().Err(err).Msg("could not create control server")
	}
	p.cs = cs

	// Processing --cd flag require connecting to ControlD API, which needs valid
	// time for validating server certificate. Some routers need NTP synchronization
	// to set the current time, so this check must happen before processCDFlags.
	if err := p.router.PreRun(); err != nil {
		failRunUnclassified(mainLog.Load().Error().Err(err), fmt.Sprintf("failed to perform router pre-run check: %v", err), p.notifyExitToLogServer)
		return
	}

	oldLogPath, oldLogLevel := cfg.Service.LogPath, cfg.Service.LogLevel
	// Whether this run got its configuration from the API, which is what the
	// managed-config marker may claim once the configuration is on disk.
	managedConfigFetched := false
	if uid := cdUIDFromProvToken(); uid != "" {
		setCdUID(uid)
		p.initLoggingAfterProvisioning()
	}
	if abortOnProvisionFailure(appCallback) {
		return
	}
	if cdUID != "" {
		if !validateCdUpstreamProtocol(p.notifyExitToLogServer) {
			return
		}
		// Bound API preflight by the service lifetime. Without this, a stop request
		// arriving while the API is unreachable leaves this retry/backoff loop running
		// after "service stopped" was logged, so the process keeps working on behalf of
		// a service the OS considers stopped.
		pf := runAPIPreflight(p.stopCh, &cfg)
		switch {
		case pf.stopRequested:
			// Stop requested during preflight, whether or not the fetch itself
			// succeeded. A successful fetch does not entitle startup to continue: the
			// operator asked for a stop, and carrying on would set up listeners and
			// interception for a service the OS already considers stopping.
			//
			// Exit the way a normal stop does: no Fatal, so the OS service manager does
			// not see a failed start and apply its restart policy to a service the
			// operator just asked to stop.
			mainLog.Load().Notice().Msg("stop requested while fetching resolver config, shutting down")
			p.notifyExitToLogServer()
			return
		case pf.err != nil:
			if isMobile() {
				appCallback.Exit(mobileAPIFailureLine(pf.err))
				return
			}

			// Maintenance is temporary and says nothing about this host's
			// configuration, so a start that already has a working one carries
			// on with it rather than taking DNS down for the window.
			if !useLastKnownConfigDuringMaintenance(pf.err, &cfg) {
				handleAPIPreflightFailure(p, pf.err, p.notifyExitToLogServer)
				return
			}
			// This run holds no answer from the API, so the reload loop asks
			// again well before refetch_time would.
			p.startedInAPIMaintenance.Store(true)
		default:
			p.mu.Lock()
			p.rc = pf.rc
			p.mu.Unlock()
			p.applyNetworkBound(pf.rc)
			managedConfigFetched = true
		}
	}

	updated := updateListenerConfig(&cfg, p.notifyExitToLogServer)
	if abortOnProvisionFailure(appCallback) {
		return
	}
	// Whether the file on disk, before anything below rewrites it, is already
	// one the API produced for this identity.
	wasManagedConfig := managedConfigRecordedFor(cdUID)
	// The marker must never vouch for a configuration that was not written.
	// Without this, a first managed run whose listener needed no change would
	// record the marker over the seeded default still on disk.
	if managedConfigFetched && !wasManagedConfig {
		updated = true
	}

	// Bootstrap and listener binding both succeeded, so an earlier run's
	// recorded failure no longer describes this install.
	clearProvisionResult()

	if cdUID != "" {
		processLogAndCacheFlags(v, &cfg)
	}

	// Keep config and the explicit CLI/service mode in sync. In particular, "off"
	// must replace a previously persisted dns/hard value, and must be kept as
	// "off": an unset value means the platform default, which is "dns" on
	// macOS and Windows desktop editions.
	if updateConfigInterceptMode(&cfg, interceptMode) {
		updated = true
		mainLog.Load().Info().Msgf("writing intercept_mode = %q to config (requested %q)", cfg.Service.InterceptMode, interceptMode)
	}

	// The API answer is the source of truth for a managed run. Without this,
	// a custom config added (or changed) after install is applied in memory
	// but never reaches the file, which file readers such as the macOS
	// delegated log-send gate still use.
	if managedConfigFetched && !updated && configFileDiffers(&cfg) {
		updated = true
		mainLog.Load().Info().Msg("config from Control D API differs from the config file")
	}

	if updated {
		if err := writeConfigFile(&cfg); err != nil {
			failRunUnclassified(mainLog.Load().Error().Err(err), fmt.Sprintf("failed to write config file: %v", err), p.notifyExitToLogServer)
			return
		}
		mainLog.Load().Info().Msg("writing config file to: " + defaultConfigFile)
	}
	recordManagedConfigForStart(managedConfigFetched, wasManagedConfig)

	p.applyAPILogConfig(oldLogPath, oldLogLevel)

	if err := validateConfig(&cfg); err != nil {
		failRunUnclassified(mainLog.Load().Error().Err(err), fmt.Sprintf("invalid config: %v", err), p.notifyExitToLogServer)
		return
	}
	initCache()

	if daemon {
		exe, err := os.Executable()
		if err != nil {
			failRunUnclassified(mainLog.Load().Error().Err(err), "failed to find the binary", p.notifyExitToLogServer)
			return
		}
		curDir, err := os.Getwd()
		if err != nil {
			failRunUnclassified(mainLog.Load().Error().Err(err), "failed to get current working directory", p.notifyExitToLogServer)
			return
		}
		// If running as daemon, re-run the command in background, with daemon off.
		cmd := exec.Command(exe, append(os.Args[1:], "-d=false")...)
		cmd.Dir = curDir
		if err := cmd.Start(); err != nil {
			failRunUnclassified(mainLog.Load().Error().Err(err), "failed to start process as daemon", p.notifyExitToLogServer)
			return
		}
		mainLog.Load().Info().Int("pid", cmd.Process.Pid).Msg("DNS proxy started")
		os.Exit(0)
	}

	if err := router.RefreshMerlinStartupScriptFromRunningBinary(); err != nil {
		mainLog.Load().Warn().Err(err).Msg("could not refresh Merlin startup script")
	}

	p.onStarted = append(p.onStarted, func() {
		for _, lc := range p.cfg.Listener {
			if shouldAllocateLoopbackIP(lc.IP) {
				if err := allocateIP(lc.IP); err != nil {
					mainLog.Load().Error().Err(err).Msgf("could not allocate IP: %s", lc.IP)
				}
			}
		}
		// Configure Windows service failure actions
		_ = ConfigureWindowsServiceFailureActions(ctrldServiceName)
	})
	p.onStopped = append(p.onStopped, func() {
		for _, lc := range p.cfg.Listener {
			if shouldAllocateLoopbackIP(lc.IP) {
				if err := deAllocateIP(lc.IP); err != nil {
					mainLog.Load().Error().Err(err).Msgf("could not de-allocate IP: %s", lc.IP)
				}
			}
		}
	})
	if platform := router.Name(); platform != "" {
		if cp := router.CertPool(); cp != nil {
			rootCertPool = cp
		}
		if iface != "" {
			p.onStarted = append(p.onStarted, func() {
				mainLog.Load().Debug().Msg("router setup on start")
				err := p.router.Setup()
				if err != nil {
					mainLog.Load().Error().Err(err).Msg("could not configure router")
				}
				p.health.setRouterSetup(err)
			})
			p.onStopped = append(p.onStopped, func() {
				mainLog.Load().Debug().Msg("router cleanup on stop")
				if err := p.router.Cleanup(); err != nil {
					mainLog.Load().Error().Err(err).Msg("could not cleanup router")
				}
			})
		}
	}
	p.onStopped = append(p.onStopped, p.restoreDeviceDNSOnStop)

	close(waitCh)
	<-stopCh
	if !isMobile() {
		p.finishRun()
	}
	waitServiceRun(serviceRunDone, serviceRunExitTimeout)
}

// waitServiceRun waits for s.Run to return before run lets the process exit.
//
// Service Stop closes stopCh before it returns, and on Windows the service
// manager records the service as stopped only after Stop returns and s.Run
// reports it. A process that exits in between is a crash to the service
// manager: it logs event 7031 and restarts the service, which applies its DNS
// rules again after `ctrld stop` (#652). done is nil when nothing runs s.Run.
// The wait is bounded so a service manager that never answers cannot keep a
// finished run alive.
func waitServiceRun(done <-chan struct{}, timeout time.Duration) {
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
		mainLog.Load().Warn().Msgf("service manager did not finish the stop within %s", timeout)
	}
}

// configFileForWrite returns the config file that writeConfigFile writes:
// viper's file when it read one, then --config, then defaultConfigFile. A
// Control D custom config is read from memory, so viper names no file then.
func configFileForWrite() string {
	if cfu := v.ConfigFileUsed(); cfu != "" {
		return cfu
	}
	if configPath != "" {
		return configPath
	}
	return defaultConfigFile
}

// renderConfigFile returns the exact bytes writeConfigFile writes for cfg.
func renderConfigFile(cfg *ctrld.Config) ([]byte, error) {
	if isMobile() {
		cfg = withConfigLogValues(cfg)
	}
	var buf bytes.Buffer
	if cdUID != "" {
		buf.WriteString("# AUTO-GENERATED VIA CD FLAG - DO NOT MODIFY\n\n")
	}
	enc := toml.NewEncoder(&buf).SetIndentTables(true)
	if err := enc.Encode(&cfg); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// withConfigLogValues returns a copy of cfg with the log values of its
// configuration source. The mobile app passes its log path at each start, so
// a log path in the file would carry into a later start that passes none.
// The desktop service also passes it at each start, but other readers of the
// file need it there.
func withConfigLogValues(cfg *ctrld.Config) *ctrld.Config {
	source := lastConfigLogValues.Load()
	if source == nil {
		return cfg
	}
	out := *cfg
	out.Service.LogPath = source.logPath
	out.Service.LogLevel = source.logLevel
	return &out
}

// configFileDiffers reports whether the config file on disk is not what
// writeConfigFile would write for cfg. A missing or unreadable file differs.
func configFileDiffers(cfg *ctrld.Config) bool {
	want, err := renderConfigFile(cfg)
	if err != nil {
		return true
	}
	have, err := os.ReadFile(configFileForWrite())
	if err != nil {
		return true
	}
	return !bytes.Equal(have, want)
}

func writeConfigFile(cfg *ctrld.Config) error {
	defaultConfigFile = configFileForWrite()
	data, err := renderConfigFile(cfg)
	if err != nil {
		return err
	}
	return replaceFile(defaultConfigFile, data, 0o644)
}

// readConfigFile reads in config file.
//
// - It writes default config file if config file not found if writeDefaultConfig is true.
// - It emits notice message to user if notice is true.
func readConfigFile(writeDefaultConfig, notice bool) bool {
	// If err == nil, there's a config supplied via `--config`, no default config written.
	err := v.ReadInConfig()
	if err == nil {
		// Only a file the host already had can stand in for the API answer
		// during maintenance; the default written below cannot.
		configReadFromDisk = true
		if notice {
			mainLog.Load().Notice().Msg("Reading config: " + v.ConfigFileUsed())
		}
		mainLog.Load().Info().Msg("loading config file from: " + v.ConfigFileUsed())
		defaultConfigFile = v.ConfigFileUsed()
		return true
	}

	// On mobile, the process is the app, so a config file that ctrld cannot
	// read must fail the start, not end the process.
	if isMobile() && !configFileMissing(err) {
		failRunUnclassified(mainLog.Load().Error().Err(err), configFileErrorMessage(err), nil)
		return false
	}

	if !writeDefaultConfig {
		return false
	}

	// If error is viper.ConfigFileNotFoundError, write default config.
	if errors.As(err, &viper.ConfigFileNotFoundError{}) {
		if err := v.Unmarshal(&cfg); err != nil {
			mainLog.Load().Fatal().Msgf("failed to unmarshal default config: %v", err)
		}
		// The mobile viper has no defaults, so the config can have no listener.
		setListenerDefaultValue(&cfg)
		nop := zerolog.Nop()
		_, _ = tryUpdateListenerConfig(&cfg, &nop, func() {}, true)
		addExtraSplitDnsRule(&cfg)
		if err := writeConfigFile(&cfg); err != nil {
			msg := fmt.Sprintf("failed to write default config file: %v", err)
			// On mobile, the process is the app, so a failed write must fail
			// the start, not end the process.
			if isMobile() {
				failRunUnclassified(mainLog.Load().Error().Err(err), msg, nil)
				return false
			}
			mainLog.Load().Fatal().Msg(msg)
		} else {
			fp, err := filepath.Abs(defaultConfigFile)
			if err != nil {
				mainLog.Load().Fatal().Msgf("failed to get default config file path: %v", err)
			}
			if cdUID == "" && nextdns == "" {
				mainLog.Load().Notice().Msg("Generating controld default config: " + fp)
			}
			mainLog.Load().Info().Msg("writing default config file to: " + fp)
		}
		return false
	}

	mainLog.Load().Fatal().Msg(configFileErrorMessage(err))
	return false
}

// configFileMissing reports whether err of v.ReadInConfig says that there is
// no config file. A path set with SetConfigFile gives an error of the file
// system, not viper.ConfigFileNotFoundError.
func configFileMissing(err error) bool {
	return errors.As(err, &viper.ConfigFileNotFoundError{}) || errors.Is(err, fs.ErrNotExist)
}

// configFileErrorMessage describes err of v.ReadInConfig. For a TOML error,
// it gives the line and column.
func configFileErrorMessage(err error) string {
	if errors.As(err, &viper.ConfigParseError{}) {
		if de := decoderErrorFromTomlFile(v.ConfigFileUsed()); de != nil {
			row, col := de.Position()
			return fmt.Sprintf("failed to decode config file at line: %d, column: %d, error: %v", row, col, err)
		}
	}
	return fmt.Sprintf("failed to decode config file: %v", err)
}

// decoderErrorFromTomlFile parses the invalid toml file, returning the details decoder error.
func decoderErrorFromTomlFile(cf string) *toml.DecodeError {
	if f, _ := os.Open(cf); f != nil {
		defer f.Close()
		var i any
		var de *toml.DecodeError
		if err := toml.NewDecoder(f).Decode(&i); err != nil && errors.As(err, &de) {
			return de
		}
	}
	return nil
}

// readBase64Config reads ctrld config from the base64 input string.
func readBase64Config(configBase64 string) error {
	if configBase64 == "" {
		return nil
	}
	configStr, err := base64.StdEncoding.DecodeString(configBase64)
	if err != nil {
		return fmt.Errorf("invalid base64 config: %w", err)
	}

	// readBase64Config is called when:
	//
	//  - "--base64_config" flag set.
	//  - Reading custom config when "--cd" flag set.
	//
	// So we need to re-create viper instance to discard old one.
	v = viper.NewWithOptions(viper.KeyDelimiter("::"))
	v.SetConfigType("toml")
	return v.ReadConfig(bytes.NewReader(configStr))
}

func processNoConfigFlags(noConfigStart bool) {
	if !noConfigStart {
		return
	}
	if listenAddress == "" || primaryUpstream == "" {
		mainLog.Load().Fatal().Msg(`"listen" and "primary_upstream" flags must be set in no config mode`)
	}
	processListenFlag()

	endpointAndTyp := func(endpoint string) (string, string) {
		typ := ctrld.ResolverTypeFromEndpoint(endpoint)
		endpoint = strings.TrimPrefix(endpoint, "quic://")
		if after, found := strings.CutPrefix(endpoint, "h3://"); found {
			endpoint = "https://" + after
		}
		return endpoint, typ
	}
	pEndpoint, pType := endpointAndTyp(primaryUpstream)
	puc := &ctrld.UpstreamConfig{
		Name:     pEndpoint,
		Endpoint: pEndpoint,
		Type:     pType,
		Timeout:  5000,
	}
	puc.Init()
	upstream := map[string]*ctrld.UpstreamConfig{"0": puc}
	if secondaryUpstream != "" {
		sEndpoint, sType := endpointAndTyp(secondaryUpstream)
		suc := &ctrld.UpstreamConfig{
			Name:     sEndpoint,
			Endpoint: sEndpoint,
			Type:     sType,
			Timeout:  5000,
		}
		suc.Init()
		upstream["1"] = suc
		rules := make([]ctrld.Rule, 0, len(domains))
		for _, domain := range domains {
			rules = append(rules, ctrld.Rule{domain: []string{"upstream.1"}})
		}
		lc := v.Get("listener").(map[string]*ctrld.ListenerConfig)["0"]
		lc.Policy = &ctrld.ListenerPolicyConfig{Name: "My Policy", Rules: rules}
	}
	v.Set("upstream", upstream)
}

// defaultDeactivationPin is the default value for cdDeactivationPin.
// If cdDeactivationPin equals to this default, it means the pin code is not set from Control D API.
const defaultDeactivationPin = -1

// deactivationPinKnown reports whether this run ever had an answer from the API
// about the deactivation PIN.
//
// cdDeactivationPin cannot carry this: its default means "the API said there is
// no PIN", and a run that started on the configuration on disk during
// maintenance never asked. Without the distinction such a run would present an
// unknown PIN as no PIN and hand out deactivation to anyone who asked.
var deactivationPinKnown atomic.Bool

// cdDeactivationPin is used in cd mode to decide whether stop and uninstall commands can be run.
var cdDeactivationPin atomic.Int64

// cdVersionTarget is the version target the Control D API last returned for
// this device, nil before the first answer. Each config refresh upgrades the
// device towards it, so "ctrld upgrade" and "ctrld rollback" read it through
// the control server to warn before installing an older release.
var cdVersionTarget atomic.Pointer[string]

// versionTarget returns cdVersionTarget, or "" when no target is known.
func versionTarget() string {
	if vt := cdVersionTarget.Load(); vt != nil {
		return *vt
	}
	return ""
}

// Brute-force protection for the deactivation PIN endpoint on the control socket.
// After deactivationMaxFailedAttempts consecutive wrong PINs, further attempts are
// rejected for deactivationLockoutSeconds. Counter resets on a correct PIN.
const (
	deactivationMaxFailedAttempts = 5
	deactivationLockoutSeconds    = 60
)

var (
	deactivationFailedAttempts atomic.Int64
	deactivationLockedUntil    atomic.Int64
)

func init() {
	cdDeactivationPin.Store(defaultDeactivationPin)
}

// deactivationPinSet indicates if cdDeactivationPin is non-default..
func deactivationPinSet() bool {
	return cdDeactivationPin.Load() != defaultDeactivationPin
}

// fetchResolverConfig is a test seam for the ControlD resolver-config API call.
var fetchResolverConfig = controld.FetchResolverConfig

// apiPreflight is the outcome of the API preflight fetch: the resolver config, the
// error if any, and whether the service was asked to stop while it ran.
type apiPreflight struct {
	rc            *controld.ResolverConfig
	err           error
	stopRequested bool
}

// runAPIPreflight fetches the ControlD resolver config bounded by the service
// lifetime, and reports whether a stop was requested while it ran.
//
// The distinction matters because the caller does very different things with it: a stop
// exits quietly, while a failure self-uninstalls a deleted device, surfaces the error to
// a mobile app, and reports a failed start to the service manager.
//
// stopRequested must not be derived from the context once it has been cancelled.
// context.CancelFunc sets ctx.Err() unconditionally, so reading it after the cancel
// classifies *every* failure - a deleted device, an exhausted retry, a mobile caller
// with no stop channel - as an operator stop. Reading the stop channel directly is also
// independent of whether the context's watcher goroutine has been scheduled yet.
func runAPIPreflight(stopCh <-chan struct{}, cfg *ctrld.Config) apiPreflight {
	rc, err := fetchCDConfigBoundedBy(stopCh, cfg, processCDFlagsFn)
	return apiPreflight{rc: rc, err: err, stopRequested: stopRequested(stopCh)}
}

// permanentAPIRejection reports whether err is the API refusing this request in a way
// that a restart cannot change, and returns the rejection when it is.
//
// The type alone does not answer this. controld builds an *ErrorResponse for *any*
// non-200 whose body decodes, so a 502 from a load balancer and a 404 for a deleted
// device arrive as the same Go type. Treating both as permanent would let a few minutes
// of API trouble stop ctrld on every host with no service-manager retry behind it, which
// is strictly worse than the abnormal exit it replaced.
//
// So the HTTP status decides, and only a client-error status counts:
//
//   - 4xx: the API examined this request and refused it - a deleted device, a revoked
//     token, a malformed UID. The same request will be refused again.
//   - 408 and 429 are the exceptions: they are the API asking for another attempt later.
//   - 5xx, or no recorded status, says nothing about this configuration. Retry.
func permanentAPIRejection(err error) (*controld.ErrorResponse, bool) {
	var uer *controld.ErrorResponse
	if !errors.As(err, &uer) {
		return nil, false
	}
	// Maintenance is the API being away, not the API refusing this request, so
	// it stays retryable even when it arrives with a client-error status.
	if controld.IsMaintenance(err) {
		return nil, false
	}
	switch uer.StatusCode {
	case http.StatusRequestTimeout, http.StatusTooManyRequests:
		return nil, false
	}
	if uer.StatusCode < 400 || uer.StatusCode >= 500 {
		return nil, false
	}
	return uer, true
}

// apiFailureCode maps a bootstrap preflight error to its provisioning code.
// A deleted device gets its own code because it triggers self-uninstall; a
// permanent rejection with a known token reason gets its own code; other
// permanent rejections are generic; anything else counts as reachability
// trouble worth retrying.
func apiFailureCode(err error) (provisionFailureCode, bool) {
	if err == nil {
		return "", false
	}
	// Before the device check: maintenance must never reach the self-uninstall
	// path, because it says nothing about whether this device still exists.
	if controld.IsMaintenance(err) {
		return provisionCodeAPIMaintenance, true
	}
	var uer *controld.ErrorResponse
	if errors.As(err, &uer) && uer.ErrorField.Code == controld.InvalidConfigCode {
		return provisionCodeAPIDeviceInvalid, true
	}
	if rejection, ok := permanentAPIRejection(err); ok {
		if code, ok := tokenFailureCodeForReason(rejection.ErrorField.Metadata.Reason); ok {
			return code, true
		}
		return provisionCodeAPIRejected, true
	}
	return provisionCodeAPIUnreachable, true
}

// mobileAPIFailureLine is the Exit text of the mobile library for an API
// preflight error. The app reads the code to select a retry or an error
// screen. The text has no error message, because the API can echo the UID or
// the token in it.
func mobileAPIFailureLine(err error) string {
	code, ok := apiFailureCode(err)
	if !ok {
		code = provisionCodeUnclassified
	}
	status := apiHTTPStatus(err)
	// On a desktop the service manager retries all of these alike. The app
	// waits longer for a rate limit than for an API that is down.
	if code == provisionCodeAPIUnreachable {
		switch {
		case status == http.StatusTooManyRequests:
			code = provisionCodeAPIRateLimited
		case status >= http.StatusInternalServerError:
			code = provisionCodeAPIUnavailable
		}
	}
	r := &provisionResult{Stage: string(provisionStageAPI), Code: string(code), ExitCode: provisionExitCodeForCode[code]}
	if status == 0 {
		return r.failureLine()
	}
	return fmt.Sprintf("%s http_status=%d", r.failureLine(), status)
}

// apiHTTPStatus returns the HTTP status of the API answer in err, or 0 when no
// answer came. An answer whose body does not decode, such as a proxy page, still
// has a status.
func apiHTTPStatus(err error) int {
	var uer *controld.ErrorResponse
	if errors.As(err, &uer) {
		return uer.StatusCode
	}
	var statusErr *controld.HTTPStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode
	}
	return 0
}

// tokenFailureCodeForReason maps error.metadata.reason on a provisioning-token
// rejection to its failure code. An empty or unrecognized reason is not
// classified here; the caller falls back to the generic rejection code.
func tokenFailureCodeForReason(reason string) (provisionFailureCode, bool) {
	switch reason {
	case controld.ReasonTokenInvalid:
		return provisionCodeTokenInvalid, true
	case controld.ReasonTokenExpired:
		return provisionCodeTokenExpired, true
	case controld.ReasonTokenLimitReached:
		return provisionCodeTokenLimitReached, true
	case controld.ReasonTokenDisabled:
		return provisionCodeTokenDisabled, true
	default:
		return "", false
	}
}

// tokenRejectionMessage returns the human message for a TOKEN_* code: what is
// wrong with the provisioning code and one concrete next action. Empty for
// any other code, so callers know to fall back to a generic message. Never
// includes the token itself.
func tokenRejectionMessage(code provisionFailureCode) string {
	switch code {
	case provisionCodeTokenInvalid:
		return "the provisioning code is not valid; check the code and re-enter it exactly as given"
	case provisionCodeTokenExpired:
		return "the provisioning code has expired; get a new provisioning code from your administrator"
	case provisionCodeTokenLimitReached:
		return "the provisioning code reached its device limit; free up a device slot or use a different code"
	case provisionCodeTokenDisabled:
		return "the provisioning code was invalidated; download a profile from an active provisioning code"
	default:
		return ""
	}
}

// provisionTokenFailureMessage returns the result-file message for a failed
// provision-token exchange: a token-specific message when the API gave a
// known reason, the generic exchange-failure summary otherwise.
func provisionTokenFailureMessage(code provisionFailureCode, err error) string {
	if msg := tokenRejectionMessage(code); msg != "" {
		return msg
	}
	return fmt.Sprintf("provision token exchange failed: %v", err)
}

// apiRejectionSummary reports the HTTP status only. The API's raw error body
// can echo back the value the caller sent, so it stays out of the artifact.
func apiRejectionSummary(statusCode int) string {
	return fmt.Sprintf("ControlD API rejected this configuration (HTTP status %d)", statusCode)
}

// provisionSecrets lists every secret-bearing value to strip from provisioning
// artifacts, including both parts of a composite "<uid>/<clientID>" --cd
// value, which the API may echo back separately. redactSecrets drops the
// values that are too short to redact, so a client ID such as "os" leaves the
// words of the message alone.
func provisionSecrets() []string {
	uid, clientID := controld.ParseRawUID(cdUID)
	return []string{cdUID, cdOrg, uid, clientID}
}

// redactedArgs formats command-line arguments for a log line with the
// provision secrets removed. "ctrld start --cd-org <code>" carries the code
// in its arguments, and a code enrolls endpoints into the organization until
// it expires or runs out.
func redactedArgs(args []string) string {
	return redactSecrets(fmt.Sprint(args), provisionSecrets()...)
}

// interceptUpgradeCheckLine is the debug line "ctrld start" logs before its
// intercept upgrade check. It is built here, not inline, so a test can hold the
// line itself, not only redactedArgs, to never carrying a provision secret.
func interceptUpgradeCheckLine(args []string, interceptOnly, svcConfigExists bool, mode string) string {
	return fmt.Sprintf("intercept upgrade check: args=%s interceptOnly=%v svcConfigExists=%v interceptMode=%q",
		redactedArgs(args), interceptOnly, svcConfigExists, mode)
}

// uninstallInvalidCdUIDFn is a var so tests can observe the self-uninstall
// without driving the OS service manager.
var uninstallInvalidCdUIDFn = uninstallInvalidCdUID

// handleAPIPreflightFailure reports a failed resolver-config fetch. A deleted
// device self-uninstalls; it and any other permanent rejection return cleanly
// so a config problem cannot burn the service manager's restart budget (on
// Windows those restarts are what bring enforcement back after a real crash).
// Anything else exits nonzero through failProvision so the manager retries.
func handleAPIPreflightFailure(p *prog, err error, notify func()) {
	cdLogger := mainLog.Load().With().Str("mode", "cd").Logger()
	code, _ := apiFailureCode(err)
	if code == provisionCodeAPIMaintenance {
		// The caller already established there is nothing to fall back on.
		cdLogger.Error().Err(err).Msg("failed to fetch resolver config, the Control D API is in maintenance")
		failProvision(newProvisionResult(code, maintenanceNoConfigDetail, nil, provisionSecrets()...), notify)
		return
	}
	var uer *controld.ErrorResponse
	if errors.As(err, &uer) && uer.ErrorField.Code == controld.InvalidConfigCode {
		r := newProvisionResult(code, apiRejectionSummary(uer.StatusCode), nil, provisionSecrets()...)
		if werr := writeProvisionResult(r); werr != nil {
			cdLogger.Warn().Err(werr).Msg("could not persist provision result")
		}
		_ = uninstallInvalidCdUIDFn(p, cdLogger, false)
		cdLogger.Error().Err(err).Int("status", uer.StatusCode).Msg("failed to fetch resolver config, the device no longer exists")
		cdLogger.Error().Msg(r.failureLine())
		notify()
		return
	}
	if rejection, ok := permanentAPIRejection(err); ok {
		r := newProvisionResult(code, apiRejectionSummary(rejection.StatusCode), nil, provisionSecrets()...)
		if werr := writeProvisionResult(r); werr != nil {
			cdLogger.Warn().Err(werr).Msg("could not persist provision result")
		}
		cdLogger.Error().Err(err).Int("status", rejection.StatusCode).Msg("failed to fetch resolver config, the API rejected this configuration")
		cdLogger.Error().Msg(r.failureLine())
		notify()
		return
	}
	cdLogger.Error().Err(err).Msg("failed to fetch resolver config")
	failProvision(newProvisionResult(code, fmt.Sprintf("failed to fetch resolver config: %v", err), nil, provisionSecrets()...), notify)
}

// The startup (full metadata) and reload (runtime metadata) API fetches are indirected so
// their lifetime binding can be tested without reaching the network.
var (
	processCDFlagsFn        = processCDFlags
	processCDFlagsRuntimeFn = processCDFlagsRuntime
)

// fetchCDConfigBoundedBy runs fetch bounded by stopCh, so a fetch that cannot reach the
// API stops when the service is asked to stop instead of working on behalf of a service
// the OS already considers stopped. The derived context is always cancelled, which
// releases the goroutine watching stopCh.
func fetchCDConfigBoundedBy(
	stopCh <-chan struct{},
	cfg *ctrld.Config,
	fetch func(context.Context, *ctrld.Config) (*controld.ResolverConfig, error),
) (*controld.ResolverConfig, error) {
	ctx, cancel := contextFromStopCh(stopCh)
	defer cancel()
	return fetch(ctx, cfg)
}

// fetchCDConfigBoundedByLifetime is the reload path's fetch. Reload binds the same stop
// primitives as startup - it used to wire them up itself, where a dropped cancel or the
// wrong channel would have failed nothing.
func (p *prog) fetchCDConfigBoundedByLifetime(cfg *ctrld.Config) (*controld.ResolverConfig, error) {
	return fetchCDConfigBoundedBy(p.stopCh, cfg, processCDFlagsRuntimeFn)
}

// stopRequested reports whether stopCh has been closed. A nil channel - mobile passes
// none - blocks forever, so the default case is taken and it reads as "no stop".
func stopRequested(stopCh <-chan struct{}) bool {
	select {
	case <-stopCh:
		return true
	default:
		return false
	}
}

// contextFromStopCh returns a context that is cancelled when stopCh closes, so
// long-running startup work stops as soon as the service is asked to stop. The
// returned cancel func must be called to release the watcher goroutine.
func contextFromStopCh(stopCh <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	if stopCh == nil {
		return ctx, cancel
	}
	go func() {
		select {
		case <-stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// processCDFlags fetches the ControlD configuration for cdUID and applies it to cfg.
//
// ctx bounds the bootstrap-DNS retry loop below. That loop retries indefinitely by
// design (a device with no network yet must eventually come up), so it must be
// cancellable: otherwise a stop request during preflight is ignored and the process
// keeps retrying after the service reports itself stopped.
func processCDFlags(ctx context.Context, cfg *ctrld.Config) (*controld.ResolverConfig, error) {
	return processCDFlagsWithMetadata(ctx, cfg, startupMetadata, true)
}

// startupMetadata is the daemon-start metadata source, indirected so tests can
// prove that startup, and only startup, uses it.
var startupMetadata = ctrld.SystemMetadataStartup

func processCDFlagsRuntime(ctx context.Context, cfg *ctrld.Config) (*controld.ResolverConfig, error) {
	return processCDFlagsWithMetadata(ctx, cfg, ctrld.SystemMetadataRuntime, false)
}

func processCDFlagsWithMetadata(
	ctx context.Context,
	cfg *ctrld.Config,
	metadata func(context.Context) map[string]string,
	includeHostnameHints bool,
) (*controld.ResolverConfig, error) {
	logger := mainLog.Load().With().Str("mode", "cd").Logger()
	logger.Info().Msgf("fetching Controld D configuration from API: %s", cdUID)
	bo := backoff.NewBackoff("processCDFlags", logf, 30*time.Second)
	bo.LogLongerThan = 30 * time.Second

	if ctx == nil {
		ctx = context.Background()
	}
	req := &controld.ResolverConfigRequest{
		RawUID:               cdUID,
		Version:              rootCmd.Version,
		Metadata:             metadata(ctx),
		IncludeHostnameHints: includeHostnameHints,
	}
	resolverConfig, err := fetchResolverConfig(ctx, req, cdDev)
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			logger.Debug().Msg("resolver config fetch cancelled")
			return nil, ctxErr
		}
		if errUrlNetworkError(err) {
			bo.BackOff(ctx, err)
			if ctxErr := ctx.Err(); ctxErr != nil {
				logger.Debug().Msg("resolver config fetch cancelled during backoff")
				return nil, ctxErr
			}
			logger.Warn().Msg("could not fetch resolver using bootstrap DNS, retrying...")
			resolverConfig, err = fetchResolverConfig(ctx, req, cdDev)
			continue
		}
		break
	}
	if err != nil {
		if isMobile() {
			return nil, err
		}
		if controld.IsMaintenance(err) {
			// The caller reports this: only it knows whether a fallback is
			// available. Saying "could not fetch resolver config" here puts a
			// connectivity-shaped failure at the top of the bootstrap log,
			// which is how the incident behind this was first mis-triaged.
			logger.Debug().Err(err).Msg("resolver config fetch answered with maintenance")
		} else {
			logger.Warn().Err(err).Msg("could not fetch resolver config")
		}
		return nil, err
	}

	// The answer settles the PIN either way: a response without one means the
	// API says there is none, which is not the same as never having asked.
	deactivationPinKnown.Store(true)
	if resolverConfig.DeactivationPin != nil {
		logger.Debug().Msg("saving deactivation pin")
		cdDeactivationPin.Store(*resolverConfig.DeactivationPin)
	} else {
		cdDeactivationPin.Store(defaultDeactivationPin)
	}
	vt := resolverConfig.Ctrld.VersionTarget
	cdVersionTarget.Store(&vt)

	logger.Info().Msg("generating ctrld config from Control-D configuration")

	*cfg = ctrld.Config{}
	// Fetch config, unmarshal to cfg.
	if resolverConfig.Ctrld.CustomConfig != "" {
		logger.Info().Msg("using defined custom config of Control-D resolver")
		var cfgErr error
		if cfgErr = validateCdRemoteConfig(resolverConfig, cfg); cfgErr == nil {
			setListenerDefaultValue(cfg)
			setNetworkDefaultValue(cfg)
			if cfgErr = validateConfig(cfg); cfgErr == nil {
				return resolverConfig, nil
			}
		}
		// cfgErr, not err: err is the resolver-config fetch error from above, which is
		// nil on every path that reaches here, so logging it said nothing about why the
		// custom config was rejected.
		mainLog.Load().Warn().Err(cfgErr).Msg("disregarding invalid custom config")
		// The generated config below sets only some sections, so the others
		// would keep the values of the rejected config.
		*cfg = ctrld.Config{}
	}

	bootstrapIP := func(endpoint string) string {
		u, err := url.Parse(endpoint)
		if err != nil {
			logger.Warn().Err(err).Msgf("no bootstrap IP for invalid endpoint: %s", endpoint)
			return ""
		}
		switch {
		case dns.IsSubDomain(ctrld.FreeDnsDomain, u.Host):
			return ctrld.FreeDNSBoostrapIP
		case dns.IsSubDomain(ctrld.PremiumDnsDomain, u.Host):
			return ctrld.PremiumDNSBoostrapIP
		}
		return ""
	}

	cfg.Upstream = make(map[string]*ctrld.UpstreamConfig)
	cfg.Upstream["0"] = &ctrld.UpstreamConfig{
		BootstrapIP: bootstrapIP(resolverConfig.DOH),
		Endpoint:    resolverConfig.DOH,
		Type:        cdUpstreamProto,
		Timeout:     5000,
	}
	rules := make([]ctrld.Rule, 0, len(resolverConfig.Exclude))
	for _, domain := range resolverConfig.Exclude {
		rules = append(rules, ctrld.Rule{domain: []string{}})
	}
	cfg.Listener = make(map[string]*ctrld.ListenerConfig)
	lc := &ctrld.ListenerConfig{
		Policy: &ctrld.ListenerPolicyConfig{
			Name:  "My Policy",
			Rules: rules,
		},
	}
	cfg.Listener["0"] = lc

	// Organization Internal Domains. Applied after the Magic Folder excludes
	// above, so an excluded domain keeps its exclusion, and before the
	// platform AD auto-detection in addExtraSplitDnsRule, which skips any
	// domain that already has a rule.
	if summary := applyInternalDomains(cfg, resolverConfig.SplitDNS); !summary.empty() {
		logInternalDomainsSummary(logger, summary)
	}

	// Set default value.
	setListenerDefaultValue(cfg)
	setNetworkDefaultValue(cfg)

	return resolverConfig, nil
}

// logInternalDomainsSummary reports what the Internal Domains list produced,
// as counts only. Domain names and resolver addresses are private to the
// organization and stay at debug level.
func logInternalDomainsSummary(logger zerolog.Logger, summary internalDomainsSummary) {
	event := logger.Info()
	if summary.skipped > 0 || summary.preempted > 0 {
		event = logger.Warn()
	}
	event.Int("domains", summary.domains).
		Int("os_resolver", summary.osMode).
		Int("explicit_resolver", summary.explicit).
		Int("explicit_resolver_only", summary.only).
		Int("resolvers", summary.resolvers).
		Int("skipped", summary.skipped).
		Int("preempted", summary.preempted).
		Msg("applied organization Internal Domains")
}

// setListenerDefaultValue sets the default value for cfg.Listener if none existed.
func setListenerDefaultValue(cfg *ctrld.Config) {
	if len(cfg.Listener) == 0 {
		cfg.Listener = map[string]*ctrld.ListenerConfig{
			"0": {IP: "", Port: 0},
		}
	}
}

// setListenerDefaultValue sets the default value for cfg.Listener if none existed.
func setNetworkDefaultValue(cfg *ctrld.Config) {
	if len(cfg.Network) == 0 {
		cfg.Network = map[string]*ctrld.NetworkConfig{
			"0": {
				Name:  "Network 0",
				Cidrs: []string{"0.0.0.0/0"},
			},
		}
	}
}

// validateCdRemoteConfig validates the custom config from ControlD if defined.
// This only validate the config syntax. To validate the config rules, calling
// validateConfig with the cfg after calling this function.
func validateCdRemoteConfig(rc *controld.ResolverConfig, cfg *ctrld.Config) error {
	if rc.Ctrld.CustomConfig == "" {
		return nil
	}
	if err := readBase64Config(rc.Ctrld.CustomConfig); err != nil {
		return err
	}
	return v.Unmarshal(&cfg)
}

func processListenFlag() {
	if listenAddress == "" {
		return
	}
	host, portStr, err := net.SplitHostPort(listenAddress)
	if err != nil {
		mainLog.Load().Fatal().Msgf("invalid listener address: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		mainLog.Load().Fatal().Msgf("invalid port number: %v", err)
	}
	lc := &ctrld.ListenerConfig{
		IP:   host,
		Port: port,
	}
	v.Set("listener", map[string]*ctrld.ListenerConfig{
		"0": lc,
	})
}

// configLogValues are the log values of the last configuration source,
// before processLogAndCacheFlags puts the flag values over them.
type configLogValues struct {
	logPath, logLevel string
}

var lastConfigLogValues atomic.Pointer[configLogValues]

// processLogAndCacheFlags processes log and cache related flags
func processLogAndCacheFlags(v *viper.Viper, cfg *ctrld.Config) {
	lastConfigLogValues.Store(&configLogValues{logPath: cfg.Service.LogPath, logLevel: cfg.Service.LogLevel})
	if logPath != "" {
		cfg.Service.LogPath = logPath
	}
	// A log_level in the config wins over --log-level, so the custom config of
	// a Control D Endpoint can still turn debug logging on or off.
	if cfg.Service.LogLevel == "" && logLevelFlag != "" {
		cfg.Service.LogLevel = logLevelFlag
	}
	if logPath != "" && cfg.Service.LogLevel == "" {
		cfg.Service.LogLevel = "debug"
	}

	if cacheSize != 0 {
		cfg.Service.CacheEnable = true
		cfg.Service.CacheSize = cacheSize
	}
	v.Set("service", cfg.Service)
}

// errInterfaceNotFound reports that the named interface does not exist on the
// host. Callers use errors.Is to tell this apart from a lookup that failed for
// another reason, because an interface that is simply gone (an unplugged
// adapter, a torn down tether) is an expected outcome rather than a failure.
var errInterfaceNotFound = errors.New("interface not found")

// foreachInterface enumerates the host network interfaces. It is a variable so
// tests can make enumeration fail without depending on the host.
var foreachInterface = netmon.ForeachInterface

func netInterface(ifaceName string) (*net.Interface, error) {
	if ifaceName == autoIface {
		ifaceName = defaultIfaceName()
	}
	var iface *net.Interface
	err := foreachInterface(func(i netmon.Interface, prefixes []netip.Prefix) {
		if i.Name == ifaceName {
			iface = i.Interface
		}
	})
	if err != nil {
		// Enumeration itself failed, so the interface cannot be reported as
		// missing: nothing was positively established about it.
		return nil, err
	}
	if iface == nil {
		return nil, errInterfaceNotFound
	}
	if _, err := patchNetIfaceName(iface); err != nil {
		return nil, err
	}
	return iface, nil
}

func defaultIfaceName() string {
	if ifaceName := router.DefaultInterfaceName(); ifaceName != "" {
		return ifaceName
	}
	dri, err := netmon.DefaultRouteInterface()
	if err != nil {
		// On WSL 1, the route table does not have any default route. But the fact that
		// it only uses /etc/resolv.conf for setup DNS, so we can use "lo" here.
		if oi := osinfo.New(); strings.Contains(oi.String(), "Microsoft") {
			return "lo"
		}
		// On linux, it could be either resolvconf or systemd which is managing DNS settings,
		// so the interface name does not matter if there's no default route interface.
		if runtime.GOOS == "linux" {
			return "lo"
		}
		mainLog.Load().Debug().Err(err).Msg("no default route interface found")
		return ""
	}
	return dri
}

// selfCheckStatus performs the end-to-end DNS test by sending query to ctrld listener.
// It returns a boolean to indicate whether the check is succeeded, the actual status
// of ctrld service, and an additional error if any.
//
// We perform two tests:
//
// - Internal testing, ensuring query could be sent from client -> ctrld.
// - External testing, ensuring query could be sent from ctrld -> upstream.
//
// Self-check is considered success only if both tests are ok.
func selfCheckStatus(ctx context.Context, s service.Service, sockDir string) (bool, service.Status, error) {
	status, err := s.Status()
	if err != nil {
		mainLog.Load().Warn().Err(err).Msg("could not get service status")
		return false, service.StatusUnknown, err
	}
	// If ctrld is not running, do nothing, just return the status as-is.
	if status != service.StatusRunning {
		return false, status, nil
	}
	// Skip self checks if set.
	if skipSelfChecks {
		return true, status, nil
	}

	mainLog.Load().Debug().Msg("waiting for ctrld listener to be ready")
	cc := newSocketControlClient(ctx, s, sockDir)
	if cc == nil {
		return false, status, errors.New("could not connect to control server")
	}

	v = viper.NewWithOptions(viper.KeyDelimiter("::"))
	if configPath != "" {
		v.SetConfigFile(configPath)
	} else {
		v.SetConfigFile(defaultConfigFile)
	}
	if err := v.ReadInConfig(); err != nil {
		mainLog.Load().Error().Err(err).Msgf("failed to re-read configuration file: %s", v.ConfigFileUsed())
		return false, status, err
	}

	cfg = ctrld.Config{}
	if err := v.Unmarshal(&cfg); err != nil {
		mainLog.Load().Error().Err(err).Msg("failed to update new config")
		return false, status, err
	}

	externalDomain := selfCheckExternalDomain(&cfg)
	if externalDomain == "" {
		// Nothing to do, return the status as-is.
		return true, status, nil
	}

	mainLog.Load().Debug().Msg("ctrld listener is ready")

	lc := cfg.FirstListener()
	if lc == nil {
		return false, status, errors.New("no listener key in the config is a number")
	}
	addr := net.JoinHostPort(lc.IP, strconv.Itoa(lc.Port))

	mainLog.Load().Debug().Msgf("performing listener test, sending queries to %s", addr)

	if err := selfCheckResolveDomain(context.TODO(), addr, "internal", selfCheckInternalTestDomain); err != nil {
		return false, status, err
	}
	if err := selfCheckResolveDomain(context.TODO(), addr, "external", externalDomain); err != nil {
		return false, status, err
	}
	return true, status, nil
}

// selfCheckExternalDomain returns the domain that the self-check resolves
// through the first upstream, or "" if there is nothing to check.
func selfCheckExternalDomain(cfg *ctrld.Config) string {
	uc := cfg.FirstUpstream()
	if uc == nil {
		return ""
	}
	return uc.VerifyDomain()
}

// selfCheckResolveDomain performs DNS test query against ctrld listener.
func selfCheckResolveDomain(ctx context.Context, addr, scope string, domain string) error {
	bo := backoff.NewBackoff("self-check", logf, 10*time.Second)
	bo.LogLongerThan = 500 * time.Millisecond
	maxAttempts := 10
	c := new(dns.Client)

	var (
		lastAnswer *dns.Msg
		lastErr    error
	)

	oi := osinfo.New()
	for i := 0; i < maxAttempts; i++ {
		if domain == "" {
			return errors.New("empty test domain")
		}
		m := new(dns.Msg)
		m.SetQuestion(domain+".", dns.TypeA)
		m.RecursionDesired = true
		r, _, exErr := exchangeContextWithTimeout(c, 5*time.Second, m, addr)
		if r != nil && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 {
			mainLog.Load().Debug().Msgf("%s self-check against %q succeeded", scope, domain)
			return nil
		}
		// Return early if this is a connection refused.
		if errConnectionRefused(exErr) {
			return exErr
		}
		// Return early if this is MacOS 15.0 and error is timeout error.
		var e net.Error
		if oi.Name == "darwin" && oi.Version == "15.0" && errors.As(exErr, &e) && e.Timeout() {
			mainLog.Load().Warn().Msg("MacOS 15.0 Sequoia has a bug with the firewall which may prevent ctrld from starting. Disable the MacOS firewall and try again")
			return exErr
		}
		lastAnswer = r
		lastErr = exErr
		bo.BackOff(ctx, fmt.Errorf("ExchangeContext: %w", exErr))
	}
	mainLog.Load().Debug().Msgf("self-check against %q failed", domain)
	// Ping all upstreams to provide better error message to users.
	logUpstreamPingFailures(cfg.Upstream)
	marker := strings.Repeat("=", 32)
	mainLog.Load().Debug().Msg(marker)
	mainLog.Load().Debug().Msgf("listener address       : %s", addr)
	mainLog.Load().Debug().Msgf("last error             : %v", lastErr)
	if lastAnswer != nil {
		mainLog.Load().Debug().Msgf("last answer from ctrld :")
		mainLog.Load().Debug().Msg(marker)
		for _, s := range strings.Split(lastAnswer.String(), "\n") {
			mainLog.Load().Debug().Msgf("%s", s)
		}
	}
	return errSelfCheckNoAnswer
}

// upstreamPingFn is a var so tests can drive the self-check report without a
// network probe.
var upstreamPingFn = (*ctrld.UpstreamConfig).ErrorPing

// logUpstreamPingFailures names the upstreams that do not answer after a
// failed self-check, so the user learns which one is unreachable. The config
// key and the endpoint are operator text that can hold a token, so both stay
// at debug and the retained line names the upstream by its bounded name.
func logUpstreamPingFailures(upstreams map[string]*ctrld.UpstreamConfig) {
	for name, uc := range upstreams {
		err := upstreamPingFn(uc)
		if err == nil {
			continue
		}
		logUpstreamProbeFailure(upstreamPrefix+name, uc, err, mainLog.Load().Error, "failed to connect to the upstream")
	}
}

// unixServiceHomeDir is where a ctrld service with root rights keeps its
// files on macOS, Linux, and the BSDs.
const unixServiceHomeDir = "/etc/controld"

// serviceHomeDir returns the directory where a ctrld service with root or
// administrator rights keeps its files. It has no fallback to the home
// directory of the current user. A caller without root that only reads can
// thus look where the service wrote.
func serviceHomeDir() (string, error) {
	dir, err := router.HomeDir()
	if err != nil {
		return "", err
	}
	if dir != "" {
		return dir, nil
	}
	// viper will expand for us.
	if runtime.GOOS == "windows" {
		// If we're on windows, use the install path for this.
		exePath, err := os.Executable()
		if err != nil {
			return "", err
		}

		return filepath.Dir(exePath), nil
	}
	// Mobile platform should provide a rw dir path for this.
	if isMobile() {
		return homedir, nil
	}
	return unixServiceHomeDir, nil
}

// userHomeDir is serviceHomeDir with a fallback: when the current user
// cannot write to the unix service home, it returns the home directory of
// that user instead.
func userHomeDir() (string, error) {
	dir, err := serviceHomeDir()
	if err != nil || dir != unixServiceHomeDir {
		return dir, err
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		return os.UserHomeDir() // fallback to user home directory
	}
	if ok, _ := dirWritable(dir); !ok {
		return os.UserHomeDir()
	}
	return dir, nil
}

// socketDir returns directory that ctrld will create socket file for running controlServer.
func socketDir() (string, error) {
	switch {
	case runtime.GOOS == "windows", isMobile():
		return userHomeDir()
	}
	dir := "/var/run"
	if ok, _ := dirWritable(dir); !ok {
		return userHomeDir()
	}
	return dir, nil
}

// tryReadingConfig is like tryReadingConfigWithNotice, with notice set to false.
func tryReadingConfig(writeDefaultConfig bool) {
	tryReadingConfigWithNotice(writeDefaultConfig, false)
}

// tryReadingConfigWithNotice tries reading in config files, either specified by user or from default
// locations. If notice is true, emitting a notice message to user which config file was read.
func tryReadingConfigWithNotice(writeDefaultConfig, notice bool) {
	// --config is specified.
	if configPath != "" {
		v.SetConfigFile(configPath)
		readConfigFile(false, notice)
		return
	}
	// no config start or base64 config mode.
	if !writeDefaultConfig {
		return
	}
	readConfigWithNotice(writeDefaultConfig, notice)
}

// readConfig calls readConfigWithNotice with notice set to false.
func readConfig(writeDefaultConfig bool) {
	readConfigWithNotice(writeDefaultConfig, false)
}

// readConfigWithNotice calls readConfigFile with config file set to ctrld.toml
// or config.toml for compatible with earlier versions of ctrld.
func readConfigWithNotice(writeDefaultConfig, notice bool) {
	configs := []struct {
		name    string
		written bool
	}{
		// For compatibility, we check for config.toml first, but only read it if exists.
		{"config", false},
		{"ctrld", writeDefaultConfig},
	}

	dir, err := userHomeDir()
	if err != nil {
		mainLog.Load().Fatal().Msgf("failed to get user home dir: %v", err)
	}
	for _, config := range configs {
		ctrld.SetConfigNameWithPath(v, config.name, dir)
		v.SetConfigFile(configPath)
		// A failure recorded on mobile ends the search. The next name would
		// find no file and write a default config in place of the bad file.
		if readConfigFile(config.written, notice) || pendingProvisionFailure.Load() != nil {
			break
		}
	}
}

func uninstall(p *prog, s service.Service) {
	if _, err := s.Status(); err != nil && errors.Is(err, service.ErrNotInstalled) {
		mainLog.Load().Error().Msg(err.Error())
		return
	}
	tasks := []task{
		{s.Stop, false, "Stop"},
		{s.Uninstall, true, "Uninstall"},
	}
	initInteractiveLogging()
	if doTasks(tasks) {
		if err := p.router.ConfigureService(svcConfig); err != nil {
			mainLog.Load().Fatal().Err(err).Msg("could not configure service")
		}
		if err := p.router.Uninstall(svcConfig); err != nil {
			mainLog.Load().Warn().Err(err).Msg("post uninstallation failed, please check system/service log for details error")
			return
		}
		// restore static DNS settings or DHCP
		p.resetDNS(false, true)
		restoreSavedStaticDNS(p.runningIface, true)
		removeCtrldGroup()

		if router.Name() != "" {
			mainLog.Load().Debug().Msg("Router cleanup")
		}
		// Stop already did router.Cleanup and report any error if happens,
		// ignoring error here to prevent false positive.
		_ = p.router.Cleanup()
		mainLog.Load().Notice().Msg("Service uninstalled")
		return
	}
}

// restoreDeviceDNSOnStop gives the device back its static DNS settings or
// DHCP when the run stops.
func (p *prog) restoreDeviceDNSOnStop() {
	if !p.ownsDeviceDNS() {
		return
	}
	resetDNSFn(p, false, true)
	restoreSavedStaticDNS("", false)
}

var restoreSavedStaticDNSInterfacesFn = withEachPhysicalInterfaces
var restoreSavedStaticDNSRestoreFn = restoreDNS

// restoreSavedStaticDNS restores DNS from saved static config files on physical interfaces.
func restoreSavedStaticDNS(excludeIfaceName string, removeSaved bool) {
	restoreSavedStaticDNSInterfacesFn(excludeIfaceName, "restore static DNS", func(i *net.Interface) error {
		if !interceptTargetAllowsStaticRestore(i.Name) {
			mainLog.Load().Debug().Msgf("Saved static DNS restore skipped on interface %s: intercept target cleanup is pending or ownership is unreadable", i.Name)
			return nil
		}
		file := savedStaticDnsSettingsFilePath(i)
		if _, err := os.Stat(file); err == nil {
			if err := restoreSavedStaticDNSRestoreFn(i); err != nil {
				mainLog.Load().Error().Err(err).Msgf("Could not restore static DNS on interface %s", i.Name)
			} else {
				mainLog.Load().Debug().Msgf("Restored static DNS on interface %s successfully", i.Name)
				if removeSaved {
					if err := os.Remove(file); err != nil {
						mainLog.Load().Debug().Err(err).Msgf("Could not remove saved static DNS file for interface %s", i.Name)
					}
				}
			}
		}
		return nil
	})
}

func validateConfig(cfg *ctrld.Config) error {
	if err := ctrld.ValidateConfig(validator.New(), cfg); err != nil {
		var ve validator.ValidationErrors
		if errors.As(err, &ve) {
			for _, fe := range ve {
				mainLog.Load().Error().Msgf("invalid config: %s: %s", fe.Namespace(), fieldErrorMsg(fe))
			}
		}
		return err
	}
	return nil
}

// NOTE: Add more case here once new validation tag is used in ctrld.Config struct.
func fieldErrorMsg(fe validator.FieldError) string {
	switch fe.Tag() {
	case "oneof":
		return fmt.Sprintf("must be one of: %q", fe.Param())
	case "min":
		if fe.Kind() == reflect.Map || fe.Kind() == reflect.Slice {
			return fmt.Sprintf("must define at least %s element", fe.Param())
		}
		return fmt.Sprintf("minimum value: %q", fe.Param())
	case "max":
		if fe.Kind() == reflect.Map || fe.Kind() == reflect.Slice {
			return fmt.Sprintf("exceeded maximum number of elements: %s", fe.Param())
		}
		return fmt.Sprintf("maximum value: %q", fe.Param())
	case "len":
		if fe.Kind() == reflect.Slice {
			return fmt.Sprintf("must have at least %s element", fe.Param())
		}
		return fmt.Sprintf("minimum len: %q", fe.Param())
	case "gte":
		return fmt.Sprintf("must be greater than or equal to: %s", fe.Param())
	case "lte":
		return fmt.Sprintf("must be less than or equal to: %s", fe.Param())
	case "cidr":
		return fmt.Sprintf("invalid value: %s", fe.Value())
	case "required_unless", "required":
		return "value is required"
	case "dnsrcode":
		return fmt.Sprintf("invalid DNS rcode value: %s", fe.Value())
	case "ipstack":
		ipStacks := []string{ctrld.IpStackV4, ctrld.IpStackV6, ctrld.IpStackSplit, ctrld.IpStackBoth}
		return fmt.Sprintf("must be one of: %q", strings.Join(ipStacks, " "))
	case "listenerkey":
		return fmt.Sprintf("listener key must be %s: %q", ctrld.ListenerKeyRule, fe.Value())
	case "iporempty":
		return fmt.Sprintf("invalid IP format: %s", fe.Value())
	case "leasefile":
		return fmt.Sprintf("must be a file, not a directory, on a path ctrld can access: %s", fe.Value())
	case "http_url":
		return fmt.Sprintf("invalid http/https url: %s", fe.Value())
	}
	return ""
}

func isLoopback(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

func shouldAllocateLoopbackIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() == nil {
		return false
	}
	return ip.IsLoopback() && ip.String() != "127.0.0.1"
}

type listenerConfigCheck struct {
	IP   bool
	Port bool
	// avoidPort53 means the port was not set in the config and the router's
	// dnsmasq owns port 53, so the probe must not pick port 53.
	avoidPort53 bool
}

// listenerRouterName returns the router platform for listener selection. A
// variable so tests can act as a router.
var listenerRouterName = router.Name

// routerDnsmasqOwnsPort53 reports whether dnsmasq on the router always owns
// port 53 and forwards to ctrld.
//
// On Merlin, a dnsmasq restart while ctrld starts (the diskmon handler in
// ctrld.startup, another add-on, or the firmware) frees port 53 for a moment.
// If ctrld binds it then, the restarted dnsmasq cannot, and the LAN loses DNS
// and DHCP.
func routerDnsmasqOwnsPort53() bool {
	return listenerRouterName() == merlin.Name
}

// Bind functions used by the listener probe. Variables so tests can decide
// which addresses are free.
var (
	listenerListenPacket = net.ListenPacket
	listenerListen       = net.Listen
)

// mobileListenerPort returns hardcoded port for mobile platforms. Tests
// replace it, because a host can hold port 53.
var mobileListenerPort = func() int {
	if isAndroid() {
		return 5354
	}
	return 53
}

// mobileListenerIp returns hardcoded listener ip for mobile platforms
func mobileListenerIp() string {
	if isAndroid() {
		return "0.0.0.0"
	}
	return "127.0.0.1"
}

// updateListenerConfig updates the config for listeners if not defined,
// or defined but invalid to be used, e.g: using loopback address other
// than 127.0.0.1 with systemd-resolved.
func updateListenerConfig(cfg *ctrld.Config, notifyToLogServerFunc func()) bool {
	updated, _ := tryUpdateListenerConfig(cfg, nil, notifyToLogServerFunc, true)
	if addExtraSplitDnsRule(cfg) {
		updated = true
	}
	return updated
}

// tryUpdateListenerConfigIntercept handles listener binding for dns-intercept mode on macOS.
// In intercept mode, pf redirects all outbound port-53 traffic to ctrld's listener,
// so ctrld can safely listen on a non-standard port if port 53 is unavailable
// (e.g., mDNSResponder holds *:53).
//
// Flow:
//  1. If config has explicit (non-default) IP:port → use exactly that, no fallback
//  2. Otherwise → try 127.0.0.1:53, then 127.0.0.1:5354, then fatal
func tryUpdateListenerConfigIntercept(cfg *ctrld.Config, notifyFunc func(), fatal bool) (updated, ok bool) {
	ok = true
	lc := cfg.FirstListener()
	if lc == nil {
		return false, true
	}

	hasExplicitConfig := isExplicitInterceptListener(lc.IP, lc.Port)
	if !hasExplicitConfig {
		// Set defaults for intercept mode
		if lc.IP == "" || lc.IP == "0.0.0.0" {
			lc.IP = "127.0.0.1"
			updated = true
		}
		if lc.Port == 0 {
			lc.Port = 53
			updated = true
		}
	}

	// bindAttempts feeds the provisioning result detail. newProvisionResult
	// caps it, so it grows freely here.
	var bindAttempts []provisionBindAttempt
	recordBindAttempt := func(addr, proto string, err error) {
		if err != nil {
			bindAttempts = append(bindAttempts, provisionBindAttempt{Addr: addr, Proto: proto, OSError: err.Error()})
		}
	}

	tryListen := func(ip string, port int) bool {
		addr := net.JoinHostPort(ip, strconv.Itoa(port))
		udpLn, udpErr := net.ListenPacket("udp", addr)
		if udpLn != nil {
			udpLn.Close()
		}
		recordBindAttempt(addr, "udp", udpErr)
		tcpLn, tcpErr := net.Listen("tcp", addr)
		if tcpLn != nil {
			tcpLn.Close()
		}
		recordBindAttempt(addr, "tcp", tcpErr)
		return udpErr == nil && tcpErr == nil
	}

	addr := net.JoinHostPort(lc.IP, strconv.Itoa(lc.Port))
	if tryListen(lc.IP, lc.Port) {
		mainLog.Load().Debug().Msgf("DNS intercept: listener available at %s", addr)
		return updated, true
	}

	mainLog.Load().Info().Msgf("DNS intercept: cannot bind %s", addr)

	if hasExplicitConfig {
		// User specified explicit address — don't guess, just fail
		if fatal {
			msg := fmt.Sprintf("DNS intercept: cannot listen on configured address %s", addr)
			mainLog.Load().Error().Msg(msg)
			failProvision(newProvisionResult(provisionCodeListenerAddrUnavail, msg, bindAttempts, provisionSecrets()...), notifyFunc)
			return updated, false
		}
		return updated, false
	}

	// Fallback: try port 5354 (mDNSResponder likely holds *:53)
	if tryListen("127.0.0.1", 5354) {
		mainLog.Load().Info().Msg("DNS intercept: port 53 unavailable (likely mDNSResponder), using 127.0.0.1:5354")
		lc.IP = "127.0.0.1"
		lc.Port = 5354
		return true, true
	}

	if fatal {
		const msg = "DNS intercept: cannot bind 127.0.0.1:53 or 127.0.0.1:5354"
		mainLog.Load().Error().Msg(msg)
		failProvision(newProvisionResult(provisionCodeListenerBindFailed, msg, bindAttempts, provisionSecrets()...), notifyFunc)
		return updated, false
	}
	return updated, false
}

func isExplicitInterceptListener(ip string, port int) bool {
	if ip == "" || ip == "0.0.0.0" || port == 0 {
		return false
	}
	// 127.0.0.1:53 is the default macOS DNS-intercept listener. It can appear
	// in generated/custom Control D configs, but it should still be allowed to
	// fall back to 127.0.0.1:5354 when mDNSResponder already owns port 53.
	return !(ip == "127.0.0.1" && port == 53)
}

// listenerInterceptMode resolves the mode that selects the listener binding
// strategy, with the same precedence as setDNS. An explicit "off" is final
// here: a fallback to the config value would select the intercept strategy from
// a stale persisted mode on the first start after a revert to standard mode.
// With neither set, the platform default applies, so a macOS start that
// intercepts by default also binds the way intercept mode needs.
func listenerInterceptMode(cfg *ctrld.Config) string {
	mode, _ := resolveInterceptMode(interceptMode, cfg)
	return mode
}

// unusableListenerConfig returns why the listener code cannot use the
// listeners of cfg, or nil. validateConfig rejects the same config, but a
// start runs it only after the listeners are set up.
func unusableListenerConfig(cfg *ctrld.Config) error {
	if len(cfg.Listener) == 0 {
		return errors.New("no listener is configured")
	}
	for _, key := range slices.Sorted(maps.Keys(cfg.Listener)) {
		if !ctrld.IsListenerKey(key) {
			return fmt.Errorf("listener key %q must be %s", key, ctrld.ListenerKeyRule)
		}
		if cfg.Listener[key] == nil {
			return fmt.Errorf("listener.%s has no settings", key)
		}
	}
	return nil
}

// tryUpdateListenerConfig tries updating listener config with a working one.
// If fatal is true, and there's listen address conflicted, the function do
// fatal error. A listener config that it cannot use fails the start for any
// value of fatal.
func tryUpdateListenerConfig(cfg *ctrld.Config, infoLogger *zerolog.Logger, notifyFunc func(), fatal bool) (updated, ok bool) {
	if err := unusableListenerConfig(cfg); err != nil {
		failRunUnclassified(mainLog.Load().Error(), fmt.Sprintf("invalid listener config: %v", err), notifyFunc)
		return false, false
	}
	// In intercept mode (macOS), pf redirects all port-53 traffic to ctrld's listener,
	// so ctrld can safely listen on a non-standard port. Use a simple two-attempt flow:
	// 1. If config has explicit non-default IP:port, use exactly that
	// 2. Otherwise: try 127.0.0.1:53, then 127.0.0.1:5354, then fatal
	// This bypasses the full cd-mode listener probing loop entirely.
	// dnsIntercept bool is derived later in prog.run(), but we need to know
	// the intercept mode here to select the right listener probing strategy.
	im := listenerInterceptMode(cfg)
	if (im == "dns" || im == "hard") && runtime.GOOS == "darwin" {
		return tryUpdateListenerConfigIntercept(cfg, notifyFunc, fatal)
	}

	ok = true
	lcc := make(map[string]*listenerConfigCheck)
	cdMode := cdUID != ""
	nextdnsMode := nextdns != ""
	// For Windows server with local Dns server running, we can only try on random local IP.
	hasLocalDnsServer := hasLocalDnsServerRunning()
	notRouter := listenerRouterName() == ""
	avoidPort53 := routerDnsmasqOwnsPort53()
	isDesktop := ctrld.IsDesktopPlatform()
	for n, listener := range cfg.Listener {
		lcc[n] = &listenerConfigCheck{}
		if listener.IP == "" {
			listener.IP = "0.0.0.0"
			// Windows Server lies to us that we could listen on 0.0.0.0:53
			// even there's a process already done that, stick to local IP only.
			//
			// For desktop clients, also stick the listener to the local IP only.
			// Listening on 0.0.0.0 would expose it to the entire local network, potentially
			// creating security vulnerabilities (such as DNS amplification or abusing).
			if hasLocalDnsServer || isDesktop {
				listener.IP = "127.0.0.1"
			}
			lcc[n].IP = true
		}
		if listener.Port == 0 {
			listener.Port = 53
			if avoidPort53 {
				listener.Port = 5354
				lcc[n].avoidPort53 = true
			}
			lcc[n].Port = true
		}
		// In cd mode, we always try to pick an ip:port pair to work.
		// Same if nextdns resolver is used.
		//
		// Except on Windows Server with local Dns running,
		// we could only listen on random local IP port 53.
		if cdMode || nextdnsMode {
			lcc[n].IP = true
			lcc[n].Port = true
			if hasLocalDnsServer {
				lcc[n].Port = false
			}
		}
		updated = updated || lcc[n].IP || lcc[n].Port
	}

	il := mainLog.Load()
	if infoLogger != nil {
		il = infoLogger
	}
	if isMobile() {
		// On Mobile, only use first listener, ignore others.
		firstLn := cfg.FirstListener()
		for k := range cfg.Listener {
			if cfg.Listener[k] != firstLn {
				delete(cfg.Listener, k)
			}
		}
		if cdMode {
			firstLn.IP = mobileListenerIp()
			firstLn.Port = mobileListenerPort()
			// The address is fixed, so a failed bind must not try another
			// one. It fails with the listener code.
			for k := range lcc {
				lcc[k] = &listenerConfigCheck{}
			}
			updated = true
		}
	}
	var closers []io.Closer
	defer func() {
		for _, closer := range closers {
			_ = closer.Close()
		}
	}()
	// bindAttempts feeds the provisioning result detail. newProvisionResult
	// caps it, so it grows freely here.
	var bindAttempts []provisionBindAttempt
	recordBindAttempt := func(addr, proto string, err error) {
		if err != nil {
			bindAttempts = append(bindAttempts, provisionBindAttempt{Addr: addr, Proto: proto, OSError: err.Error()})
		}
	}

	// tryListen attempts to listen on given udp and tcp address.
	// Created listeners will be kept in listeners slice above, and close
	// before function finished.
	tryListen := func(addr string) error {
		udpLn, udpErr := listenerListenPacket("udp", addr)
		if udpLn != nil {
			closers = append(closers, udpLn)
		}
		recordBindAttempt(addr, "udp", udpErr)
		tcpLn, tcpErr := listenerListen("tcp", addr)
		if tcpLn != nil {
			closers = append(closers, tcpLn)
		}
		recordBindAttempt(addr, "tcp", tcpErr)
		return errors.Join(udpErr, tcpErr)
	}

	listenerMsg := func(listenerNum int, format string, v ...any) string {
		return fmt.Sprintf("listener.%d %s", listenerNum, fmt.Sprintf(format, v...))
	}
	logMsg := func(e *zerolog.Event, listenerNum int, format string, v ...any) {
		e.MsgFunc(func() string {
			return listenerMsg(listenerNum, format, v...)
		})
	}

	listeners := make([]int, 0, len(cfg.Listener))
	for k := range cfg.Listener {
		n, err := strconv.Atoi(k)
		if err != nil {
			continue
		}
		listeners = append(listeners, n)
	}
	sort.Ints(listeners)

	for _, n := range listeners {
		listener := cfg.Listener[strconv.Itoa(n)]
		check := lcc[strconv.Itoa(n)]
		oldIP := listener.IP
		oldPort := listener.Port
		isZeroIP := listener.IP == "0.0.0.0" || listener.IP == "::"

		// Check if we could listen on the current IP + Port, if not, try following thing, pick first one success:
		//    - Try 127.0.0.1:53
		//    - Pick a random port until success.
		localhostIP := func(ipStr string) string {
			if ip := net.ParseIP(ipStr); ip != nil && ip.To4() == nil {
				return "::1"
			}
			return "127.0.0.1"
		}

		// On firewalla, we don't need to check localhost, because the lo interface is excluded in dnsmasq
		// config, so we can always listen on localhost port 53, but no traffic could be routed there.
		tryLocalhost := !isLoopback(listener.IP) && router.CanListenLocalhost()
		tryAllPort53 := true
		tryOldIPPort5354 := true
		tryPort5354 := true
		if hasLocalDnsServer {
			tryAllPort53 = false
			tryOldIPPort5354 = false
			tryPort5354 = false
		}
		// if not running on a router, we should not try to listen on any port other than 53
		// if we do, this will break the dns resolution for the system.
		if notRouter {
			tryOldIPPort5354 = false
			tryPort5354 = false
		}
		// Both fallbacks set port 53.
		if check.avoidPort53 {
			tryAllPort53 = false
			tryLocalhost = false
		}
		attempts := 0
		maxAttempts := 10
		for {
			if attempts == maxAttempts {
				logMsg(mainLog.Load().Error(), n, "could not find available listen ip and port")
				msg := listenerMsg(n, "could not find available listen ip and port")
				failProvision(newProvisionResult(provisionCodeListenerBindFailed, msg, bindAttempts, provisionSecrets()...), notifyFunc)
				return updated, false
			}
			addr := net.JoinHostPort(listener.IP, strconv.Itoa(listener.Port))
			err := tryListen(addr)
			if err == nil {
				break
			}

			logMsg(il.Info(), n, "error listening on address: %s, error: %v", addr, err)

			if !check.IP && !check.Port {
				if fatal {
					logMsg(mainLog.Load().Error(), n, "failed to listen: %v", err)
					msg := listenerMsg(n, "failed to listen: %v", err)
					failProvision(newProvisionResult(provisionCodeListenerAddrUnavail, msg, bindAttempts, provisionSecrets()...), notifyFunc)
					return updated, false
				}
				ok = false
				break
			}
			if tryAllPort53 {
				tryAllPort53 = false
				if check.IP {
					listener.IP = "0.0.0.0"
				}
				if check.Port {
					listener.Port = 53
				}
				if check.IP {
					logMsg(il.Info(), n, "could not listen on address: %s, trying: %s", addr, net.JoinHostPort(listener.IP, strconv.Itoa(listener.Port)))
				}
				continue
			}
			if tryLocalhost {
				tryLocalhost = false
				if check.IP {
					listener.IP = localhostIP(listener.IP)
				}
				if check.Port {
					listener.Port = 53
				}
				if check.IP {
					logMsg(il.Info(), n, "could not listen on address: %s, trying localhost: %s", addr, net.JoinHostPort(listener.IP, strconv.Itoa(listener.Port)))
				}
				continue
			}
			if tryOldIPPort5354 {
				tryOldIPPort5354 = false
				if check.IP {
					listener.IP = oldIP
				}
				if check.Port {
					listener.Port = 5354
				}
				logMsg(il.Info(), n, "could not listen on address: %s, trying current ip with port 5354", addr)
				continue
			}
			if tryPort5354 {
				tryPort5354 = false
				if check.IP {
					listener.IP = "0.0.0.0"
				}
				if check.Port {
					listener.Port = 5354
				}
				logMsg(il.Info(), n, "could not listen on address: %s, trying 0.0.0.0:5354", addr)
				continue
			}
			if check.IP && !isZeroIP { // for "0.0.0.0" or "::", we only need to try new port.
				listener.IP = randomLocalIP()
			} else {
				listener.IP = oldIP
			}
			// if we are not running on a router, we should not try to listen on any port other than 53
			// if we do, this will break the dns resolution for the system.
			if check.Port && !notRouter {
				listener.Port = randomPort()
			} else {
				listener.Port = oldPort
			}
			if listener.IP == oldIP && listener.Port == oldPort {
				if fatal {
					triedAddr := net.JoinHostPort(listener.IP, strconv.Itoa(listener.Port))
					logMsg(mainLog.Load().Error(), n, "could not listen on %s: %v", triedAddr, err)
					msg := listenerMsg(n, "could not listen on %s: %v", triedAddr, err)
					failProvision(newProvisionResult(provisionCodeListenerBindFailed, msg, bindAttempts, provisionSecrets()...), notifyFunc)
					return updated, false
				}
				ok = false
				break
			}
			logMsg(il.Info(), n, "could not listen on address: %s, pick a random ip+port", addr)
			attempts++
		}
	}
	if !ok {
		return
	}

	// Specific case for systemd-resolved.
	if useSystemdResolved {
		if listener := cfg.FirstListener(); listener != nil && listener.Port == 53 {
			n := listeners[0]
			// systemd-resolved does not allow forwarding DNS queries from 127.0.0.53 to loopback
			// ip address, other than "127.0.0.1", so trying to listen on default route interface
			// address instead.
			if ip := net.ParseIP(listener.IP); ip != nil && ip.IsLoopback() && ip.String() != "127.0.0.1" {
				logMsg(il.Info(), n, "using loopback interface do not work with systemd-resolved")
				found := false
				if netIface, _ := net.InterfaceByName(defaultIfaceName()); netIface != nil {
					addrs, _ := netIface.Addrs()
					for _, addr := range addrs {
						if netIP, ok := addr.(*net.IPNet); ok && netIP.IP.To4() != nil {
							addr := net.JoinHostPort(netIP.IP.String(), strconv.Itoa(listener.Port))
							if err := tryListen(addr); err == nil {
								found = true
								listener.IP = netIP.IP.String()
								logMsg(il.Info(), n, "use %s as listener address", listener.IP)
								break
							}
						}
					}
				}
				if !found {
					logMsg(mainLog.Load().Error(), n, "could not use %q as DNS nameserver with systemd resolved", listener.IP)
					msg := listenerMsg(n, "could not use %q as DNS nameserver with systemd resolved", listener.IP)
					failProvision(newProvisionResult(provisionCodeListenerAddrUnavail, msg, bindAttempts, provisionSecrets()...), notifyFunc)
					return updated, false
				}
			}
		}
	}
	return
}

func dirWritable(dir string) (bool, error) {
	f, err := os.CreateTemp(dir, "")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	return true, f.Close()
}

func osVersion() string {
	version := ctrld.OSVersion()
	if runtime.GOOS == "freebsd" {
		if ver, _, found := strings.Cut(version, ":"); found {
			return ver
		}
	}
	return version
}

// provisionTokenMinLen, provisionTokenMaxLen, and provisionTokenExpectedPrefix
// describe the shape of a --cd-org value the input stage checks before any
// network call.
const (
	provisionTokenMinLen         = 6
	provisionTokenMaxLen         = 64
	provisionTokenExpectedPrefix = "org-v1-"
)

// provisionTokenShapeValid reports whether token looks like something the API
// could parse: a length between provisionTokenMinLen and provisionTokenMaxLen,
// with no whitespace or control characters. It does not require the
// "org-v1-" prefix - legacy provisioning codes predate that convention and
// are handled with a warning, not a failure.
func provisionTokenShapeValid(token string) bool {
	if len(token) < provisionTokenMinLen || len(token) > provisionTokenMaxLen {
		return false
	}
	for _, r := range token {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// validateProvisionTokenShape classifies an obviously malformed --cd-org
// value (PROVISION_TOKEN_MALFORMED) before any network call, so a typo or a
// pasted URL fails fast instead of going through a doomed API round trip. A
// token missing the "org-v1-" prefix only gets a logged warning: legacy
// provisioning codes may lack it and still work.
func validateProvisionTokenShape() bool {
	if !provisionTokenShapeValid(cdOrg) {
		msg := fmt.Sprintf("--cd-org provisioning code is malformed: must be %d-%d characters with no whitespace or control characters", provisionTokenMinLen, provisionTokenMaxLen)
		failProvision(newProvisionResult(provisionCodeProvisionTokenMalformed, msg, nil, provisionSecrets()...), nil)
		return false
	}
	if !strings.HasPrefix(cdOrg, provisionTokenExpectedPrefix) {
		mainLog.Load().Warn().Msg("--cd-org provisioning code does not have the expected org-v1- prefix; continuing, since legacy codes may lack it")
	}
	return true
}

// validateCustomHostnameFlag classifies an invalid --custom-hostname value
// (CUSTOM_HOSTNAME_INVALID) before any network call. ctrld's accept/reject
// rule (validHostname) is unchanged - this only names the field, the
// offending character(s), and the allowed format instead of a bare fatal
// exit. ControlD's device-name formatting folds or strips some characters
// ctrld still accepts (dot, space, plus), so a hostname using one of those
// gets a one-line notice instead: the registered device name may differ from
// what was requested.
func validateCustomHostnameFlag() bool {
	if customHostname == "" {
		return true
	}
	if !validHostname(customHostname) {
		failProvision(newProvisionResult(provisionCodeCustomHostnameInvalid, customHostnameFailureMessage(customHostname), nil, provisionSecrets()...), nil)
		return false
	}
	if hostnameMayBeFoldedByServer(customHostname) {
		mainLog.Load().Notice().Msgf("device name %q contains characters ControlD may fold or strip when it registers the device; the registered name may differ", customHostname)
	}
	return true
}

// validateInterceptModeFlag classifies an invalid --intercept-mode value
// (INTERCEPT_MODE_INVALID) on the provisioning boundary, so a typo fails with
// a stable code instead of a bare fatal exit an installer wrapper cannot tell
// apart from any other crash. An empty mode means the flag was not set.
// logLevelFlagName is the flag that sets the log level when the config has no
// log_level.
const logLevelFlagName = "log-level"

// logLevelFlagUsage is the help text of --log-level.
const logLevelFlagUsage = `Log level when the config has no log_level: "debug", "info", "notice", "warn", "error", "fatal" or "panic". Unset keeps "debug" for --log and for the internal logs. "-v" and "-vv" win over it`

// validLogLevels are the values of --log-level, the levels that log_level
// documents.
var validLogLevels = []string{"debug", "info", "notice", "warn", "error", "fatal", "panic"}

// validateLogLevelFlag reports whether --log-level is empty or valid, and fails
// provisioning when it is not. A wrong value must stop before the service
// installs: the service would otherwise run at the level of the config, most
// often debug, and nothing would show that the value was ignored.
func validateLogLevelFlag(notify func()) bool {
	if logLevelFlag == "" || slices.Contains(validLogLevels, logLevelFlag) {
		return true
	}
	msg := fmt.Sprintf("--%s %q is not valid: must be one of %s", logLevelFlagName, logLevelFlag, strings.Join(validLogLevels, ", "))
	failProvision(newProvisionResult(provisionCodeInvalidFlagCombination, msg, nil, provisionSecrets()...), notify)
	return false
}

func validateInterceptModeFlag(mode string) bool {
	if mode == "" || validInterceptMode(mode) {
		return true
	}
	msg := fmt.Sprintf("--intercept-mode %q is not valid: must be 'off', 'dns', or 'hard'", mode)
	failProvision(newProvisionResult(provisionCodeInterceptModeInvalid, msg, nil, provisionSecrets()...), nil)
	return false
}

// cdUIDFromProvToken fetch UID from ControlD API using provision token.
func cdUIDFromProvToken() string {
	// --cd flag supersedes --cd-org, ignore it if both are supplied.
	if cdUID != "" {
		return ""
	}
	// --cd-org is empty, nothing to do.
	if cdOrg == "" {
		return ""
	}
	if !validateProvisionTokenShape() {
		return ""
	}
	if !validateCustomHostnameFlag() {
		return ""
	}

	req := &controld.UtilityOrgRequest{
		ProvToken: cdOrg,
		Hostname:  customHostname,
		Metadata:  ctrld.SystemMetadata(context.Background()),
	}
	// Process provision token if provided.
	resolverConfig, err := fetchResolverUIDFn(context.Background(), req, rootCmd.Version, cdDev)
	if err != nil {
		// The token exchange is the first API call of an org/MDM install, so
		// its failure must carry a code like every other bootstrap failure.
		code, _ := apiFailureCode(err)
		mainLog.Load().Error().Msgf("failed to fetch resolver uid with provision token: %s: %s",
			redactToken(cdOrg), redactSecrets(err.Error(), provisionSecrets()...))
		failProvision(newProvisionResult(code, provisionTokenFailureMessage(code, err), nil, provisionSecrets()...), nil)
		return ""
	}
	return resolverConfig.UID
}

// fetchResolverUIDFn is a var so tests can drive token-exchange failures
// without reaching the network.
var fetchResolverUIDFn = controld.FetchResolverUID

// removeOrgFlagsFromArgs removes organization flags from command line arguments.
// The flags are:
//
// - "--cd-org"
// - "--custom-hostname"
//
// This is necessary because "ctrld run" only need a valid UID, which could be fetched
// using "--cd-org". So if "ctrld start" have already been called with "--cd-org", we
// already have a valid UID to pass to "ctrld run", so we don't have to force "ctrld run"
// to re-do the already done job.
func removeOrgFlagsFromArgs(sc *service.Config) {
	a := sc.Arguments[:0]
	skip := false
	for _, x := range sc.Arguments {
		if skip {
			skip = false
			continue
		}
		// For "--cd-org XXX"/"--custom-hostname XXX", skip them and mark next arg skipped.
		if x == "--"+cdOrgFlagName || x == "--"+customHostnameFlagName {
			skip = true
			continue
		}
		// For "--cd-org=XXX"/"--custom-hostname=XXX", just skip them.
		if strings.HasPrefix(x, "--"+cdOrgFlagName+"=") ||
			strings.HasPrefix(x, "--"+customHostnameFlagName+"=") {
			continue
		}
		a = append(a, x)
	}
	sc.Arguments = a
}

// newSocketControlClient returns new control client after control server was started.
func newSocketControlClient(ctx context.Context, s service.Service, dir string) *controlClient {
	return newSocketControlClientWithTimeout(ctx, s, dir, dialSocketControlServerTimeout)
}

// newSocketControlClientWithTimeout returns new control client after control server was started.
// The timeoutDuration controls how long to wait for the server.
//
// Any answer to /started counts, including the 408 of a service whose start
// never finished: callers such as the deactivation pin check need to reach a
// running service whether or not it is ready. A caller that needs it ready uses
// newReadySocketControlClient.
func newSocketControlClientWithTimeout(ctx context.Context, s service.Service, dir string, timeoutDuration time.Duration) *controlClient {
	return dialSocketControlServer(ctx, s, dir, timeoutDuration, false)
}

// newReadySocketControlClient is newSocketControlClient for a caller that needs
// the service ready, not just reachable: only a 200 from /started counts.
//
// A service whose start never finishes still runs its control server, and
// answers /started with 408 once its onStarted hooks have not completed in
// time. `ctrld upgrade` must read that as "the new binary did not become
// ready" and roll back, rather than report the upgrade successful.
func newReadySocketControlClient(ctx context.Context, s service.Service, dir string) *controlClient {
	return newReadySocketControlClientWithTimeout(ctx, s, dir, dialSocketControlServerTimeout)
}

// newReadySocketControlClientWithTimeout is newReadySocketControlClient with
// an explicit deadline.
func newReadySocketControlClientWithTimeout(ctx context.Context, s service.Service, dir string, timeoutDuration time.Duration) *controlClient {
	return dialSocketControlServer(ctx, s, dir, timeoutDuration, true)
}

// dialSocketControlServer polls /started until the control server answers, or
// with requireReady until it answers 200, and returns the client. It returns
// nil if the service is not running, or the answer does not come within
// timeoutDuration.
func dialSocketControlServer(ctx context.Context, s service.Service, dir string, timeoutDuration time.Duration, requireReady bool) *controlClient {
	// Return early if service is not running.
	if status, err := s.Status(); err != nil || status != service.StatusRunning {
		return nil
	}
	bo := backoff.NewBackoff("self-check", logf, 10*time.Second)
	bo.LogLongerThan = 10 * time.Second

	cc := newControlClient(filepath.Join(dir, ctrldControlUnixSock))
	timeout := time.NewTimer(timeoutDuration)
	defer timeout.Stop()

	// The socket control server may not start yet, so attempt to ping
	// it until we got a response.
	for {
		resp, err := cc.post(startedPath, nil)
		if err == nil {
			code := resp.StatusCode
			resp.Body.Close()
			if !requireReady || code == http.StatusOK {
				// Server was started, stop pinging.
				break
			}
			err = fmt.Errorf("control server reported the service not ready: HTTP %d", code)
		}
		// The socket control server is not ready yet, backoff for waiting it to be ready.
		bo.BackOff(ctx, err)

		select {
		case <-timeout.C:
			return nil
		case <-ctx.Done():
			return nil
		default:
		}
	}

	return cc
}

func newSocketControlClientMobile(dir string, stopCh chan struct{}) *controlClient {
	bo := backoff.NewBackoff("self-check", logf, 3*time.Second)
	bo.LogLongerThan = 3 * time.Second
	ctx := context.Background()
	cc := newControlClient(filepath.Join(dir, ControlSocketName()))
	for {
		select {
		case <-stopCh:
			return nil
		default:
			resp, err := cc.post("/", nil)
			if err == nil {
				resp.Body.Close()
				return cc
			} else {
				bo.BackOff(ctx, err)
			}
		}
	}
}

// checkStrFlagEmpty validates if a string flag was set to an empty string.
// An explicit empty --cd-org is a malformed provisioning token, classified on
// the provisioning boundary; every other flag keeps the bare fatal, since
// this helper is shared with flags outside that boundary. Returns false when
// the caller must stop: provisionExit is stubbed out under test, so nothing
// else stops execution from falling through.
func checkStrFlagEmpty(cmd *cobra.Command, flagName string) bool {
	fl := cmd.Flags().Lookup(flagName)
	if !fl.Changed || fl.Value.Type() != "string" || fl.Value.String() != "" {
		return true
	}
	if flagName == cdOrgFlagName {
		msg := fmt.Sprintf("--%s provisioning code is malformed: value must be non-empty", cdOrgFlagName)
		failProvision(newProvisionResult(provisionCodeProvisionTokenMalformed, msg, nil, provisionSecrets()...), nil)
		return false
	}
	mainLog.Load().Fatal().Msgf(`flag "--%s" value must be non-empty`, fl.Name)
	return false
}

// validateCdUpstreamProtocol validates the Control D upstream protocol,
// classified on the provisioning boundary since it only runs once --cd is
// set. notify unblocks a waiting "ctrld start" on the daemon side; the parent
// process, which has no one waiting, passes nil. Returns false when the
// caller must stop.
func validateCdUpstreamProtocol(notify func()) bool {
	if cdUID == "" {
		return true
	}
	switch cdUpstreamProto {
	case ctrld.ResolverTypeDOH, ctrld.ResolverTypeDOH3:
		return true
	default:
		msg := fmt.Sprintf("--proto %q is not valid: must be 'doh' or 'doh3'", cdUpstreamProto)
		failProvision(newProvisionResult(provisionCodeInvalidFlagCombination, msg, nil, provisionSecrets()...), notify)
		return false
	}
}

// validateCdAndNextDNSFlags validates that Control D and NextDNS flags are
// not used together, classified on the provisioning boundary since it only
// fires once --cd or --cd-org is set. Returns false when the caller must
// stop.
func validateCdAndNextDNSFlags() bool {
	if (cdUID != "" || cdOrg != "") && nextdns != "" {
		msg := fmt.Sprintf("--%s/--%s cannot be used together with --%s", cdUidFlagName, cdOrgFlagName, nextdnsFlagName)
		failProvision(newProvisionResult(provisionCodeInvalidFlagCombination, msg, nil, provisionSecrets()...), nil)
		return false
	}
	return true
}

// removeNextDNSFromArgs removes the --nextdns from command line arguments.
func removeNextDNSFromArgs(sc *service.Config) {
	a := sc.Arguments[:0]
	skip := false
	for _, x := range sc.Arguments {
		if skip {
			skip = false
			continue
		}
		// For "--nextdns XXX", skip it and mark next arg skipped.
		if x == "--"+nextdnsFlagName {
			skip = true
			continue
		}
		// For "--nextdns=XXX", just skip it.
		if strings.HasPrefix(x, "--"+nextdnsFlagName+"=") {
			continue
		}
		a = append(a, x)
	}
	sc.Arguments = a
}

// doGenerateNextDNSConfig generates a working config with nextdns resolver.
func doGenerateNextDNSConfig(uid string) error {
	if uid == "" {
		return nil
	}
	mainLog.Load().Notice().Msgf("Generating nextdns config: %s", defaultConfigFile)
	generateNextDNSConfig(uid)
	updateListenerConfig(&cfg, func() {})
	return writeConfigFile(&cfg)
}

func noticeWritingControlDConfig() error {
	if cdUID != "" {
		mainLog.Load().Notice().Msgf("Generating controld config: %s", defaultConfigFile)
	}
	return nil
}

// deactivationPinInvalidExitCode indicates exit code due to invalid pin code.
const deactivationPinInvalidExitCode = 126

// deactivationPinUnverifiableExitCode indicates the deactivation pin could not
// be checked because the Control D API never answered this run. It is not 126
// so a caller such as the desktop app does not ask for a PIN the endpoint may
// not have: no PIN typed now can succeed until the API is reachable.
const deactivationPinUnverifiableExitCode = 125

// deactivationPinExitCode returns the CLI exit code for a failed deactivation
// pin check.
func deactivationPinExitCode(err error) int {
	if errors.Is(err, errUnverifiableDeactivationPin) {
		return deactivationPinUnverifiableExitCode
	}
	return deactivationPinInvalidExitCode
}

// errInvalidDeactivationPin indicates that the deactivation pin is invalid.
var errInvalidDeactivationPin = errors.New("deactivation pin is invalid")

// errRequiredDeactivationPin indicates that the deactivation pin is required but not provided by users.
var errRequiredDeactivationPin = errors.New("deactivation pin is required to stop or uninstall the service")

// errTooManyDeactivationPin represents an error indicating excessive deactivation PIN request attempts.
var errTooManyDeactivationPin = errors.New("too many request attempts")

// errUnverifiableDeactivationPin reports that the PIN cannot be checked: either
// this run never had an answer from the API about the PIN, or the running ctrld
// service did not answer the deactivation check at all (for example a timeout).
// Neither can check a PIN nor establish that none is required. Refusing is the
// only safe answer: the alternative hands a PIN-protected device to whoever asks
// for the duration of an API outage. It exits 125, never 126, so a caller does
// not ask for a PIN the endpoint may not have (#781).
var errUnverifiableDeactivationPin = errors.New("cannot verify the deactivation pin while the Control D API is unavailable, try again once it returns")

// checkDeactivationPin validates if the deactivation pin matches one in ControlD config.
func checkDeactivationPin(s service.Service, stopCh chan struct{}) error {
	mainLog.Load().Debug().Msg("Checking deactivation pin")
	dir, err := socketDir()
	if err != nil {
		mainLog.Load().Err(err).Msg("could not check deactivation pin")
		return err
	}
	mainLog.Load().Debug().Msg("Creating control client")
	var cc *controlClient
	if s == nil {
		cc = newSocketControlClientMobile(dir, stopCh)
	} else {
		cc = newSocketControlClient(context.TODO(), s, dir)
	}
	mainLog.Load().Debug().Msg("Control client done")
	if cc == nil {
		return nil // ctrld is not running.
	}
	data, _ := json.Marshal(&deactivationRequest{Pin: deactivationPin})
	mainLog.Load().Debug().Msg("Posting deactivation request")
	resp, err := cc.post(deactivationPath, bytes.NewReader(data))
	mainLog.Load().Debug().Msg("Posting deactivation request done")
	if resp != nil {
		defer resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusBadRequest:
			mainLog.Load().Error().Msg(errRequiredDeactivationPin.Error())
			return errRequiredDeactivationPin // pin is required
		case http.StatusTooManyRequests:
			mainLog.Load().Error().Msg(errTooManyDeactivationPin.Error())
			return errTooManyDeactivationPin
		case http.StatusOK:
			return nil // valid pin
		case http.StatusNotFound:
			return nil // the server is running older version of ctrld
		case http.StatusServiceUnavailable:
			mainLog.Load().Error().Msg(errUnverifiableDeactivationPin.Error())
			return errUnverifiableDeactivationPin
		}
	}
	if err != nil {
		mainLog.Load().Error().Err(err).Msg(errUnverifiableDeactivationPin.Error())
		return errUnverifiableDeactivationPin
	}
	mainLog.Load().Error().Msg(errInvalidDeactivationPin.Error())
	return errInvalidDeactivationPin
}

// isCheckDeactivationPinErr reports whether there is an error during check deactivation pin process.
func isCheckDeactivationPinErr(err error) bool {
	return errors.Is(err, errInvalidDeactivationPin) ||
		errors.Is(err, errRequiredDeactivationPin) ||
		errors.Is(err, errTooManyDeactivationPin) ||
		errors.Is(err, errUnverifiableDeactivationPin)
}

// ensureUninstall ensures that s.Uninstall will remove ctrld service from system completely.
func ensureUninstall(s service.Service) error {
	maxAttempts := 10
	var err error
	for i := 0; i < maxAttempts; i++ {
		err = s.Uninstall()
		if _, err := s.Status(); errors.Is(err, service.ErrNotInstalled) {
			return nil
		}
		time.Sleep(time.Second)
	}
	return errors.Join(err, errors.New("uninstall failed"))
}

// exchangeContextWithTimeout wraps c.ExchangeContext with the given timeout.
func exchangeContextWithTimeout(c *dns.Client, timeout time.Duration, msg *dns.Msg, addr string) (*dns.Msg, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return c.ExchangeContext(ctx, msg, addr)
}

// absHomeDir returns the absolute path to given filename using home directory as root dir.
func absHomeDir(filename string) string {
	if homedir != "" {
		return filepath.Join(homedir, filename)
	}
	dir, err := userHomeDir()
	if err != nil {
		return filename
	}
	return filepath.Join(dir, filename)
}

// runInCdMode reports whether ctrld service is running in cd mode.
func runInCdMode() bool {
	return curCdUID() != ""
}

// curCdUID returns the current ControlD UID used by running ctrld process.
func curCdUID() string {
	if s, _ := newService(&prog{}, svcConfig); s != nil {
		// Configure Windows service failure actions
		if err := ConfigureWindowsServiceFailureActions(ctrldServiceName); err != nil {
			mainLog.Load().Debug().Err(err).Msgf("failed to configure Windows service %s failure actions", ctrldServiceName)
		}
		if dir, _ := socketDir(); dir != "" {
			cc := newSocketControlClient(context.TODO(), s, dir)
			if cc != nil {
				resp, _ := cc.post(cdPath, nil)
				if resp != nil {
					defer resp.Body.Close()
					buf, _ := io.ReadAll(resp.Body)
					return string(buf)
				}
			}
		}
	}
	return ""
}

// goArm returns the GOARM value for the binary.
func goArm() string {
	if runtime.GOARCH != "arm" {
		return ""
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range bi.Settings {
			if setting.Key == "GOARM" {
				return setting.Value
			}
		}
	}
	// Use ARM v5 as a fallback, since it works on all others.
	return "5"
}

// upgradeUrl returns the url for downloading new ctrld binary.
func upgradeUrl(baseUrl string) string {
	dlPath := fmt.Sprintf("%s-%s/ctrld", runtime.GOOS, runtime.GOARCH)
	// Use arm version set during build time, v5 binary can be run on higher arm version system.
	if armVersion := goArm(); armVersion != "" {
		dlPath = fmt.Sprintf("%s-%sv%s/ctrld", runtime.GOOS, runtime.GOARCH, armVersion)
	}
	// linux/amd64 has nocgo version, to support systems that missing some libc (like openwrt).
	if !cgoEnabled && runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		dlPath = fmt.Sprintf("%s-%s-nocgo/ctrld", runtime.GOOS, runtime.GOARCH)
	}
	dlUrl := fmt.Sprintf("%s/%s", baseUrl, dlPath)
	if runtime.GOOS == "windows" {
		dlUrl += ".exe"
	}
	return dlUrl
}

// runningIface returns the value of the iface variable used by ctrld process which is running.
func runningIface(s service.Service) *ifaceResponse {
	if sockDir, err := socketDir(); err == nil {
		if cc := newSocketControlClient(context.TODO(), s, sockDir); cc != nil {
			resp, err := cc.post(ifacePath, nil)
			if err != nil {
				return nil
			}
			defer resp.Body.Close()
			res := &ifaceResponse{}
			if err := json.NewDecoder(resp.Body).Decode(res); err != nil {
				return nil
			}
			return res
		}
	}
	return nil
}

// apiRejectionMessage returns the result-file message for a permanent API
// rejection: the HTTP status for a device-invalid or generic rejection, or
// the raw error for anything else (network trouble, an unreachable API).
func apiRejectionMessage(err error) string {
	var uer *controld.ErrorResponse
	if errors.As(err, &uer) && uer.ErrorField.Code == controld.InvalidConfigCode {
		return apiRejectionSummary(uer.StatusCode)
	}
	if rejection, ok := permanentAPIRejection(err); ok {
		return apiRejectionSummary(rejection.StatusCode)
	}
	return fmt.Sprintf("failed to fetch resolver config: %v", err)
}

// doValidateCdRemoteConfig fetches and validates custom config for cdUID.
// fatal distinguishes the two callers: a direct install-time caller passes
// true and classifies a fetch failure on the provisioning boundary; the
// restart path passes false and gets the error back to decide for itself,
// with no process exit.
func doValidateCdRemoteConfig(cdUID string, fatal bool) error {
	// Restart validation uses runtime metadata. The daemon start that follows
	// sends the full snapshot.
	req := &controld.ResolverConfigRequest{
		RawUID:   cdUID,
		Version:  rootCmd.Version,
		Metadata: ctrld.SystemMetadataRuntime(context.Background()),
	}
	rc, err := fetchResolverConfig(context.Background(), req, cdDev)
	if err != nil {
		if !fatal {
			mainLog.Load().Warn().Err(err).Msgf("failed to fetch resolver config for %s", redactToken(cdUID))
			return err
		}
		code, _ := apiFailureCode(err)
		mainLog.Load().Error().Err(err).Msgf("failed to fetch resolver config for %s", redactToken(cdUID))
		failProvision(newProvisionResult(code, apiRejectionMessage(err), nil, provisionSecrets()...), nil)
		return err
	}

	// return earlier if there's no custom config.
	if rc.Ctrld.CustomConfig == "" {
		return nil
	}

	// validateCdRemoteConfig clobbers v, saving it here to restore later.
	oldV := v
	var cfgErr error
	remoteCfg := &ctrld.Config{}
	if cfgErr = validateCdRemoteConfig(rc, remoteCfg); cfgErr == nil {
		setListenerDefaultValue(remoteCfg)
		setNetworkDefaultValue(remoteCfg)
		cfgErr = validateConfig(remoteCfg)
	} else {
		if errors.As(cfgErr, &viper.ConfigParseError{}) {
			if configStr, _ := base64.StdEncoding.DecodeString(rc.Ctrld.CustomConfig); len(configStr) > 0 {
				errorLogged := false
				// Write remote config to a uniquely named temporary file to get detailed error.
				if tmpFile, tmpErr := os.CreateTemp("", "ctrld-*.toml"); tmpErr == nil {
					tmpConfFile := tmpFile.Name()
					if _, err := tmpFile.Write(configStr); err != nil {
						mainLog.Load().Error().Err(err).Msg("failed to write temporary config file")
					}
					if err := tmpFile.Close(); err != nil {
						mainLog.Load().Error().Err(err).Msg("failed to save temporary config file")

					}
					if de := decoderErrorFromTomlFile(tmpConfFile); de != nil {
						row, col := de.Position()
						mainLog.Load().Error().Msgf("failed to parse custom config at line: %d, column: %d, error: %s", row, col, de.Error())
						errorLogged = true
					}
					if err := os.Remove(tmpConfFile); err != nil {
						mainLog.Load().Error().Err(err).Msg("failed to remove temporary config file")
					}
				}
				// If we could not log details error, emit what we have already got.
				if !errorLogged {
					mainLog.Load().Error().Msgf("failed to parse custom config: %v", cfgErr)
				}
			}
		} else {
			mainLog.Load().Error().Msgf("failed to unmarshal custom config: %v", cfgErr)
		}
	}
	if cfgErr != nil {
		mainLog.Load().Warn().Err(cfgErr).Msg("disregarding invalid custom config")
	}
	v = oldV
	return nil
}

// ensureRunningIfaceForInvalidUninstall populates p.runningIface before the
// invalid-device self-uninstall resets DNS. This path can run early during
// service startup (e.g. right after a reboot) before the running interface is
// otherwise known. resetDNS, via resetDNSForRunningIface, silently skips DNS
// restoration when p.runningIface is empty, which would leave the OS pointed at
// ctrld's local listener after the service is removed. See issue-556.
func ensureRunningIfaceForInvalidUninstall(p *prog, s service.Service) {
	if iface == "" {
		iface = autoIface
	}
	p.preRun()
	if ir := runningIface(s); ir != nil {
		p.runningIface = ir.Name
		p.requiredMultiNICsConfig = ir.All
	}
}

// uninstallInvalidCdUID performs self-uninstallation because the ControlD device does not exist.
func uninstallInvalidCdUID(p *prog, logger zerolog.Logger, doStop bool) bool {
	s, err := newService(p, svcConfig)
	if err != nil {
		logger.Warn().Err(err).Msg("failed to create new service")
		return false
	}
	ensureRunningIfaceForInvalidUninstall(p, s)
	// restore static DNS settings or DHCP
	p.resetDNS(false, true)
	// The invalid-device path may run early during service startup before runningIface
	// is known. Restore every saved static DNS file so uninstalling does not leave the
	// OS pointed at ctrld's local listener after the service is removed.
	restoreSavedStaticDNS("", true)

	tasks := []task{{s.Uninstall, true, "Uninstall"}}
	if doTasks(tasks) {
		logger.Info().Msg("uninstalled service")
		if doStop {
			_ = s.Stop()
		}
		return true
	}
	return false
}

// redactToken returns the first 4 characters of a token followed by ***,
// or just *** if the token is 4 characters or shorter.
func redactToken(s string) string {
	if len(s) <= 4 {
		return "***"
	}
	return s[:4] + "***"
}
