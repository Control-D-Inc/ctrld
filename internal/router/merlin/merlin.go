package merlin

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/kardianos/service"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/router/dnsmasq"
	"github.com/Control-D-Inc/ctrld/internal/router/ntp"
	"github.com/Control-D-Inc/ctrld/internal/router/nvram"
)

const Name = "merlin"

const (
	merlinStateDir         = "/jffs/controld"
	merlinManagedStatePath = merlinStateDir + "/.merlin-dnsmasq-hooks-v2"
	// merlinFallbackStatePath exists while ctrld owns the fallback copy at
	// dnsmasq.MerlinJffsConfPath. It is written before the copy, so a copy
	// that exists without it was not created by this ctrld version.
	merlinFallbackStatePath = merlinStateDir + "/.merlin-dnsmasq-fallback"
)

// nvramKvMap is a map of NVRAM key-value pairs used to configure and manage Merlin-specific settings.
var nvramKvMap = map[string]string{
	"dnspriv_enable": "0", // Ensure Merlin native DoT disabled.
}

// Merlin represents a configuration handler for setting up and managing ctrld on Merlin routers.
type Merlin struct {
	cfg *ctrld.Config
}

// New returns a router.Router for configuring/setup/run ctrld on Merlin routers.
func New(cfg *ctrld.Config) *Merlin {
	return &Merlin{cfg: cfg}
}

// ConfigureService configures the service based on the provided configuration. It returns an error if the configuration fails.
func (m *Merlin) ConfigureService(config *service.Config) error {
	return nil
}

// Install sets up the necessary configurations and services required for the Merlin instance to function properly.
func (m *Merlin) Install(_ *service.Config) error {
	return nil
}

// Uninstall removes the ctrld-related configurations and services from the Merlin router and reverts to the original state.
func (m *Merlin) Uninstall(_ *service.Config) error {
	return nil
}

// PreRun prepares the Merlin instance for operation by waiting for essential services and directories to become available.
func (m *Merlin) PreRun() error {
	if err := ensureMerlinStateDir(); err != nil {
		return err
	}
	// Undo any previous Merlin integration before starting again.
	if err := reconcilePreviousIntegration(m.Cleanup); err != nil {
		return err
	}
	// Wait NTP ready.
	if err := ntp.WaitNvram(); err != nil {
		return err
	}
	// Wait until directories mounted.
	for _, dir := range []string{"/tmp", "/proc"} {
		waitDirExists(dir)
	}
	// Wait dnsmasq started.
	for {
		out, _ := exec.Command("pidof", "dnsmasq").CombinedOutput()
		if len(bytes.TrimSpace(out)) > 0 {
			break
		}
		time.Sleep(time.Second)
	}
	return nil
}

// reconcileRetryDelay is the pause between cleanup attempts in PreRun.
var reconcileRetryDelay = time.Second

// reconcilePreviousIntegration runs cleanup, retrying up to three times.
//
// Router startup is a one-shot launch, so a failure to read or restore NVRAM
// or to restart dnsmasq is returned and stops ctrld: starting on top of a half
// restored router is worse than not starting. A leftover file that cleanup
// could not reconcile is logged instead, so it cannot keep ctrld off the
// router until someone cleans up /jffs by hand.
func reconcilePreviousIntegration(cleanup func() error) error {
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if err = cleanup(); err == nil {
			return nil
		}
		if attempt < 3 {
			time.Sleep(reconcileRetryDelay)
		}
	}
	var fatal *routerStateError
	if errors.As(err, &fatal) {
		return fmt.Errorf("failed to cleanup previous Merlin integration after retries: %w", err)
	}
	ctrld.ProxyLogger.Load().Error().Err(err).Msg("could not fully clean up previous Merlin integration, continuing")
	return nil
}

// routerStateError is a failure to read or change NVRAM or to restart
// dnsmasq, as opposed to a failure to reconcile a file on /jffs.
type routerStateError struct{ err error }

func (e *routerStateError) Error() string { return e.err.Error() }
func (e *routerStateError) Unwrap() error { return e.err }

func routerState(err error) error {
	if err == nil {
		return nil
	}
	return &routerStateError{err: err}
}

func ensureMerlinStateDir() error {
	if info, err := os.Stat(merlinStateDir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("Merlin state path is not a directory: %s", merlinStateDir)
		}
		// Always re-sync the parent before relying on state below this
		// directory. This also closes the retry window where mkdir succeeded
		// previously but the parent fsync reported a transient failure.
		if err := syncParentDir(filepath.Dir(merlinStateDir)); err != nil {
			return fmt.Errorf("sync parent of existing Merlin state directory %s: %w", merlinStateDir, err)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat Merlin state directory %s: %w", merlinStateDir, err)
	}

	// A newly created JFFS directory entry is not crash-durable until its
	// parent has been synced. State files below this directory are used to
	// distinguish current hook-based installs from legacy snapshot ownership,
	// so losing only the directory across power loss would be unsafe.
	if err := os.MkdirAll(merlinStateDir, 0755); err != nil {
		return fmt.Errorf("create Merlin state directory %s: %w", merlinStateDir, err)
	}
	if err := syncParentDir(filepath.Dir(merlinStateDir)); err != nil {
		return fmt.Errorf("sync parent of Merlin state directory %s: %w", merlinStateDir, err)
	}
	return nil
}

// Setup initializes and configures the Merlin instance for use, including setting up dnsmasq and necessary nvram settings.
func (m *Merlin) Setup() (retErr error) {
	if err := ensureMerlinStateDir(); err != nil {
		return err
	}
	if m.cfg.FirstListener().IsDirectDnsListener() {
		return nil
	}
	// Already setup.
	setupVal, err := nvram.Run("get", nvram.CtrldSetupKey)
	if err != nil {
		return fmt.Errorf("read Merlin setup state: %w", err)
	}
	if setupVal == "1" {
		return nil
	}

	// Mark this as the hook-based integration before changing NVRAM, so
	// Cleanup never mistakes it for a 1.5.x install.
	if err := atomicWriteFile(merlinManagedStatePath, []byte("hooks-v2\n"), 0600); err != nil {
		return fmt.Errorf("failed to write Merlin integration state: %w", err)
	}

	defer func() {
		if retErr == nil {
			return
		}
		if cleanupErr := m.Cleanup(); cleanupErr != nil {
			retErr = fmt.Errorf("%v; rollback failed: %w", retErr, cleanupErr)
		}
	}()

	// Apply NVRAM changes before regenerating dnsmasq so the firmware-generated
	// config reflects ctrld's desired DNS Privacy state. nvram.SetKV rolls back
	// its own partial mutations on failure.
	if err := nvram.SetKVWithVolatileRetryMarker(nvramKvMap, nvram.CtrldSetupKey); err != nil {
		return err
	}

	if err := m.writeDnsmasqPostconf(); err != nil {
		return err
	}

	// On Merlin 3006 this restarts the main and all SDN dnsmasq instances,
	// causing dnsmasq.postconf and dnsmasq-sdn.postconf to run.
	if err := restartDNSMasq(); err != nil {
		return err
	}

	mainOK, err := m.waitDnsmasqConfigUsesCtrld(dnsmasq.MerlinConfPath)
	if err != nil {
		return err
	}
	if !mainOK {
		// Compatibility fallback for older Merlin devices where postconf is
		// known not to execute. Never overwrite an unowned user config.
		ctrld.ProxyLogger.Load().Warn().Msgf("dnsmasq.postconf was not applied to %s after restart_dnsmasq; using the full config copy at %s",
			dnsmasq.MerlinConfPath, dnsmasq.MerlinJffsConfPath)
		if err := m.setupMainDnsmasqFallback(); err != nil {
			return err
		}
		if err := restartDNSMasq(); err != nil {
			return err
		}
		mainOK, err = m.waitDnsmasqConfigUsesCtrld(dnsmasq.MerlinConfPath)
		if err != nil {
			return err
		}
		if !mainOK {
			return fmt.Errorf("Merlin dnsmasq integration was not applied to %s", dnsmasq.MerlinConfPath)
		}
	}

	// Additional dnsmasq instances are Guest Network Pro / SDN instances on
	// Merlin 3006. Their supported extension point is dnsmasq-sdn.postconf;
	// full /jffs/configs/dnsmasq-N.conf files are not consumed by Merlin.
	for _, path := range dnsmasq.AdditionalConfigFiles() {
		ok, err := m.waitDnsmasqConfigUsesCtrld(path)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("Merlin SDN dnsmasq integration was not applied to %s", path)
		}
	}

	return nil
}

// Cleanup restores the original dnsmasq and nvram configurations and restarts dnsmasq if necessary.
//
// File clean up is best effort: a file that cannot be reconciled does not stop
// NVRAM from being restored and dnsmasq from being restarted, and is reported
// in the returned error. NVRAM and dnsmasq failures are routerStateErrors and
// are returned at once.
func (m *Merlin) Cleanup() error {
	if err := ensureMerlinStateDir(); err != nil {
		return err
	}
	// Preserve the existing direct-listener lifecycle. A direct listener needs
	// port 53 itself; restarting dnsmasq here would reclaim that port before
	// ctrld binds.
	if m.cfg.FirstListener().IsDirectDnsListener() {
		return nil
	}

	setupVal, err := nvram.Run("get", nvram.CtrldSetupKey)
	if err != nil {
		return routerState(fmt.Errorf("read Merlin setup state during cleanup: %w", err))
	}
	managed, err := pathExists(merlinManagedStatePath)
	if err != nil {
		return fmt.Errorf("stat Merlin managed state: %w", err)
	}
	fallback, err := pathExists(merlinFallbackStatePath)
	if err != nil {
		return fmt.Errorf("stat Merlin fallback state: %w", err)
	}
	if setupVal != "1" && !managed && !fallback {
		return nil
	}

	var fileErrs []error
	for _, path := range []string{dnsmasq.MerlinPostConfPath, dnsmasq.MerlinSdnPostConfPath} {
		if err := cleanupDnsmasqPostconf(path); err != nil {
			fileErrs = append(fileErrs, fmt.Errorf("clean up %s: %w", path, err))
		}
	}
	if fallback {
		if err := removeMainDnsmasqFallback(); err != nil {
			fileErrs = append(fileErrs, err)
		}
	}
	if setupVal == "1" && !managed {
		// Installed by 1.5.x, which copied the full dnsmasq configs to
		// /jffs/configs and removed them the same way.
		fileErrs = append(fileErrs, removeLegacyDnsmasqCopies(dnsmasq.MerlinJffsConfDir, dnsmasq.AdditionalConfigFiles())...)
	}

	if setupVal == "1" {
		if err := nvram.RestoreWithVolatileRetryMarker(nvramKvMap, nvram.CtrldSetupKey); err != nil {
			return routerState(errors.Join(append(fileErrs, err)...))
		}
	}
	if err := queueDNSMasqRestart(); err != nil {
		return routerState(errors.Join(append(fileErrs, err)...))
	}

	if err := removeFileDurable(merlinManagedStatePath); err != nil {
		fileErrs = append(fileErrs, fmt.Errorf("remove Merlin managed state: %w", err))
	}
	return errors.Join(fileErrs...)
}

// removeLegacyDnsmasqCopies deletes the full dnsmasq configs that ctrld 1.5.x
// copied into confDir: dnsmasq.conf for the main instance and one file per
// additional instance, named after its /etc config. It returns one error per
// file that could not be removed.
func removeLegacyDnsmasqCopies(confDir string, additional []string) []error {
	paths := []string{filepath.Join(confDir, "dnsmasq.conf")}
	for _, path := range additional {
		paths = append(paths, filepath.Join(confDir, filepath.Base(path)))
	}
	var errs []error
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("remove 1.5.x dnsmasq config copy %s: %w", path, err))
		}
	}
	return errs
}

// waitDnsmasqConfigUsesCtrld checks a generated dnsmasq config until it
// forwards to ctrld, for a bounded time.
//
// Run it only after restartDNSMasq has returned. Other router add-ons can
// queue their own dnsmasq restart right after ctrld's, so the config can be
// rewritten again for a short time. A config that still does not use ctrld at
// the end means the hook was not applied.
func (m *Merlin) waitDnsmasqConfigUsesCtrld(path string) (bool, error) {
	for i := 0; ; i++ {
		ok, err := m.dnsmasqConfigUsesCtrld(path)
		if err != nil || ok {
			return ok, err
		}
		if i >= dnsmasqConfigPolls {
			return false, nil
		}
		dnsmasqPollSleep(dnsmasqPollInterval)
	}
}

// dnsmasqConfigUsesCtrld reports whether a generated dnsmasq config forwards
// every query without a domain to ctrld.
//
// Domain-specific servers (server=/example.com/192.0.2.1) and conf-file /
// conf-dir / conf-script includes are allowed: other hook content and
// dnsmasq.conf.add commonly add them, and 1.5.x installs worked with them.
func (m *Merlin) dnsmasqConfigUsesCtrld(path string) (bool, error) {
	buf, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}

	listener := m.cfg.FirstListener()
	if listener == nil {
		return false, fmt.Errorf("missing ctrld listener")
	}
	ip := listener.IP
	if ip == "" || ip == "0.0.0.0" || ip == "::" {
		ip = "127.0.0.1"
	}
	expectedServer := fmt.Sprintf("server=%s#%d", ip, listener.Port)

	var (
		serverCount  int
		expectedSeen bool
		noResolv     bool
		addMAC       bool
		addSubnet    bool
		cacheOff     bool
	)
	for _, raw := range strings.Split(string(buf), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "server=/"):
			// Domain-specific server: does not replace the default upstream.
		case strings.HasPrefix(line, "server="):
			serverCount++
			if line == expectedServer {
				expectedSeen = true
			}
		case strings.HasPrefix(line, "servers-file="),
			strings.HasPrefix(line, "resolv-file="),
			line == "dnssec",
			strings.HasPrefix(line, "trust-anchor="):
			return false, nil
		case line == "no-resolv":
			noResolv = true
		case line == "add-mac":
			addMAC = true
		case line == "add-subnet=32,128":
			addSubnet = true
		case line == "cache-size=0":
			cacheOff = true
		}
	}

	return serverCount == 1 && expectedSeen && noResolv && addMAC && addSubnet && cacheOff, nil
}

// setupMainDnsmasqFallback keeps the old full-config mechanism only for the
// main dnsmasq when the postconf hook demonstrably did not apply. It never
// overwrites a config it did not create.
func (m *Merlin) setupMainDnsmasqFallback() error {
	buf, err := os.ReadFile(dnsmasq.MerlinConfPath)
	if err != nil {
		return fmt.Errorf("failed to read dnsmasq config for fallback: %w", err)
	}
	built, err := m.buildMainDnsmasqFallback(buf)
	if err != nil {
		return err
	}
	return publishMainDnsmasqFallback(dnsmasq.MerlinJffsConfPath, merlinFallbackStatePath, built)
}

// publishMainDnsmasqFallback writes data to path, failing if path exists.
// statePath records ctrld's ownership and is written first, so Cleanup removes
// the copy even if ctrld stops before the copy is complete.
func publishMainDnsmasqFallback(path, statePath string, data []byte) (retErr error) {
	if exists, err := pathExists(path); err != nil {
		return fmt.Errorf("stat Merlin fallback config: %w", err)
	} else if exists {
		return fmt.Errorf("refusing to overwrite unowned Merlin custom config: %s", path)
	}
	if err := atomicWriteFile(statePath, []byte("fallback\n"), 0600); err != nil {
		return fmt.Errorf("write Merlin fallback state: %w", err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		_ = os.Remove(statePath)
		if os.IsExist(err) {
			return fmt.Errorf("refusing to overwrite unowned Merlin custom config: %s", path)
		}
		return fmt.Errorf("create Merlin fallback config: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write Merlin fallback config: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write Merlin fallback config: %w", err)
	}
	return nil
}

// removeMainDnsmasqFallback removes the fallback copy and then its state file.
func removeMainDnsmasqFallback() error {
	return removeOwnedFallback(dnsmasq.MerlinJffsConfPath, merlinFallbackStatePath)
}

func removeOwnedFallback(path, statePath string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove Merlin fallback config %s: %w", path, err)
	}
	if err := removeFileDurable(statePath); err != nil {
		return fmt.Errorf("remove Merlin fallback state: %w", err)
	}
	return nil
}

func (m *Merlin) buildMainDnsmasqFallback(buf []byte) ([]byte, error) {
	tmp, err := os.CreateTemp(dnsmasq.MerlinJffsConfDir, ".dnsmasq.conf.ctrld-build-*")
	if err != nil {
		return nil, fmt.Errorf("create ctrld dnsmasq fallback build file: %w", err)
	}
	path := tmp.Name()
	defer os.Remove(path)

	if err := tmp.Chmod(0644); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Write(buf); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}

	script, err := dnsmasq.ConfTmpl(dnsmasq.MerlinPostConfTmpl, m.cfg)
	if err != nil {
		return nil, fmt.Errorf("render ctrld fallback postconf: %w", err)
	}
	// Apply only ctrld's managed logic. Executing the shared Merlin hook here
	// would also execute unrelated addon/user blocks a second time against a
	// temporary file.
	cmd := exec.Command("/bin/sh", "-c", script, "ctrld-fallback", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("failed to apply ctrld fallback postconf: %s: %w", string(out), err)
	}
	built, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ctrld dnsmasq fallback build: %w", err)
	}
	return built, nil
}

// merlinHookUpdate is prepared entirely before any shared hook is modified.
// This lets us validate/read both Merlin hook paths before the first write.
type merlinHookUpdate struct {
	path          string
	data          []byte
	original      []byte
	existed       bool
	pathType      os.FileMode
	symlinkTarget string
}

// writeDnsmasqPostconf installs ctrld-owned blocks in Merlin's main and SDN
// hooks while preserving unrelated content. Both paths are preflighted before
// either is modified, avoiding a half-installed integration when the second
// shared hook is unreadable or otherwise invalid.
func (m *Merlin) writeDnsmasqPostconf() error {
	data, err := dnsmasq.ConfTmpl(dnsmasq.MerlinPostConfTmpl, m.cfg)
	if err != nil {
		return err
	}
	block := []byte(strings.Join([]string{
		dnsmasq.MerlinPostConfBeginMarker,
		strings.TrimSpace(data),
		dnsmasq.MerlinPostConfEndMarker,
	}, "\n"))

	return writeMerlinHookUpdates(
		[]string{dnsmasq.MerlinPostConfPath, dnsmasq.MerlinSdnPostConfPath},
		block,
	)
}

func writeMerlinHookUpdates(paths []string, block []byte) error {
	return writeMerlinHookUpdatesWith(paths, block, atomicWriteFile)
}

func writeMerlinHookUpdatesWith(
	paths []string,
	block []byte,
	writeFile func(string, []byte, os.FileMode) error,
) error {
	updates := make([]merlinHookUpdate, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	for _, path := range paths {
		// Some users symlink dnsmasq-sdn.postconf to dnsmasq.postconf so one
		// script serves both. Both paths then name one file: write it once,
		// or the second path's preflight check sees ctrld's own first write
		// as a change by someone else and setup rolls back.
		resolved, err := resolveMerlinHookPath(path)
		if err != nil {
			return err
		}
		if seen[resolved] {
			continue
		}
		seen[resolved] = true
		update, err := prepareMerlinHookUpdate(path, block)
		if err != nil {
			return err
		}
		updates = append(updates, update)
	}

	written := make([]merlinHookUpdate, 0, len(updates))
	for _, update := range updates {
		if err := revalidateMerlinHookUpdate(update); err != nil {
			if rollbackErr := rollbackMerlinHookUpdates(written); rollbackErr != nil {
				return fmt.Errorf("revalidate Merlin hook %s: %w; rollback failed: %v", update.path, err, rollbackErr)
			}
			return fmt.Errorf("revalidate Merlin hook %s: %w", update.path, err)
		}
		if err := writeFile(update.path, update.data, 0750); err != nil {
			if rollbackErr := rollbackMerlinHookUpdates(written); rollbackErr != nil {
				return fmt.Errorf("write Merlin hook %s: %w; rollback failed: %v", update.path, err, rollbackErr)
			}
			return fmt.Errorf("write Merlin hook %s: %w", update.path, err)
		}
		written = append(written, update)
	}
	return nil
}

// resolveMerlinHookPath returns the file that a write to path would replace.
// atomicWriteFile follows symlinks, so a symlinked hook resolves to its
// target. A missing path resolves to itself. Hardlinks are not merged:
// atomicWriteFile replaces by rename, so each linked name needs its own write.
func resolveMerlinHookPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if os.IsNotExist(err) {
		return filepath.Clean(path), nil
	}
	if err != nil {
		return "", err
	}
	return resolved, nil
}

func rollbackMerlinHookUpdates(updates []merlinHookUpdate) error {
	for i := len(updates) - 1; i >= 0; i-- {
		update := updates[i]
		if err := revalidateMerlinHookRollback(update); err != nil {
			return fmt.Errorf("refusing to roll back %s: %w", update.path, err)
		}
		if update.existed {
			if err := atomicWriteFile(update.path, update.original, 0750); err != nil {
				return fmt.Errorf("restore %s: %w", update.path, err)
			}
			continue
		}
		if err := removeFileDurable(update.path); err != nil {
			return fmt.Errorf("remove newly created %s: %w", update.path, err)
		}
	}
	return nil
}

func revalidateMerlinHookRollback(update merlinHookUpdate) error {
	info, err := os.Lstat(update.path)
	if err != nil {
		return err
	}
	if update.existed && info.Mode().Type() != update.pathType {
		return fmt.Errorf("shared hook type changed after ctrld write")
	}
	if update.existed && update.pathType&os.ModeSymlink != 0 {
		target, err := os.Readlink(update.path)
		if err != nil {
			return err
		}
		if target != update.symlinkTarget {
			return fmt.Errorf("shared hook symlink target changed after ctrld write")
		}
	}
	current, err := os.ReadFile(update.path)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, update.data) {
		return fmt.Errorf("shared hook content changed after ctrld write")
	}
	return nil
}

func prepareMerlinHookUpdate(path string, block []byte) (merlinHookUpdate, error) {
	return prepareMerlinHookReplacement(path, func(buf []byte) []byte {
		return merlinUpsertPostConf(buf, block)
	})
}

func prepareMerlinHookCleanup(path string) (*merlinHookUpdate, error) {
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	update, err := prepareMerlinHookReplacement(path, merlinParsePostConf)
	if err != nil {
		return nil, err
	}
	return &update, nil
}

func prepareMerlinHookReplacement(path string, transform func([]byte) []byte) (merlinHookUpdate, error) {
	info, statErr := os.Lstat(path)
	pathMissing := os.IsNotExist(statErr)
	if statErr != nil && !pathMissing {
		return merlinHookUpdate{}, statErr
	}

	buf, err := os.ReadFile(path)
	if err != nil {
		if !pathMissing || !os.IsNotExist(err) {
			return merlinHookUpdate{}, err
		}
		buf = nil
	}

	update := merlinHookUpdate{
		path:     path,
		data:     transform(buf),
		original: append([]byte(nil), buf...),
		existed:  !pathMissing,
	}
	if !pathMissing {
		update.pathType = info.Mode().Type()
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(path)
			if err != nil {
				return merlinHookUpdate{}, err
			}
			update.symlinkTarget = target
		}
	}
	return update, nil
}

func revalidateMerlinHookUpdate(update merlinHookUpdate) error {
	info, err := os.Lstat(update.path)
	if !update.existed {
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		return fmt.Errorf("shared hook appeared after preflight")
	}
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("shared hook disappeared after preflight")
		}
		return err
	}
	if info.Mode().Type() != update.pathType {
		return fmt.Errorf("shared hook type changed after preflight")
	}
	if update.pathType&os.ModeSymlink != 0 {
		target, err := os.Readlink(update.path)
		if err != nil {
			return err
		}
		if target != update.symlinkTarget {
			return fmt.Errorf("shared hook symlink target changed after preflight")
		}
	}
	current, err := os.ReadFile(update.path)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, update.original) {
		return fmt.Errorf("shared hook content changed after preflight")
	}
	return nil
}

func cleanupDnsmasqPostconf(path string) error {
	update, err := prepareMerlinHookCleanup(path)
	if err != nil || update == nil {
		return err
	}
	if bytes.Equal(update.original, update.data) {
		return nil
	}
	if err := revalidateMerlinHookUpdate(*update); err != nil {
		return fmt.Errorf("revalidate Merlin hook cleanup %s: %w", path, err)
	}
	// Never delete a shared Merlin hook outright. Cleanup removes only ctrld's
	// owned bytes and preserves the path, content and mode belonging to others.
	return atomicWriteFile(path, update.data, 0750)
}

// These are variables so tests can replace the router commands and timing.
var (
	runServiceRestartDNSMasq = func() ([]byte, error) {
		return exec.Command("service", "restart_dnsmasq").CombinedOutput()
	}
	readRCService = func() (string, error) {
		return nvram.Run("get", "rc_service")
	}
	dnsmasqRunning = func() bool {
		out, _ := exec.Command("pidof", "dnsmasq").CombinedOutput()
		return len(bytes.TrimSpace(out)) > 0
	}
	dnsmasqPollSleep = time.Sleep
)

const (
	dnsmasqPollInterval = 250 * time.Millisecond
	// dnsmasqRestartPolls bounds the wait for the firmware to finish a
	// restart_dnsmasq request: 120 * 250ms = 30s.
	dnsmasqRestartPolls = 120
	// dnsmasqConfigPolls bounds the wait for a generated config to show the
	// ctrld hook: 40 * 250ms = 10s.
	dnsmasqConfigPolls = 40
)

// restartDNSMasq restarts dnsmasq and waits until the firmware has finished.
//
// "service restart_dnsmasq" only queues the request: it calls notify_rc(),
// which stores the event in the rc_service NVRAM key, signals init and
// returns. init then rewrites /etc/dnsmasq.conf, runs the postconf hooks and
// starts the main and SDN dnsmasq instances, and clears rc_service when it is
// done. Checking the generated config before that reads a stale, empty or
// half-written file.
//
// Only Setup waits, because it checks the generated config next. Cleanup
// keeps using queueDNSMasqRestart: PreRun runs it at boot, when init can be
// busy for longer than the wait, and a timeout there would stop ctrld.
func restartDNSMasq() error {
	if err := queueDNSMasqRestart(); err != nil {
		return err
	}
	return waitDNSMasqRestart()
}

// queueDNSMasqRestart asks the firmware to restart dnsmasq and returns
// without waiting for the restart to finish.
func queueDNSMasqRestart() error {
	if out, err := runServiceRestartDNSMasq(); err != nil {
		return fmt.Errorf("restart_dnsmasq: %s, %w", string(out), err)
	}
	return nil
}

// waitDNSMasqRestart waits until no restart_dnsmasq request is pending in
// rc_service and dnsmasq is running again.
func waitDNSMasqRestart() error {
	var rc string
	for i := 0; ; i++ {
		var err error
		rc, err = readRCService()
		if err != nil {
			return fmt.Errorf("read rc_service while waiting for restart_dnsmasq: %w", err)
		}
		if !rcServicePending(rc, "restart_dnsmasq") && dnsmasqRunning() {
			return nil
		}
		if i >= dnsmasqRestartPolls {
			break
		}
		dnsmasqPollSleep(dnsmasqPollInterval)
	}
	if rcServicePending(rc, "restart_dnsmasq") {
		return fmt.Errorf("restart_dnsmasq did not finish within %s (rc_service=%q)", dnsmasqRestartPolls*dnsmasqPollInterval, rc)
	}
	return fmt.Errorf("dnsmasq is not running %s after restart_dnsmasq", dnsmasqRestartPolls*dnsmasqPollInterval)
}

// rcServicePending reports whether event is queued in an rc_service value.
// rc_service holds ";"-separated commands whose first word is the event.
func rcServicePending(rcService, event string) bool {
	for _, cmd := range strings.Split(rcService, ";") {
		if f := strings.Fields(cmd); len(f) > 0 && f[0] == event {
			return true
		}
	}
	return false
}

// merlinExactLineBounds finds marker only when it occupies a complete line.
// The returned end excludes the line ending so callers can decide whether to
// preserve or consume that separator.
func merlinExactLineBounds(buf, marker []byte, from int) (start, end int, ok bool) {
	if from < 0 {
		from = 0
	}
	for pos := from; pos <= len(buf); {
		lineStart := pos
		relNL := bytes.IndexByte(buf[pos:], '\n')
		lineEnd := len(buf)
		next := len(buf) + 1
		if relNL >= 0 {
			lineEnd = pos + relNL
			next = lineEnd + 1
		}

		contentEnd := lineEnd
		if contentEnd > lineStart && buf[contentEnd-1] == '\r' {
			contentEnd--
		}
		if bytes.Equal(buf[lineStart:contentEnd], marker) {
			return lineStart, lineEnd, true
		}

		if relNL < 0 {
			break
		}
		pos = next
	}
	return 0, 0, false
}

// merlinLastExactLineBefore returns the last complete marker line starting
// before limit.
func merlinLastExactLineBefore(buf, marker []byte, limit int) (start, end int, ok bool) {
	from := 0
	for {
		s, e, found := merlinExactLineBounds(buf, marker, from)
		if !found || s >= limit {
			break
		}
		start, end, ok = s, e, true
		if e >= len(buf) {
			break
		}
		from = e + 1
	}
	return start, end, ok
}

type merlinPostConfBlockKind uint8

const (
	merlinPostConfBlockNone merlinPostConfBlockKind = iota
	merlinPostConfBlockCurrent
	merlinPostConfBlockLegacy
)

// merlinPostConfBlock returns the ctrld-owned block bounds and format.
// It understands both the current BEGIN/END format and the legacy <= 1.5.7
// GENERATED/EOF format. Markers must occupy complete lines so shell variables,
// comments or unrelated strings containing the marker text are never claimed.
func merlinPostConfBlock(buf []byte) (start, end int, kind merlinPostConfBlockKind, ok bool) {
	begin := []byte(dnsmasq.MerlinPostConfBeginMarker)
	endMarker := []byte(dnsmasq.MerlinPostConfEndMarker)
	if blockStart, beginEnd, found := merlinExactLineBounds(buf, begin, 0); found {
		from := beginEnd
		if from < len(buf) && buf[from] == '\n' {
			from++
		}
		if _, blockEnd, foundEnd := merlinExactLineBounds(buf, endMarker, from); foundEnd {
			return blockStart, blockEnd, merlinPostConfBlockCurrent, true
		}
	}

	legacyEnd := []byte(dnsmasq.MerlinPostConfMarker)
	if legacyEndStart, legacyEndEnd, found := merlinExactLineBounds(buf, legacyEnd, 0); found {
		legacyBegin := []byte(dnsmasq.CtrldMarker)
		if legacyBeginStart, _, foundBegin := merlinLastExactLineBefore(buf, legacyBegin, legacyEndStart); foundBegin {
			return legacyBeginStart, legacyEndEnd, merlinPostConfBlockLegacy, true
		}
	}

	return 0, 0, merlinPostConfBlockNone, false
}

func merlinConsumeLineEnding(buf []byte, pos int) int {
	if pos >= len(buf) {
		return pos
	}
	if buf[pos] == '\r' {
		pos++
		if pos < len(buf) && buf[pos] == '\n' {
			pos++
		}
		return pos
	}
	if buf[pos] == '\n' {
		return pos + 1
	}
	return pos
}

func merlinBlockHasSyntheticShebang(buf []byte, start, end int) bool {
	if start < 0 || end < start || end > len(buf) {
		return false
	}
	_, _, ok := merlinExactLineBounds(
		buf[start:end],
		[]byte(dnsmasq.MerlinSyntheticShebangMarker),
		0,
	)
	return ok
}

func merlinBlockWithSyntheticShebang(block []byte) []byte {
	prefix := []byte(dnsmasq.MerlinPostConfBeginMarker + "\n")
	if !bytes.HasPrefix(block, prefix) {
		return block
	}
	out := make([]byte, 0, len(block)+len(dnsmasq.MerlinSyntheticShebangMarker)+1)
	out = append(out, prefix...)
	out = append(out, dnsmasq.MerlinSyntheticShebangMarker...)
	out = append(out, '\n')
	out = append(out, block[len(prefix):]...)
	return out
}

// merlinParsePostConf removes only ctrld-owned postconf content while preserving
// unrelated hook logic before and after it. If ctrld had to synthesize the
// leading shebang for a pre-existing hook without one, that shebang is marked
// inside ctrld's block and removed together with the block.
func merlinParsePostConf(buf []byte) []byte {
	if len(buf) == 0 {
		return nil
	}
	start, end, kind, ok := merlinPostConfBlock(buf)
	if !ok {
		return buf
	}

	syntheticShebang := kind == merlinPostConfBlockCurrent &&
		merlinBlockHasSyntheticShebang(buf, start, end)

	// Current blocks own the line ending following END. ctrld <= 1.5.7 wrote
	// its legacy wrapper with strings.Join(..., "\n"), producing three line
	// endings between the EOF marker and the previously existing hook.
	separatorCount := 1
	if kind == merlinPostConfBlockLegacy {
		separatorCount = 3
	}
	after := end
	for i := 0; i < separatorCount; i++ {
		next := merlinConsumeLineEnding(buf, after)
		if next == after {
			break
		}
		after = next
	}

	if syntheticShebang {
		const shebang = "#!/bin/sh\n"
		if start == len(shebang) && bytes.Equal(buf[:start], []byte(shebang)) {
			start = 0
		}
	}

	out := make([]byte, 0, len(buf)-(after-start))
	out = append(out, buf[:start]...)
	out = append(out, buf[after:]...)
	return out
}

// merlinUpsertPostConf replaces an existing ctrld block in place. New hooks,
// and existing hooks that do not already start with a usable shebang, receive a
// ctrld-owned synthetic shebang. The ownership marker lives inside the managed
// block so cleanup can remove that wrapper and restore the original bytes.
func merlinUpsertPostConf(buf, block []byte) []byte {
	if start, end, kind, ok := merlinPostConfBlock(buf); ok {
		if kind == merlinPostConfBlockCurrent {
			if merlinBlockHasSyntheticShebang(buf, start, end) {
				block = merlinBlockWithSyntheticShebang(block)
			}
			out := make([]byte, 0, len(buf)-(end-start)+len(block))
			out = append(out, buf[:start]...)
			out = append(out, block...)
			out = append(out, buf[end:]...)
			return out
		}

		// Legacy ctrld <= 1.5.7 wrote three separators after its EOF marker.
		after := end
		for i := 0; i < 3; i++ {
			next := merlinConsumeLineEnding(buf, after)
			if next == after {
				break
			}
			after = next
		}

		if start == 0 {
			marked := merlinBlockWithSyntheticShebang(block)
			out := make([]byte, 0, len(marked)+len(buf[after:])+16)
			out = append(out, "#!/bin/sh\n"...)
			out = append(out, marked...)
			out = append(out, '\n')
			out = append(out, buf[after:]...)
			return out
		}

		out := make([]byte, 0, len(buf)-(after-start)+len(block)+1)
		out = append(out, buf[:start]...)
		out = append(out, block...)
		if after < len(buf) {
			out = append(out, '\n')
		}
		out = append(out, buf[after:]...)
		return out
	}

	// Preserve a valid existing shebang and inject directly after it.
	if bytes.HasPrefix(buf, []byte("#!")) {
		if nl := bytes.IndexByte(buf, '\n'); nl >= 0 {
			out := make([]byte, 0, len(buf)+len(block)+1)
			out = append(out, buf[:nl+1]...)
			out = append(out, block...)
			out = append(out, '\n')
			out = append(out, buf[nl+1:]...)
			return out
		}
	}

	// Missing/empty/non-shebang hooks are still safe to extend: the synthetic
	// wrapper is explicitly marked as ctrld-owned and cleanup removes it.
	marked := merlinBlockWithSyntheticShebang(block)
	out := make([]byte, 0, len(buf)+len(marked)+16)
	out = append(out, "#!/bin/sh\n"...)
	out = append(out, marked...)
	out = append(out, '\n')
	out = append(out, buf...)
	return out
}

// atomicWriteFile replaces path only after a complete sibling temporary file
// has been written, synced, closed and chmodded. This avoids truncating a shared
// Merlin hook if JFFS fills up or a short write occurs.
func atomicWriteFile(path string, data []byte, mode os.FileMode) (err error) {
	target := path
	if info, lstatErr := os.Lstat(path); lstatErr == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err = filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
	} else if lstatErr != nil && !os.IsNotExist(lstatErr) {
		return lstatErr
	}

	writeMode := mode
	if info, statErr := os.Stat(target); statErr == nil {
		writeMode = info.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	} else if !os.IsNotExist(statErr) {
		return statErr
	}

	dir := filepath.Dir(target)
	base := filepath.Base(target)
	tmp, err := os.CreateTemp(dir, "."+base+".ctrld-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()

	if err = tmp.Chmod(writeMode); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, target); err != nil {
		return err
	}
	if err = syncParentDir(dir); err != nil {
		return err
	}
	return nil
}

func syncParentDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		if runtime.GOOS == "windows" {
			return nil
		}
		return err
	}
	return nil
}

func pathExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

func removeFileDurable(path string) error {
	err := os.Remove(path)
	if os.IsNotExist(err) {
		// The previous attempt may have unlinked the file successfully but
		// failed while syncing the directory. Re-sync even on ENOENT so a retry
		// can make that already-visible deletion durable before its journal is
		// advanced or removed.
		return syncParentDir(filepath.Dir(path))
	}
	if err != nil {
		return err
	}
	return syncParentDir(filepath.Dir(path))
}

// waitDirExists waits until the specified directory exists, polling its existence every second.
func waitDirExists(dir string) {
	for {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			return
		}
		time.Sleep(time.Second)
	}
}
