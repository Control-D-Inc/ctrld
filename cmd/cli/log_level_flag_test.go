package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/viper"

	"github.com/Control-D-Inc/ctrld"
)

// saveLogLevelGlobals restores every global that the log level tests change.
func saveLogLevelGlobals(t *testing.T) {
	t.Helper()
	origLogPath, origLogLevelFlag, origVerbose, origSilent := logPath, logLevelFlag, verbose, silent
	origCdUID, origHomedir, origCfg := cdUID, homedir, cfg
	origMainLog, origProxyLog := mainLog.Load(), ctrld.ProxyLogger.Load()
	origLevel := zerolog.GlobalLevel()
	origConsoleWriter := consoleWriter
	consoleWriter = zerolog.NewConsoleWriter(func(w *zerolog.ConsoleWriter) { w.Out = io.Discard })
	t.Cleanup(func() {
		closeStartLogFile()
		consoleWriter = origConsoleWriter
		logPath, logLevelFlag, verbose, silent = origLogPath, origLogLevelFlag, origVerbose, origSilent
		cdUID, homedir, cfg = origCdUID, origHomedir, origCfg
		mainLog.Store(origMainLog)
		ctrld.ProxyLogger.Store(origProxyLog)
		zerolog.SetGlobalLevel(origLevel)
	})
	if origMainLog == nil {
		discard := zerolog.New(io.Discard)
		mainLog.Store(&discard)
	}
}

func TestProcessLogAndCacheFlagsLogLevel(t *testing.T) {
	saveLogLevelGlobals(t)
	tests := []struct {
		name        string
		logPath     string
		flag        string
		configLevel string
		want        string
	}{
		{"--log alone keeps debug", "/tmp/ctrld.log", "", "", "debug"},
		{"--log-level sets the level of --log", "/tmp/ctrld.log", "notice", "", "notice"},
		{"config log_level wins over --log-level", "/tmp/ctrld.log", "notice", "debug", "debug"},
		{"config log_level stays without the flag", "/tmp/ctrld.log", "", "warn", "warn"},
		{"--log-level without --log", "", "error", "", "error"},
		{"nothing set stays empty", "", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logPath, logLevelFlag = tc.logPath, tc.flag
			c := &ctrld.Config{}
			c.Service.LogLevel = tc.configLevel
			processLogAndCacheFlags(viper.New(), c)
			if c.Service.LogLevel != tc.want {
				t.Fatalf("log_level = %q, want %q", c.Service.LogLevel, tc.want)
			}
		})
	}
}

func TestValidateLogLevelFlag(t *testing.T) {
	saveLogLevelGlobals(t)

	t.Run("valid values proceed", func(t *testing.T) {
		exitCode, _ := stubProvisionGlobals(t)
		for _, level := range append([]string{""}, validLogLevels...) {
			logLevelFlag = level
			if !validateLogLevelFlag(nil) {
				t.Errorf("validateLogLevelFlag() = false for %q, want true", level)
			}
		}
		if *exitCode != -1 {
			t.Errorf("provisionExit called with %d, want no exit", *exitCode)
		}
	})

	t.Run("invalid value is classified before the service installs", func(t *testing.T) {
		exitCode, _ := stubProvisionGlobals(t)
		logLevelFlag = "notcie"
		notified := false
		if validateLogLevelFlag(func() { notified = true }) {
			t.Fatal("validateLogLevelFlag() = true, want false")
		}
		if !notified {
			t.Error("notify not called")
		}
		if *exitCode != provisionExitCodeForCode[provisionCodeInvalidFlagCombination] {
			t.Errorf("exit = %d, want %d", *exitCode, provisionExitCodeForCode[provisionCodeInvalidFlagCombination])
		}
		r, err := readProvisionResult()
		if err != nil {
			t.Fatalf("no provision result written: %v", err)
		}
		if !strings.Contains(r.Message, "--log-level") || !strings.Contains(r.Message, "notice") {
			t.Errorf("message = %q, want the flag and the valid levels", r.Message)
		}
	})
}

const (
	queryLine  = "QUERY: 127.0.0.1:5353 -> listener.0: A example.com"
	noticeLine = "notice line that support needs"
)

// writeQueryAndNotice logs a query line at info, the level of the QUERY lines
// in dns_proxy.go, and one line at notice.
func writeQueryAndNotice() {
	logger := mainLog.Load()
	logger.Info().Msg(queryLine)
	logger.Notice().Msg(noticeLine)
}

func TestLogLevelFlagKeepsQueriesOutOfLogPathFile(t *testing.T) {
	tests := []struct {
		name      string
		flag      string
		verbose   int
		wantQuery bool
	}{
		{"default --log logs queries", "", 0, true},
		{"--log-level notice drops queries", "notice", 0, false},
		{"-v wins over --log-level", "notice", 1, true},
		{"-vv wins over --log-level", "notice", 2, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			saveLogLevelGlobals(t)
			stubHeaderSnapshotSources(t)
			path := filepath.Join(t.TempDir(), "ctrld.log")
			logPath, logLevelFlag, verbose, silent = path, tc.flag, tc.verbose, false
			cfg = ctrld.Config{}
			processLogAndCacheFlags(viper.New(), &cfg)
			initLoggingWithBackup(false)

			writeQueryAndNotice()
			closeStartLogFile()

			text := readLogText(t, path)
			if got := strings.Contains(text, queryLine); got != tc.wantQuery {
				t.Fatalf("query line in %s = %v, want %v:\n%s", filepath.Base(path), got, tc.wantQuery, text)
			}
			if !strings.Contains(text, noticeLine) {
				t.Fatalf("notice line missing:\n%s", text)
			}
		})
	}
}

func TestLogLevelFlagKeepsQueriesOutOfInternalLog(t *testing.T) {
	tests := []struct {
		name        string
		flag        string
		configLevel string
		wantQuery   bool
	}{
		{"internal logging keeps debug without the flag", "", "", true},
		{"config log_level alone does not change the internal logs", "", "notice", true},
		{"--log-level notice drops queries", "notice", "", false},
		{"config log_level wins over --log-level", "notice", "debug", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			saveLogLevelGlobals(t)
			stubHeaderSnapshotSources(t)
			dir := t.TempDir()
			homedir, cdUID = dir, "test-uid"
			logPath, logLevelFlag, verbose, silent = "", tc.flag, 0, false

			p := &prog{cfg: &ctrld.Config{}}
			p.cfg.Service.LogLevel = tc.configLevel
			processLogAndCacheFlags(viper.New(), p.cfg)
			p.initInternalLogging(nil)
			t.Cleanup(func() {
				p.internalLogWriter.closeLogFile()
				p.internalJournalWriter.closeLogFile()
			})

			writeQueryAndNotice()

			text := rotatingFileTestContent(t, filepath.Join(dir, logFileName))
			if got := strings.Contains(text, queryLine); got != tc.wantQuery {
				t.Fatalf("query line in the internal log = %v, want %v:\n%s", got, tc.wantQuery, text)
			}
			if !strings.Contains(text, noticeLine) {
				t.Fatalf("notice line missing:\n%s", text)
			}
		})
	}
}

func readLogText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestAPILogLevelReplacesSavedLevel runs the logging steps of a --cd start
// whose config on disk holds the log_level an earlier ctrld saved: logging
// starts with that level, then the API config arrives with none, so
// --log-level gives the level.
func TestAPILogLevelReplacesSavedLevel(t *testing.T) {
	tests := []struct {
		name       string
		savedLevel string
		flag       string
		verbose    int
		wantQuery  bool
	}{
		{"saved debug gives way to --log-level notice", "debug", "notice", 0, false},
		{"saved info gives way to --log-level notice", "info", "notice", 0, false},
		{"-vv still wins", "debug", "notice", 2, true},
		{"no flag keeps the debug default", "debug", "", 0, true},
		{"saved notice stays notice", "notice", "notice", 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			saveLogLevelGlobals(t)
			stubHeaderSnapshotSources(t)
			path := filepath.Join(t.TempDir(), "ctrld.log")
			logPath, logLevelFlag, verbose, silent = path, tc.flag, tc.verbose, false
			cdUID = "test-uid"

			// The config on disk, as an earlier run wrote it.
			cfg = ctrld.Config{}
			cfg.Service.LogPath = path
			cfg.Service.LogLevel = tc.savedLevel
			processLogAndCacheFlags(viper.New(), &cfg)
			p := &prog{cfg: &cfg}
			initLoggingWithBackup(false)
			oldLogPath, oldLogLevel := cfg.Service.LogPath, cfg.Service.LogLevel

			// The API config replaces it and has no log_level.
			cfg = ctrld.Config{}
			processLogAndCacheFlags(viper.New(), &cfg)
			p.applyAPILogConfig(oldLogPath, oldLogLevel)

			writeQueryAndNotice()
			closeStartLogFile()

			text := readLogText(t, path)
			if got := strings.Contains(text, queryLine); got != tc.wantQuery {
				t.Fatalf("query line in %s = %v, want %v:\n%s", filepath.Base(path), got, tc.wantQuery, text)
			}
			if !strings.Contains(text, noticeLine) {
				t.Fatalf("notice line missing:\n%s", text)
			}
		})
	}
}

// TestAPILogLevelReplacesSavedLevelInternalLog is the same start without
// --log: the internal debug stream follows the level of the API config.
func TestAPILogLevelReplacesSavedLevelInternalLog(t *testing.T) {
	saveLogLevelGlobals(t)
	stubHeaderSnapshotSources(t)
	dir := t.TempDir()
	homedir, cdUID = dir, "test-uid"
	logPath, logLevelFlag, verbose, silent = "", "notice", 0, false

	cfg = ctrld.Config{}
	cfg.Service.LogLevel = "debug"
	processLogAndCacheFlags(viper.New(), &cfg)
	p := &prog{cfg: &cfg}
	p.initInternalLogging(nil)
	t.Cleanup(func() {
		p.internalLogWriter.closeLogFile()
		p.internalJournalWriter.closeLogFile()
	})
	oldLogPath, oldLogLevel := cfg.Service.LogPath, cfg.Service.LogLevel

	cfg = ctrld.Config{}
	processLogAndCacheFlags(viper.New(), &cfg)
	p.applyAPILogConfig(oldLogPath, oldLogLevel)

	writeQueryAndNotice()

	text := rotatingFileTestContent(t, filepath.Join(dir, logFileName))
	if strings.Contains(text, queryLine) {
		t.Fatalf("query line in the internal log:\n%s", text)
	}
	if !strings.Contains(text, noticeLine) {
		t.Fatalf("notice line missing:\n%s", text)
	}
}
