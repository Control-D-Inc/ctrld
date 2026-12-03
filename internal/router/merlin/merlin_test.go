package merlin

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/router/dnsmasq"
)

func legacyMerlinPostConf(orig string) string {
	generated := strings.Join([]string{
		dnsmasq.CtrldMarker,
		"#!/bin/sh",
		"echo ctrld-legacy",
	}, "\n")
	return strings.Join([]string{
		generated,
		"\n",
		dnsmasq.MerlinPostConfMarker,
		"\n",
		orig,
	}, "\n")
}

func Test_merlinParsePostConf(t *testing.T) {
	origContent := "# foo"

	tests := []struct {
		name     string
		data     string
		expected string
	}{
		{"empty", "", ""},
		{"no ctrld", origContent, origContent},
		{"ctrld with data", legacyMerlinPostConf(origContent), origContent},
		{"ctrld without data", legacyMerlinPostConf(""), ""},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			//t.Parallel()
			if got := merlinParsePostConf([]byte(tc.data)); !bytes.Equal(got, []byte(tc.expected)) {
				t.Errorf("unexpected result, want: %q, got: %q", tc.expected, string(got))
			}
		})
	}
}

func Test_merlinParsePostConfMarkedBlock(t *testing.T) {
	input := "#!/bin/sh\n# BEGIN ctrld\necho ctrld\n# END ctrld\n\necho custom\n"
	want := "#!/bin/sh\n\necho custom\n"

	if got := string(merlinParsePostConf([]byte(input))); got != want {
		t.Fatalf("unexpected result, want %q, got %q", want, got)
	}
}

func Test_merlinUpsertPostConfPreservesExistingContent(t *testing.T) {
	orig := []byte("#!/bin/sh\n\necho before\necho after\n")
	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")

	got := merlinUpsertPostConf(orig, block)

	if bytes.Count(got, []byte(dnsmasq.MerlinPostConfBeginMarker)) != 1 {
		t.Fatalf("expected exactly one ctrld block, got:\n%s", got)
	}
	if !bytes.Contains(got, []byte("echo before\necho after")) {
		t.Fatalf("existing hook content was not preserved:\n%s", got)
	}
	if !bytes.HasPrefix(got, []byte("#!/bin/sh\n")) {
		t.Fatalf("existing shebang was not preserved:\n%s", got)
	}

	gotAgain := merlinUpsertPostConf(got, block)
	if !bytes.Equal(got, gotAgain) {
		t.Fatalf("upsert is not idempotent:\nfirst:\n%s\nsecond:\n%s", got, gotAgain)
	}
}

func Test_merlinPostConfDoesNotExitHostHook(t *testing.T) {
	if strings.Contains(dnsmasq.MerlinPostConfTmpl, "exit 0") {
		t.Fatal("ctrld postconf block must not terminate the enclosing Merlin hook")
	}
	trimmed := strings.TrimSpace(dnsmasq.MerlinPostConfTmpl)
	if !strings.HasPrefix(trimmed, "(\n") || !strings.HasSuffix(trimmed, "\n)") {
		t.Fatal("ctrld postconf block must run in a newline-delimited subshell to isolate shared-hook variables")
	}
	if strings.Contains(dnsmasq.MerlinPostConfTmpl, `\nconfig_file`) {
		t.Fatal("raw Merlin postconf template must contain a real newline, not a literal \\n escape")
	}
}

func Test_merlinLegacyMigrationPreservesPrependedContent(t *testing.T) {
	legacy := "echo addon-before\n" + legacyMerlinPostConf("echo addon-after")
	block := []byte("# BEGIN ctrld\necho ctrld-new\n# END ctrld")

	got := string(merlinUpsertPostConf([]byte(legacy), block))
	want := "echo addon-before\n# BEGIN ctrld\necho ctrld-new\n# END ctrld\necho addon-after"
	if got != want {
		t.Fatalf("legacy migration changed unrelated content or position:\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func Test_merlinUpsertPostConfKeepsExistingBlockPosition(t *testing.T) {
	input := []byte("#!/bin/sh\n\necho addon-before\n# BEGIN ctrld\necho old\n# END ctrld\necho addon-after\n")
	block := []byte("# BEGIN ctrld\necho new\n# END ctrld")

	got := string(merlinUpsertPostConf(input, block))
	want := "#!/bin/sh\n\necho addon-before\n# BEGIN ctrld\necho new\n# END ctrld\necho addon-after\n"
	if got != want {
		t.Fatalf("managed block moved relative to addon content:\nwant:\n%s\ngot:\n%s", want, got)
	}
}

func Test_merlinParsePostConfPreservesLegacyPrefixAndSuffix(t *testing.T) {
	input := "echo addon-before\n" + legacyMerlinPostConf("echo addon-after")
	want := "echo addon-before\necho addon-after"

	if got := string(merlinParsePostConf([]byte(input))); got != want {
		t.Fatalf("legacy cleanup changed unrelated content:\nwant: %q\ngot:  %q", want, got)
	}
}

func Test_cleanupDnsmasqPostconfPreservesPreexistingStub(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.postconf")
	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	installed := merlinUpsertPostConf([]byte("#!/bin/sh\n"), block)
	if err := os.WriteFile(path, installed, 0750); err != nil {
		t.Fatal(err)
	}

	if err := cleanupDnsmasqPostconf(path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("pre-existing hook stub was removed: %v", err)
	}
	if string(got) != "#!/bin/sh\n" {
		t.Fatalf("unexpected restored stub: %q", got)
	}
}

func Test_cleanupDnsmasqPostconfLeavesEmptyPathWhenCtrldCreatedHook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.postconf")
	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	if err := os.WriteFile(path, merlinUpsertPostConf(nil, block), 0750); err != nil {
		t.Fatal(err)
	}

	if err := cleanupDnsmasqPostconf(path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cleanup removed shared hook path: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("unexpected cleaned ctrld-created hook: %q", got)
	}
}

func Test_atomicWriteFilePreservesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "dnsmasq.postconf")
	if err := os.WriteFile(target, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}

	if err := atomicWriteFile(link, []byte("new"), 0750); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("atomicWriteFile replaced the symlink instead of its target")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new" {
		t.Fatalf("target content = %q, want %q", got, "new")
	}
}

func Test_merlinPostConfMarkersMustBeCompleteLines(t *testing.T) {
	input := []byte("#!/bin/sh\npattern='# BEGIN ctrld'\nend='# END ctrld'\necho untouched\n")
	if _, _, _, ok := merlinPostConfBlock(input); ok {
		t.Fatal("marker substrings inside unrelated shell lines must not be treated as ctrld ownership")
	}
	if got := merlinParsePostConf(input); !bytes.Equal(got, input) {
		t.Fatalf("unrelated hook content changed:\nwant: %q\ngot:  %q", input, got)
	}
}

func Test_merlinLegacyMarkersMustBeCompleteLines(t *testing.T) {
	input := []byte("#!/bin/sh\nheader='# GENERATED BY ctrld - DO NOT MODIFY'\neof='# GENERATED BY ctrld - EOF'\necho untouched\n")
	if _, _, _, ok := merlinPostConfBlock(input); ok {
		t.Fatal("legacy marker substrings inside unrelated shell lines must not be treated as ctrld ownership")
	}
	if got := merlinParsePostConf(input); !bytes.Equal(got, input) {
		t.Fatalf("unrelated legacy-like hook content changed:\nwant: %q\ngot:  %q", input, got)
	}
}

func Test_merlinPostConfRoundTripRestoresOriginalBytes(t *testing.T) {
	tests := [][]byte{
		nil,
		[]byte("\n\n"),
		[]byte("echo no-shebang\n"),
		[]byte("#!/bin/sh"),
		[]byte("#!/bin/sh\n"),
		[]byte("#!/bin/sh\n\necho custom\n"),
		[]byte("#!/bin/sh\n# comment\necho one\necho two\n"),
		[]byte("#!/bin/sh\r\n\r\necho crlf\r\n"),
	}

	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	for _, orig := range tests {
		installed := merlinUpsertPostConf(orig, block)
		cleaned := merlinParsePostConf(installed)
		if !bytes.Equal(cleaned, orig) {
			t.Fatalf("setup/cleanup did not restore original bytes:\norig: %q\ninstalled: %q\ncleaned: %q", orig, installed, cleaned)
		}
	}
}

func Test_merlinLegacyCleanupRestoresShebangAtByteZero(t *testing.T) {
	orig := "#!/bin/sh\necho original\n"
	legacy := legacyMerlinPostConf(orig)
	got := merlinParsePostConf([]byte(legacy))
	if string(got) != orig {
		t.Fatalf("legacy cleanup did not restore original hook exactly:\nwant: %q\ngot:  %q", orig, got)
	}
	if !bytes.HasPrefix(got, []byte("#!")) {
		t.Fatalf("restored hook lost shebang at byte zero: %q", got)
	}
}

func Test_merlinSyntheticShebangIsOwnedAndReversible(t *testing.T) {
	orig := []byte("echo third-party-without-shebang\n")
	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	installed := merlinUpsertPostConf(orig, block)

	if !bytes.HasPrefix(installed, []byte("#!/bin/sh\n")) {
		t.Fatalf("synthetic shebang missing: %q", installed)
	}
	if !bytes.Contains(installed, []byte(dnsmasq.MerlinSyntheticShebangMarker)) {
		t.Fatalf("synthetic shebang ownership marker missing: %q", installed)
	}
	if got := merlinParsePostConf(installed); !bytes.Equal(got, orig) {
		t.Fatalf("cleanup did not restore original bytes:\nwant: %q\ngot:  %q", orig, got)
	}
}

func Test_merlinLegacyEmptyHookCanBeReinstalled(t *testing.T) {
	legacy := []byte(legacyMerlinPostConf(""))
	clean := merlinParsePostConf(legacy)
	if len(clean) != 0 {
		t.Fatalf("legacy cleanup = %q, want empty hook", clean)
	}

	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	reinstalled := merlinUpsertPostConf(clean, block)
	if !bytes.HasPrefix(reinstalled, []byte("#!/bin/sh\n")) ||
		!bytes.Contains(reinstalled, []byte(dnsmasq.MerlinSyntheticShebangMarker)) {
		t.Fatalf("empty legacy hook was not safely reinstalled: %q", reinstalled)
	}
	if got := merlinParsePostConf(reinstalled); len(got) != 0 {
		t.Fatalf("reinstalled hook did not round-trip to empty: %q", got)
	}
}

func Test_writeMerlinHookUpdatesPreflightsAllPaths(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "dnsmasq.postconf")
	second := filepath.Join(dir, "dnsmasq-sdn.postconf")
	orig := []byte("#!/bin/sh\necho untouched\n")
	if err := os.WriteFile(first, orig, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(second, 0755); err != nil {
		t.Fatal(err)
	}

	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	if err := writeMerlinHookUpdates([]string{first, second}, block); err == nil {
		t.Fatal("expected second-path preflight error")
	}
	got, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("first hook changed before second path passed preflight:\nwant: %q\ngot:  %q", orig, got)
	}
}

func Test_writeMerlinHookUpdatesRollsBackPartialWrites(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "dnsmasq.postconf")
	second := filepath.Join(dir, "dnsmasq-sdn.postconf")
	orig := []byte("#!/bin/sh\necho original\n")
	if err := os.WriteFile(first, orig, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("#!/bin/sh\necho second\n"), 0750); err != nil {
		t.Fatal(err)
	}

	writes := 0
	writeFile := func(path string, data []byte, mode os.FileMode) error {
		writes++
		if writes == 2 {
			return os.ErrPermission
		}
		return atomicWriteFile(path, data, mode)
	}

	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	if err := writeMerlinHookUpdatesWith([]string{first, second}, block, writeFile); err == nil {
		t.Fatal("expected second write failure")
	}
	got, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, orig) {
		t.Fatalf("first hook was not rolled back:\nwant: %q\ngot:  %q", orig, got)
	}
}

func Test_revalidateMerlinHookUpdateDetectsContentChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.postconf")
	orig := []byte("#!/bin/sh\necho original\n")
	if err := os.WriteFile(path, orig, 0750); err != nil {
		t.Fatal(err)
	}
	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	update, err := prepareMerlinHookUpdate(path, block)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho changed\n"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := revalidateMerlinHookUpdate(update); err == nil {
		t.Fatal("expected revalidation failure after content change")
	}
}

func Test_revalidateMerlinHookUpdateDetectsAppearedPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.postconf")
	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	update, err := prepareMerlinHookUpdate(path, block)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho addon\n"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := revalidateMerlinHookUpdate(update); err == nil {
		t.Fatal("expected revalidation failure when a missing hook appears")
	}
}

func Test_revalidateMerlinHookUpdateDetectsDisappearedPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.postconf")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0750); err != nil {
		t.Fatal(err)
	}
	block := []byte("# BEGIN ctrld\necho managed\n# END ctrld")
	update, err := prepareMerlinHookUpdate(path, block)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := revalidateMerlinHookUpdate(update); err == nil {
		t.Fatal("expected revalidation failure when a hook disappears")
	}
}

func Test_atomicWriteFilePreservesExistingMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits are not preserved by Windows filesystems")
	}
	for _, mode := range []os.FileMode{0700, 0770} {
		t.Run(mode.String(), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dnsmasq.postconf")
			if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			// os.WriteFile is subject to the process umask; set the fixture mode
			// explicitly so the assertion tests atomicWriteFile rather than the
			// runner's umask.
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			if err := atomicWriteFile(path, []byte("new"), 0750); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != mode.Perm() {
				t.Fatalf("mode = %v, want %v", got, mode.Perm())
			}
		})
	}
}

func Test_dnsmasqConfigUsesCtrld(t *testing.T) {
	good := func(server string) string {
		return strings.Join([]string{
			"no-resolv",
			server,
			"add-mac",
			"add-subnet=32,128",
			"cache-size=0",
			"",
		}, "\n")
	}

	tests := []struct {
		name    string
		ip      string
		port    int
		content string
		want    bool
	}{
		{
			name:    "wildcard listener maps to loopback",
			ip:      "0.0.0.0",
			port:    5354,
			content: good("server=127.0.0.1#5354"),
			want:    true,
		},
		{
			name:    "explicit listener",
			ip:      "127.0.0.2",
			port:    5355,
			content: good("server=127.0.0.2#5355"),
			want:    true,
		},
		{
			name:    "wrong upstream",
			ip:      "0.0.0.0",
			port:    5354,
			content: good("server=1.1.1.1#53"),
			want:    false,
		},
		{
			name: "additional server bypass",
			ip:   "0.0.0.0",
			port: 5354,
			content: good("server=127.0.0.1#5354") +
				"server=1.1.1.1#53\n",
			want: false,
		},
		{
			name: "servers file bypass",
			ip:   "0.0.0.0",
			port: 5354,
			content: good("server=127.0.0.1#5354") +
				"servers-file=/tmp/resolv.dnsmasq\n",
			want: false,
		},
		{
			name: "resolv file bypass",
			ip:   "0.0.0.0",
			port: 5354,
			content: good("server=127.0.0.1#5354") +
				"resolv-file=/tmp/resolv.conf\n",
			want: false,
		},
		{
			name: "conf file include is allowed",
			ip:   "0.0.0.0",
			port: 5354,
			content: good("server=127.0.0.1#5354") +
				"conf-file=/jffs/configs/extra-dnsmasq.conf\n",
			want: true,
		},
		{
			name: "conf dir include is allowed",
			ip:   "0.0.0.0",
			port: 5354,
			content: good("server=127.0.0.1#5354") +
				"conf-dir=/jffs/configs/dnsmasq.d\n",
			want: true,
		},
		{
			name: "conf script include is allowed",
			ip:   "0.0.0.0",
			port: 5354,
			content: good("server=127.0.0.1#5354") +
				"conf-script=/jffs/scripts/dnsmasq-extra.sh\n",
			want: true,
		},
		{
			// Hook content after ctrld's block can add domain servers. 1.5.x
			// worked with them, so they must not fail Setup.
			name: "domain server added after ctrld's block",
			ip:   "0.0.0.0",
			port: 5354,
			content: good("server=127.0.0.1#5354") +
				"server=/corp.example/192.0.2.1\n",
			want: true,
		},
		{
			name: "default server added after ctrld's block",
			ip:   "0.0.0.0",
			port: 5354,
			content: good("server=127.0.0.1#5354") +
				"server=192.0.2.1\n",
			want: false,
		},
		{
			name:    "missing metadata directives",
			ip:      "0.0.0.0",
			port:    5354,
			content: "no-resolv\nserver=127.0.0.1#5354\ncache-size=0\n",
			want:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "dnsmasq.conf")
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			m := New(&ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{
				"0": {IP: tc.ip, Port: tc.port},
			}})
			got, err := m.dnsmasqConfigUsesCtrld(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("dnsmasqConfigUsesCtrld() = %v, want %v", got, tc.want)
			}
		})
	}
}

func Test_cleanupPreparationRevalidatesBeforeWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.postconf")
	managed := []byte("#!/bin/sh\n# BEGIN ctrld\necho managed\n# END ctrld\necho addon\n")
	if err := os.WriteFile(path, managed, 0750); err != nil {
		t.Fatal(err)
	}
	update, err := prepareMerlinHookCleanup(path)
	if err != nil {
		t.Fatal(err)
	}
	if update == nil {
		t.Fatal("expected cleanup update")
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho addon-changed\n"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := revalidateMerlinHookUpdate(*update); err == nil {
		t.Fatal("expected cleanup revalidation failure after external modification")
	}
}

func Test_removeFileDurableAllowsRetryAfterFileAlreadyGone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "already-gone")
	if err := removeFileDurable(path); err != nil {
		t.Fatalf("durability retry for absent file failed: %v", err)
	}
}

func Test_merlinPostConfValidatesCtrldPidOwnership(t *testing.T) {
	for _, want := range []string{
		`case "$pid" in`,
		`[ -r "/proc/${pid}/cmdline" ]`,
		`tr '\000' '\n'`,
		`ctrld|*/ctrld)`,
		`ctrld_running=1`,
		`if [ "$ctrld_running" -eq 1 ]; then`,
	} {
		if !strings.Contains(dnsmasq.MerlinPostConfTmpl, want) {
			t.Fatalf("Merlin postconf is missing ctrld PID ownership check %q", want)
		}
	}
	if strings.Contains(dnsmasq.MerlinPostConfTmpl, `[ -f "/proc/${pid}/cmdline" ]; then`) {
		t.Fatal("Merlin postconf must not treat PID existence alone as ctrld ownership")
	}
}

func Test_removeLegacyDnsmasqCopies(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"dnsmasq.conf", "dnsmasq-1.conf", "dnsmasq.conf.add", "dnsmasq-2.conf"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// dnsmasq-3.conf has no file: a missing copy is not an error.
	errs := removeLegacyDnsmasqCopies(dir, []string{"/etc/dnsmasq-1.conf", "/etc/dnsmasq-3.conf"})
	if len(errs) != 0 {
		t.Fatalf("errors = %v", errs)
	}
	for name, want := range map[string]bool{
		"dnsmasq.conf":     false,
		"dnsmasq-1.conf":   false,
		"dnsmasq.conf.add": true, // user file
		"dnsmasq-2.conf":   true, // not an active instance
	} {
		exists, err := pathExists(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if exists != want {
			t.Errorf("%s exists = %v, want %v", name, exists, want)
		}
	}
}

func Test_publishMainDnsmasqFallbackRefusesExistingConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dnsmasq.conf")
	state := filepath.Join(dir, ".fallback")
	if err := os.WriteFile(path, []byte("user"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := publishMainDnsmasqFallback(path, state, []byte("ctrld")); err == nil {
		t.Fatal("published over a config ctrld did not create")
	}
	if got, _ := os.ReadFile(path); string(got) != "user" {
		t.Errorf("user config = %q, want it unchanged", got)
	}
	if exists, _ := pathExists(state); exists {
		t.Error("fallback state written for a config ctrld does not own")
	}
}

func Test_publishAndRemoveMainDnsmasqFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dnsmasq.conf")
	state := filepath.Join(dir, ".fallback")
	if err := publishMainDnsmasqFallback(path, state, []byte("ctrld")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "ctrld" {
		t.Fatalf("fallback = %q", got)
	}
	if exists, _ := pathExists(state); !exists {
		t.Fatal("fallback state missing")
	}
	if err := removeOwnedFallback(path, state); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, state} {
		if exists, _ := pathExists(p); exists {
			t.Errorf("%s still exists", p)
		}
	}
	// A second cleanup after both are gone succeeds.
	if err := removeOwnedFallback(path, state); err != nil {
		t.Fatal(err)
	}
}

func Test_reconcilePreviousIntegration(t *testing.T) {
	old := reconcileRetryDelay
	reconcileRetryDelay = 0
	t.Cleanup(func() { reconcileRetryDelay = old })

	tests := []struct {
		name    string
		errs    []error
		calls   int
		wantErr bool
	}{
		{"success", []error{nil}, 1, false},
		{"transient router error recovers", []error{routerState(errors.New("restart_dnsmasq")), nil}, 2, false},
		{"persistent router error stops ctrld", []error{routerState(errors.New("nvram"))}, 3, true},
		{"file leftover is logged and ctrld continues", []error{errors.New("remove /jffs/configs/dnsmasq.conf: permission denied")}, 3, false},
		{"router error wrapped with file errors still stops ctrld",
			[]error{routerState(errors.Join(errors.New("hook"), errors.New("restart_dnsmasq")))}, 3, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			err := reconcilePreviousIntegration(func() error {
				i := calls
				if i >= len(tc.errs) {
					i = len(tc.errs) - 1
				}
				calls++
				return tc.errs[i]
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if calls != tc.calls {
				t.Errorf("cleanup calls = %d, want %d", calls, tc.calls)
			}
		})
	}
}

// stubDnsmasqRestart replaces the router commands used by restartDNSMasq.
// rcService is called on every rc_service read; sleeps counts poll pauses.
func stubDnsmasqRestart(t *testing.T, rcService func() (string, error), running func() bool) (restarts, sleeps *int) {
	t.Helper()
	oldRun, oldRead, oldRunning, oldSleep := runServiceRestartDNSMasq, readRCService, dnsmasqRunning, dnsmasqPollSleep
	t.Cleanup(func() {
		runServiceRestartDNSMasq, readRCService, dnsmasqRunning, dnsmasqPollSleep = oldRun, oldRead, oldRunning, oldSleep
	})
	restarts, sleeps = new(int), new(int)
	runServiceRestartDNSMasq = func() ([]byte, error) { *restarts++; return []byte("\nDone.\n"), nil }
	readRCService = rcService
	dnsmasqRunning = running
	dnsmasqPollSleep = func(time.Duration) { *sleeps++ }
	return restarts, sleeps
}

func Test_restartDNSMasqWaitsForQueuedRestart(t *testing.T) {
	reads := 0
	// The firmware keeps restart_dnsmasq queued for three reads, as on a
	// GT-AX6000 where "service restart_dnsmasq; nvram get rc_service" still
	// prints restart_dnsmasq.
	restarts, sleeps := stubDnsmasqRestart(t, func() (string, error) {
		reads++
		if reads <= 3 {
			return "restart_dnsmasq", nil
		}
		return "", nil
	}, func() bool { return true })

	if err := restartDNSMasq(); err != nil {
		t.Fatal(err)
	}
	if *restarts != 1 {
		t.Fatalf("restarts = %d, want 1", *restarts)
	}
	if reads != 4 || *sleeps != 3 {
		t.Fatalf("reads = %d, sleeps = %d; want 4 and 3", reads, *sleeps)
	}
}

func Test_restartDNSMasqWaitsForDnsmasqProcess(t *testing.T) {
	checks := 0
	_, sleeps := stubDnsmasqRestart(t, func() (string, error) { return "", nil }, func() bool {
		checks++
		return checks > 2
	})
	if err := restartDNSMasq(); err != nil {
		t.Fatal(err)
	}
	if *sleeps != 2 {
		t.Fatalf("sleeps = %d, want 2", *sleeps)
	}
}

func Test_restartDNSMasqIgnoresOtherQueuedEvents(t *testing.T) {
	_, sleeps := stubDnsmasqRestart(t, func() (string, error) { return "restart_firewall", nil }, func() bool { return true })
	if err := restartDNSMasq(); err != nil {
		t.Fatal(err)
	}
	if *sleeps != 0 {
		t.Fatalf("sleeps = %d, want 0", *sleeps)
	}
}

func Test_restartDNSMasqTimesOut(t *testing.T) {
	_, sleeps := stubDnsmasqRestart(t, func() (string, error) { return "restart_dnsmasq", nil }, func() bool { return true })
	err := restartDNSMasq()
	if err == nil || !strings.Contains(err.Error(), "did not finish") {
		t.Fatalf("err = %v, want timeout", err)
	}
	if *sleeps != dnsmasqRestartPolls {
		t.Fatalf("sleeps = %d, want %d", *sleeps, dnsmasqRestartPolls)
	}
}

func Test_restartDNSMasqReturnsRCServiceReadError(t *testing.T) {
	stubDnsmasqRestart(t, func() (string, error) { return "", errors.New("nvram failed") }, func() bool { return true })
	if err := restartDNSMasq(); err == nil || !strings.Contains(err.Error(), "nvram failed") {
		t.Fatalf("err = %v, want nvram error", err)
	}
}

func Test_rcServicePending(t *testing.T) {
	tests := []struct {
		rc   string
		want bool
	}{
		{"", false},
		{"restart_dnsmasq", true},
		{"restart_firewall;restart_dnsmasq", true},
		{"restart_dnsmasq 1", true},
		{"restart_dnsmasq_sdn", false},
		{"start_dnsmasq", false},
	}
	for _, tc := range tests {
		if got := rcServicePending(tc.rc, "restart_dnsmasq"); got != tc.want {
			t.Errorf("rcServicePending(%q) = %v, want %v", tc.rc, got, tc.want)
		}
	}
}

func Test_waitDnsmasqConfigUsesCtrldSeesLateRewrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.conf")
	// The firmware's own config, before the postconf hook ran.
	if err := os.WriteFile(path, []byte("no-resolv\nservers-file=/tmp/resolv.dnsmasq\n"), 0600); err != nil {
		t.Fatal(err)
	}
	stubDnsmasqRestart(t, func() (string, error) { return "", nil }, func() bool { return true })
	sleeps := 0
	dnsmasqPollSleep = func(time.Duration) {
		sleeps++
		if sleeps == 2 {
			hooked := "no-resolv\nserver=127.0.0.1#5354\nadd-mac\nadd-subnet=32,128\ncache-size=0\n"
			if err := os.WriteFile(path, []byte(hooked), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	m := New(&ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{"0": {IP: "0.0.0.0", Port: 5354}}})
	ok, err := m.waitDnsmasqConfigUsesCtrld(path)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("late hook rewrite was not seen; ctrld would fall back to the full config copy")
	}
}

func Test_waitDnsmasqConfigUsesCtrldGivesUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dnsmasq.conf")
	if err := os.WriteFile(path, []byte("no-resolv\nserver=1.1.1.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, sleeps := stubDnsmasqRestart(t, func() (string, error) { return "", nil }, func() bool { return true })
	m := New(&ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{"0": {IP: "0.0.0.0", Port: 5354}}})
	ok, err := m.waitDnsmasqConfigUsesCtrld(path)
	if err != nil || ok {
		t.Fatalf("ok = %v, err = %v; want false, nil", ok, err)
	}
	if *sleeps != dnsmasqConfigPolls {
		t.Fatalf("sleeps = %d, want %d", *sleeps, dnsmasqConfigPolls)
	}
}
