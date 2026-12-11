package merlin

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

const testSharedHook = "#!/bin/sh\n/jffs/scripts/addon.sh dnsmasqconf \"$1\" # addon\n"

func testCtrldBlock() []byte {
	return []byte("# BEGIN ctrld\necho managed\n# END ctrld")
}

// setupSymlinkedSdnHook creates dnsmasq.postconf as a regular file and
// dnsmasq-sdn.postconf as a relative symlink to it, the layout some users
// created to send Guest Network Pro / SDN networks through ctrld before 1.5.12.
func setupSymlinkedSdnHook(t *testing.T) (main, sdn string) {
	t.Helper()
	dir := t.TempDir()
	main = filepath.Join(dir, "dnsmasq.postconf")
	sdn = filepath.Join(dir, "dnsmasq-sdn.postconf")
	if err := os.WriteFile(main, []byte(testSharedHook), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dnsmasq.postconf", sdn); err != nil {
		t.Fatal(err)
	}
	return main, sdn
}

func assertSdnStillSymlinkToMain(t *testing.T, sdn string) {
	t.Helper()
	info, err := os.Lstat(sdn)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("%s is no longer a symlink: mode %v", sdn, info.Mode())
	}
	target, err := os.Readlink(sdn)
	if err != nil {
		t.Fatal(err)
	}
	if target != "dnsmasq.postconf" {
		t.Fatalf("symlink target changed: got %q", target)
	}
}

func Test_writeMerlinHookUpdatesSymlinkedSdnHook(t *testing.T) {
	main, sdn := setupSymlinkedSdnHook(t)

	writes := 0
	writeFile := func(path string, data []byte, mode os.FileMode) error {
		writes++
		return atomicWriteFile(path, data, mode)
	}
	block := testCtrldBlock()
	if err := writeMerlinHookUpdatesWith([]string{main, sdn}, block, writeFile); err != nil {
		t.Fatalf("setup failed with a symlinked SDN hook: %v", err)
	}
	if writes != 1 {
		t.Fatalf("shared file written %d times, want 1", writes)
	}

	got, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(got, block); n != 1 {
		t.Fatalf("ctrld block appears %d times, want 1:\n%s", n, got)
	}
	if !bytes.Contains(got, []byte("# addon")) {
		t.Fatalf("existing hook content was lost:\n%s", got)
	}
	sdnGot, err := os.ReadFile(sdn)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sdnGot, got) {
		t.Fatalf("SDN hook does not read the shared file:\nmain: %q\nsdn:  %q", got, sdnGot)
	}
	assertSdnStillSymlinkToMain(t, sdn)

	// A second start finds the block already present and must not fail.
	if err := writeMerlinHookUpdatesWith([]string{main, sdn}, block, writeFile); err != nil {
		t.Fatalf("second setup failed: %v", err)
	}
	got, err = os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(got, block); n != 1 {
		t.Fatalf("ctrld block appears %d times after second setup, want 1:\n%s", n, got)
	}
}

func Test_writeMerlinHookUpdatesMainSymlinkedToSdnHook(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "dnsmasq.postconf")
	sdn := filepath.Join(dir, "dnsmasq-sdn.postconf")
	if err := os.WriteFile(sdn, []byte(testSharedHook), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dnsmasq-sdn.postconf", main); err != nil {
		t.Fatal(err)
	}

	block := testCtrldBlock()
	if err := writeMerlinHookUpdates([]string{main, sdn}, block); err != nil {
		t.Fatalf("setup failed with a symlinked main hook: %v", err)
	}
	got, err := os.ReadFile(sdn)
	if err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(got, block); n != 1 {
		t.Fatalf("ctrld block appears %d times, want 1:\n%s", n, got)
	}
	if info, err := os.Lstat(main); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("main hook is no longer a symlink: %v %v", info, err)
	}
}

func Test_writeMerlinHookUpdatesSymlinkedSdnHookRollsBackOnce(t *testing.T) {
	main, sdn := setupSymlinkedSdnHook(t)

	writes := 0
	writeFile := func(path string, data []byte, mode os.FileMode) error {
		writes++
		return os.ErrPermission
	}
	if err := writeMerlinHookUpdatesWith([]string{main, sdn}, testCtrldBlock(), writeFile); err == nil {
		t.Fatal("expected write failure")
	}
	if writes != 1 {
		t.Fatalf("shared file write attempted %d times, want 1", writes)
	}
	got, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != testSharedHook {
		t.Fatalf("shared hook changed after failed write:\n%q", got)
	}
	assertSdnStillSymlinkToMain(t, sdn)
}

func Test_writeMerlinHookUpdatesSeparateCopies(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "dnsmasq.postconf")
	sdn := filepath.Join(dir, "dnsmasq-sdn.postconf")
	for _, p := range []string{main, sdn} {
		if err := os.WriteFile(p, []byte(testSharedHook), 0755); err != nil {
			t.Fatal(err)
		}
	}

	writes := 0
	writeFile := func(path string, data []byte, mode os.FileMode) error {
		writes++
		return atomicWriteFile(path, data, mode)
	}
	block := testCtrldBlock()
	if err := writeMerlinHookUpdatesWith([]string{main, sdn}, block, writeFile); err != nil {
		t.Fatalf("setup failed with separate copies: %v", err)
	}
	if writes != 2 {
		t.Fatalf("got %d writes, want one per copy", writes)
	}
	for _, p := range []string{main, sdn} {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if n := bytes.Count(got, block); n != 1 {
			t.Fatalf("%s: ctrld block appears %d times, want 1", p, n)
		}
	}
}

func Test_writeMerlinHookUpdatesHardlinkedSdnHook(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "dnsmasq.postconf")
	sdn := filepath.Join(dir, "dnsmasq-sdn.postconf")
	if err := os.WriteFile(main, []byte(testSharedHook), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(main, sdn); err != nil {
		t.Fatal(err)
	}

	// atomicWriteFile replaces by rename, so the first write splits the
	// hardlink and each name keeps working as its own file.
	block := testCtrldBlock()
	if err := writeMerlinHookUpdates([]string{main, sdn}, block); err != nil {
		t.Fatalf("setup failed with a hardlinked SDN hook: %v", err)
	}
	for _, p := range []string{main, sdn} {
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if n := bytes.Count(got, block); n != 1 {
			t.Fatalf("%s: ctrld block appears %d times, want 1", p, n)
		}
	}
}

func Test_cleanupDnsmasqPostconfSymlinkedSdnHook(t *testing.T) {
	main, sdn := setupSymlinkedSdnHook(t)
	if err := writeMerlinHookUpdates([]string{main, sdn}, testCtrldBlock()); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// Cleanup walks both paths in the same order as Merlin.Cleanup.
	for _, p := range []string{main, sdn} {
		if err := cleanupDnsmasqPostconf(p); err != nil {
			t.Fatalf("cleanup %s: %v", p, err)
		}
	}
	got, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != testSharedHook {
		t.Fatalf("cleanup did not restore the shared hook:\nwant %q\ngot  %q", testSharedHook, got)
	}
	assertSdnStillSymlinkToMain(t, sdn)
}
