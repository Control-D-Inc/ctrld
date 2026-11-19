package clientinfo

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Control-D-Inc/ctrld"
)

const testLeaseMAC = "e6:20:59:b8:c1:6d"

func TestDHCPLeaseFileReplacedByRename(t *testing.T) {
	d, path := setupWatchedLease(t, "host0")
	waitHostname(t, d, testLeaseMAC, "host0")

	replaceLeaseByRename(t, path, "host1")
	waitHostname(t, d, testLeaseMAC, "host1")

	replaceLeaseByRename(t, path, "host2")
	waitHostname(t, d, testLeaseMAC, "host2")
}

func TestDHCPLeaseFileRemovedAndRecreated(t *testing.T) {
	d, path := setupWatchedLease(t, "host0")
	waitHostname(t, d, testLeaseMAC, "host0")

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeLease(t, path, "host3")
	waitHostname(t, d, testLeaseMAC, "host3")
}

func TestDHCPRefreshRereadsUnwatchedLeaseFile(t *testing.T) {
	isolateLeaseFiles(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "dnsmasq.lease")
	writeLease(t, path, "host0")

	d := &dhcp{}
	if err := d.init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.watcher.Close() })
	if err := d.addLeaseFile(path, ctrld.Dnsmasq); err != nil {
		t.Fatal(err)
	}
	if got := d.LookupHostnameByMac(testLeaseMAC); got != "host0" {
		t.Fatalf("got %q want host0", got)
	}
	if err := d.watcher.Remove(path); err != nil {
		t.Fatal(err)
	}
	writeLease(t, path, "host4")
	if err := d.refresh(); err != nil {
		t.Fatal(err)
	}
	if got := d.LookupHostnameByMac(testLeaseMAC); got != "host4" {
		t.Fatalf("refresh did not pick up replacement: got %q", got)
	}
}

func TestDHCPMissingLeaseFileAddsNoWatch(t *testing.T) {
	isolateLeaseFiles(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "dnsmasq.lease")

	d := &dhcp{}
	if err := d.init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.watcher.Close() })
	if err := d.addLeaseFile(path, ctrld.Dnsmasq); err != nil {
		t.Fatal(err)
	}
	if got := d.watcher.WatchList(); len(got) != 0 {
		t.Fatalf("missing lease file added watches: %v", got)
	}

	writeLease(t, path, "host5")
	if err := d.refresh(); err != nil {
		t.Fatal(err)
	}
	if got := d.LookupHostnameByMac(testLeaseMAC); got != "host5" {
		t.Fatalf("refresh did not pick up new lease file: got %q", got)
	}
	if got := d.watcher.WatchList(); len(got) == 0 {
		t.Fatal("lease file that appeared later is not watched")
	}
}

func isolateLeaseFiles(t *testing.T) {
	t.Helper()
	clientInfoFilesMu.Lock()
	orig := clientInfoFiles
	clientInfoFiles = map[string]ctrld.LeaseFileFormat{}
	clientInfoFilesMu.Unlock()
	t.Cleanup(func() {
		clientInfoFilesMu.Lock()
		clientInfoFiles = orig
		clientInfoFilesMu.Unlock()
	})
}

func setupWatchedLease(t *testing.T, host string) (*dhcp, string) {
	t.Helper()
	isolateLeaseFiles(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "dnsmasq.lease")
	writeLease(t, path, host)

	d := &dhcp{}
	if err := d.init(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = d.watcher.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})
	if err := d.addLeaseFile(path, ctrld.Dnsmasq); err != nil {
		t.Fatal(err)
	}
	go func() {
		d.watchChanges()
		close(done)
	}()
	return d, path
}

func writeLease(t *testing.T, path, host string) {
	t.Helper()
	content := fmt.Sprintf("1683329857 %s 192.168.1.186 %s 01:%s\n", testLeaseMAC, host, testLeaseMAC)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func replaceLeaseByRename(t *testing.T, path, host string) {
	t.Helper()
	tmp := path + ".tmp"
	writeLease(t, tmp, host)
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func waitHostname(t *testing.T, d *dhcp, mac, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var got string
	for time.Now().Before(deadline) {
		got = d.LookupHostnameByMac(mac)
		if got == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("hostname for %s: got %q want %q; watches=%v", mac, got, want, d.watcher.WatchList())
}
