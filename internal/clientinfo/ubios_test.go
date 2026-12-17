package clientinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func Test_ubiosDiscover_refreshDevices_skipsUnavailableMongo(t *testing.T) {
	t.Run("missing", func(t *testing.T) {
		ud := &ubiosDiscover{mongoPath: filepath.Join(t.TempDir(), "mongo"), postgresSocket: filepath.Join(t.TempDir(), "missing-socket")}
		if err := ud.refreshDevices(); err != nil {
			t.Fatalf("refreshDevices() error = %v", err)
		}
	})

	t.Run("not executable", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "mongo")
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		ud := &ubiosDiscover{mongoPath: path, postgresSocket: filepath.Join(t.TempDir(), "missing-socket")}
		if err := ud.refreshDevices(); err != nil {
			t.Fatalf("refreshDevices() error = %v", err)
		}
	})
}

func Test_ubiosDiscover_storeDevices(t *testing.T) {
	ud := &ubiosDiscover{}
	r := strings.NewReader(`{ "mac": "00:00:00:00:00:01", "name": "device 1" }
{ "mac": "00:00:00:00:00:02", "name": "device 2" }
`)
	if err := ud.storeDevices(r); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		mac      string
		hostname string
	}{
		{"device 1", "00:00:00:00:00:01", "device 1"},
		{"device 2", "00:00:00:00:00:02", "device 2"},
		{"non-existed", "00:00:00:00:00:03", ""},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ud.LookupHostnameByMac(tc.mac); got != tc.hostname {
				t.Errorf("hostname mismatched, want: %q, got: %q", tc.hostname, got)
			}
		})
	}

	// Test for invalid input.
	r = strings.NewReader(`{ "mac": "00:00:00:00:00:01", "name": "device 1"`)
	if err := ud.storeDevices(r); err == nil {
		t.Fatal("expected error, got nil")
	} else {
		t.Log(err)
	}
}

func Test_ubiosDiscover_storeDevices_lastRecordWins(t *testing.T) {
	ud := &ubiosDiscover{}
	r := strings.NewReader(`{"mac":"AA:BB:CC:00:00:11","name":"U6 Pro"}
{"mac":"aa:bb:cc:00:00:11","name":"Office AP"}
`)
	if err := ud.storeDevices(r); err != nil {
		t.Fatal(err)
	}
	if got := ud.LookupHostnameByMac("aa:bb:cc:00:00:11"); got != "Office AP" {
		t.Fatalf("got %q, want %q", got, "Office AP")
	}
}

func Test_ubiosDiscover_storeDevices_keepsNamesBeforeBadLine(t *testing.T) {
	ud := &ubiosDiscover{}
	r := strings.NewReader(`{"mac":"aa:bb:cc:00:00:10","name":"USW Lite 8"}
{"mac":"aa:bb:cc:00:00:11","name":"U6 Pro"}
{"mac":"aa:bb:cc:00:00:11","name":"Office AP"}
Type "it" for more
{"mac":"aa:bb:cc:00:00:12","name":"after garbage"}
`)
	if err := ud.storeDevices(r); err == nil {
		t.Fatal("storeDevices() error = nil, want decode error")
	}
	for mac, want := range map[string]string{
		"aa:bb:cc:00:00:10": "USW Lite 8",
		"aa:bb:cc:00:00:11": "Office AP",
	} {
		if got := ud.LookupHostnameByMac(mac); got != want {
			t.Errorf("LookupHostnameByMac(%q) = %q, want %q", mac, got, want)
		}
	}
}
