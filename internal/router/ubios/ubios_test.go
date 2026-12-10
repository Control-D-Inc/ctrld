package ubios

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/router/edgeos"
)

// DNS Shield turned on after the install must stop Setup before it adds
// ctrld as a second dnsmasq server next to dnscrypt-proxy.
func TestSetup_refusesWhenAFeatureConflicts(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "zzzctrld.conf")
	cfg := &ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{
		"0": {IP: "127.0.0.1", Port: 5354},
	}}
	u := &Ubios{cfg: cfg, dnsmasqConfPath: confPath}

	for _, want := range []error{edgeos.ErrDnsShieldEnabled, edgeos.ErrContentFilteringEnabled} {
		old := conflictingFeature
		conflictingFeature = func() error { return want }
		err := u.Setup()
		conflictingFeature = old
		if !errors.Is(err, want) {
			t.Fatalf("Setup() = %v, want %v", err, want)
		}
		if _, err := os.Stat(confPath); !os.IsNotExist(err) {
			t.Fatalf("Setup wrote %s although %v", confPath, want)
		}
	}
}
