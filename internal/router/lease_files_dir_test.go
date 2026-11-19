package router

import (
	"testing"

	"github.com/Control-D-Inc/ctrld/internal/router/edgeos"
)

func TestLeaseFilesDirReturnsEdgeOSDir(t *testing.T) {
	orig := routerPlatform.Load()
	routerPlatform.Store(&router{name: edgeos.Name})
	t.Cleanup(func() {
		if orig == nil {
			var empty *router
			routerPlatform.Store(empty)
		} else {
			routerPlatform.Store(orig)
		}
	})
	got := LeaseFilesDir()
	want := edgeos.LeaseFileDir()
	if got != want {
		t.Fatalf("LeaseFilesDir() = %q, want %q", got, want)
	}
	if want == "" {
		t.Fatal("test expected a non-empty EdgeOS lease dir on this host")
	}
}
