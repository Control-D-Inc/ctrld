package router

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsGLiNetFirmware(t *testing.T) {
	tests := []struct {
		name        string
		procVersion string
		glversion   bool
		want        bool
	}{
		{
			name:        "old GL.iNet kernel",
			procVersion: "Linux version 4.14.241 (glinet@glinet) (gcc version 8.4.0 (OpenWrt GCC 8.4.0 r16279-5cc0535800)) #0 SMP",
			want:        true,
		},
		{
			name:        "GL.iNet 4.11.0 on GL-BE3600",
			procVersion: "Linux version 5.4.213 (xinxing@gl-System-Product-Name) (gcc version 12.3.0 (OpenWrt GCC 12.3.0 r0-3601c2a49))",
			glversion:   true,
			want:        true,
		},
		{
			name:        "stock OpenWrt",
			procVersion: "Linux version 6.6.73 (builder@buildhost) (x86_64-openwrt-linux-musl-gcc (OpenWrt GCC 13.3.0 r28427-6df0e3d02a) 13.3.0) #0 SMP",
			want:        false,
		},
		{
			name: "no files",
			want: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			oldProc, oldGl := procVersionFile, glinetVersionFile
			t.Cleanup(func() { procVersionFile, glinetVersionFile = oldProc, oldGl })
			procVersionFile = filepath.Join(dir, "version")
			glinetVersionFile = filepath.Join(dir, "glversion")
			if tc.procVersion != "" {
				if err := os.WriteFile(procVersionFile, []byte(tc.procVersion+"\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.glversion {
				if err := os.WriteFile(glinetVersionFile, []byte("4.11.0\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if got := isGLiNetFirmware(); got != tc.want {
				t.Errorf("isGLiNetFirmware() = %v, want %v", got, tc.want)
			}
		})
	}
}
