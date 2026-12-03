package cli

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procCreateRestrictedToken = windows.NewLazySystemDLL("advapi32.dll").NewProc("CreateRestrictedToken")

// standardUserToken returns an impersonation token of this process in which
// the user and the Administrators group only deny access. A file that grants
// access only to SYSTEM, to Administrators, and to the user of ctrld stays
// closed to it, as it does to a standard local user. The groups that every
// user holds, such as Everyone, stay enabled.
func standardUserToken(t *testing.T) windows.Token {
	t.Helper()
	var process windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY, &process); err != nil {
		t.Fatalf("OpenProcessToken: %v", err)
	}
	defer process.Close()

	user, err := process.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid: %v", err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid: %v", err)
	}
	disable := []windows.SIDAndAttributes{{Sid: user.User.Sid}, {Sid: admins}, {Sid: system}}

	var restricted windows.Token
	r, _, err := procCreateRestrictedToken.Call(
		uintptr(process),
		0,
		uintptr(len(disable)),
		uintptr(unsafe.Pointer(&disable[0])),
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	if r == 0 {
		t.Fatalf("CreateRestrictedToken: %v", err)
	}
	defer restricted.Close()

	var impersonation windows.Token
	if err := windows.DuplicateTokenEx(restricted, windows.TOKEN_IMPERSONATE|windows.TOKEN_QUERY, nil, windows.SecurityImpersonation, windows.TokenImpersonation, &impersonation); err != nil {
		t.Fatalf("DuplicateTokenEx: %v", err)
	}
	t.Cleanup(func() { impersonation.Close() })
	return impersonation
}

// openAs opens path for reading on a thread that runs as token.
func openAs(t *testing.T, token windows.Token, path string) error {
	t.Helper()
	result := make(chan error, 1)
	go func() {
		// The thread ends with the goroutine, so its token goes with it.
		runtime.LockOSThread()
		if err := windows.SetThreadToken(nil, token); err != nil {
			result <- err
			return
		}
		f, err := os.Open(path)
		if err == nil {
			f.Close()
		}
		if revertErr := windows.RevertToSelf(); revertErr != nil {
			result <- revertErr
			return
		}
		runtime.UnlockOSThread()
		result <- err
	}()
	return <-result
}

// writeFileWithSDDL creates path with the access list sddl, which takes no
// entry from its folder.
func writeFileWithSDDL(t *testing.T, path, sddl string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("QUERY: example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// readableByEveryoneSDDL returns the access list of a log file with one more
// entry that lets Everyone read it, like the folder of a Utility install.
func readableByEveryoneSDDL() string {
	return logFileSDDL() + "(A;;FR;;;WD)"
}

// requireReadableByEveryone proves that the token can read a file that its
// remaining groups may read. Without it, a denial below could come from the
// folder or from the token, not from the access list of the log file.
func requireReadableByEveryone(t *testing.T, token windows.Token, dir string) {
	t.Helper()
	control := filepath.Join(dir, "control.log")
	writeFileWithSDDL(t, control, readableByEveryoneSDDL())
	if err := openAs(t, token, control); err != nil {
		t.Fatalf("a file that Everyone may read did not open for the standard user: %v", err)
	}
}

func requireDenied(t *testing.T, token windows.Token, path string) {
	t.Helper()
	err := openAs(t, token, path)
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("open %s as a standard user: got %v, want access denied", filepath.Base(path), err)
	}
	// The process itself must still read it, as log view, log tail, and log
	// send do.
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s as ctrld: %v", filepath.Base(path), err)
	}
	f.Close()
}

func TestLogFileDeniesStandardUserOnWindows(t *testing.T) {
	token := standardUserToken(t)
	dir := t.TempDir()
	requireReadableByEveryone(t, token, dir)

	path := filepath.Join(dir, "ctrld.log")
	rf, err := newRotatingFile(path, logBudget{maxSize: 1 << 20, backups: 2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.close()
	if _, err := rf.Write([]byte("QUERY: example.com\n")); err != nil {
		t.Fatal(err)
	}
	requireDenied(t, token, path)

	// A rotation moves the file to a backup and creates a new one, and a
	// restart does the same.
	if _, err := rf.rotateNow(); err != nil {
		t.Fatal(err)
	}
	if _, err := rf.Write([]byte("QUERY: example.org\n")); err != nil {
		t.Fatal(err)
	}
	requireDenied(t, token, path)
	requireDenied(t, token, path+".1")
}

func TestLogFileFromEarlierVersionIsRestrictedOnWindows(t *testing.T) {
	token := standardUserToken(t)
	dir := t.TempDir()
	requireReadableByEveryone(t, token, dir)

	// An earlier version left the files with the access list of the folder,
	// which lets every local user read them.
	path := filepath.Join(dir, "ctrld.log")
	readable := readableByEveryoneSDDL()
	for _, name := range []string{"ctrld.log", "ctrld.log.1", "ctrld.log.4"} {
		writeFileWithSDDL(t, filepath.Join(dir, name), readable)
	}
	other := filepath.Join(dir, "ctrld.log.old")
	writeFileWithSDDL(t, other, readable)

	rf, err := newRotatingFile(path, logBudget{maxSize: 1 << 20, backups: 4}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rf.close()

	for _, name := range []string{"ctrld.log", "ctrld.log.1", "ctrld.log.4"} {
		requireDenied(t, token, filepath.Join(dir, name))
	}
	// A file that is not part of the stream keeps its access list.
	if err := openAs(t, token, other); err != nil {
		t.Fatalf("a file that is not a log file of the stream changed: %v", err)
	}
}
