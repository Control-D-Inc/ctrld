//go:build windows

package ctrld

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// Every procedure that console-session discovery loads at runtime must exist in
// the DLL it is loaded from. A wrong DLL makes Find fail on every host, so
// discovery silently reports no user instead of the signed-in one.
func TestConsoleSessionProceduresResolve(t *testing.T) {
	for _, p := range []interface {
		Find() error
	}{procWTSQuerySessionInformation, procWTSFreeMemory} {
		if err := p.Find(); err != nil {
			t.Fatalf("console session procedure does not resolve: %v", err)
		}
	}
}

// discoverSessionUser must agree with Windows' own view of the sessions, as
// shown by `query user`: the user of the active "console" row, or else of the
// active remote row with the lowest session ID, or no user when neither exists.
func TestDiscoverSessionUserMatchesQueryUser(t *testing.T) {
	quser, err := exec.LookPath("quser.exe")
	if err != nil {
		t.Skip("quser.exe not available")
	}
	// quser exits 1 when no session exists; its output still answers the question.
	out, _ := exec.Command(quser).CombinedOutput()
	var sessions []loginSession
	consoleID := uint32(0xFFFFFFFF)
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		// USERNAME SESSIONNAME ID STATE ...; a disconnected row has no
		// SESSIONNAME, so only rows with four or more fields and an Active
		// state are used.
		f := strings.Fields(strings.TrimPrefix(sc.Text(), ">"))
		if len(f) < 4 || !strings.EqualFold(f[3], "Active") {
			continue
		}
		id, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			continue
		}
		if strings.EqualFold(f[1], "console") {
			consoleID = uint32(id)
		}
		sessions = append(sessions, loginSession{id: uint32(id), state: wtsActive, user: f[0]})
	}
	want, _ := pickSessionUser(sessions, consoleID)
	got := discoverSessionUser(context.Background())
	if !strings.EqualFold(got, want) {
		t.Fatalf("discoverSessionUser() = %q, want %q (quser output: %q)", got, want, out)
	}
}

// processAccount must classify the account running the test the same way as
// `whoami /user`: a person when its SID is S-1-5-21-..., with the same name.
func TestProcessAccountMatchesWhoami(t *testing.T) {
	out, err := exec.Command("whoami", "/user", "/fo", "csv", "/nh").Output()
	if err != nil {
		t.Skipf("whoami failed: %v", err)
	}
	// "DOMAIN\name","S-1-..."
	f := strings.Split(strings.TrimSpace(string(out)), `","`)
	if len(f) != 2 {
		t.Fatalf("unexpected whoami output %q", out)
	}
	qualified, sid := strings.Trim(f[0], `"`), strings.Trim(f[1], `"`)
	wantName := qualified[strings.LastIndex(qualified, `\`)+1:]
	wantPerson := isPersonAccountSID(sid)

	name, isPerson := processAccount()
	if isPerson != wantPerson {
		t.Fatalf("processAccount() person = %v, want %v for SID %s", isPerson, wantPerson, sid)
	}
	if isPerson && !strings.EqualFold(name, wantName) {
		t.Fatalf("processAccount() name = %q, want %q", name, wantName)
	}
}
