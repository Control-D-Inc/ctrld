//go:build windows

package ctrld

import (
	"context"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wtsapi32                       = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformation = wtsapi32.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory              = wtsapi32.NewProc("WTSFreeMemory")
)

const (
	WTSUserName = 5
)

// DiscoverMainUser returns the user to report at provisioning, or "" when no
// person can be identified with confidence. It checks, in order:
//
//  1. the active session at the physical console;
//  2. an active remote (RDP) session;
//  3. the account that runs this process, if it is a person and not SYSTEM or
//     a service account. This covers `ctrld start` from an SSH session, where
//     Windows has no interactive session for the user.
//
// It never guesses from the list of profiles on disk: a profile shows that an
// account signed in once, not who uses the computer now. The returned name has
// no domain part; the domain is reported separately.
func DiscoverMainUser(ctx context.Context) string {
	if user := sessionUser(ctx, true); user != "" {
		return user
	}

	logger := ProxyLogger.Load()
	user, isPerson := processAccount()
	if isPerson && user != "" {
		logger.Debug().Str("method", "invoking account").Msg("found user")
		return user
	}
	logger.Debug().Msg("invoking account is not a person; username omitted")
	return ""
}

// discoverSessionUser returns the user of the active console session, or ""
// when nobody is signed in at the console. Each daemon start sends it, and a
// value it sends replaces the stored one, so remote sessions are not used
// here: a helpdesk technician's RDP session, or one of several users on a
// shared server, would replace the computer's user.
func discoverSessionUser(ctx context.Context) string {
	return sessionUser(ctx, false)
}

// discoverRefreshUser is discoverSessionUser. The periodic configuration
// refresh uses it, and remote sessions are not used there for the same reason.
func discoverRefreshUser(ctx context.Context) string {
	return discoverSessionUser(ctx)
}

// sessionUser returns the user of the active console session, or with
// allowRemote of the active remote session with the lowest ID, or "". It
// never falls back to a guess from the account list.
func sessionUser(ctx context.Context, allowRemote bool) string {
	logger := ProxyLogger.Load()

	logger.Debug().Msg("attempting to discover user via active login sessions")
	sessions, err := loginSessions()
	if err != nil {
		logger.Debug().Err(err).Msg("failed to list login sessions")
		return ""
	}
	user, method := pickSessionUser(sessions, windows.WTSGetActiveConsoleSessionId(), allowRemote)
	if user == "" {
		logger.Debug().Msg("no active login session found")
		return ""
	}
	logger.Debug().Str("method", method).Msg("found user via active login session")
	return user
}

// loginSessions lists the Terminal Services sessions of this computer with
// the user signed in to each.
func loginSessions() ([]loginSession, error) {
	var info *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &count); err != nil {
		return nil, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))

	sessions := make([]loginSession, 0, count)
	for _, s := range unsafe.Slice(info, count) {
		ls := loginSession{id: s.SessionID, state: s.State}
		if s.State == wtsActive {
			ls.user = sessionUserName(s.SessionID)
		}
		sessions = append(sessions, ls)
	}
	return sessions, nil
}

// sessionUserName returns the user name of one session, or "" when the
// session has no user or the query fails.
func sessionUserName(sessionID uint32) string {
	if err := procWTSQuerySessionInformation.Find(); err != nil {
		return ""
	}
	var buffer uintptr
	var bytesReturned uint32
	ret, _, _ := procWTSQuerySessionInformation.Call(
		0, // WTS_CURRENT_SERVER_HANDLE
		uintptr(sessionID),
		uintptr(WTSUserName),
		uintptr(unsafe.Pointer(&buffer)),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if ret == 0 {
		return ""
	}
	defer procWTSFreeMemory.Call(buffer)
	return windows.UTF16PtrToString((*uint16)(unsafe.Pointer(buffer)))
}

// processAccount returns the account name of this process's token, without
// the domain, and whether the account is a person rather than SYSTEM, a
// service or a managed service account (see isPersonAccount).
func processAccount() (name string, isPerson bool) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", false
	}
	sid := tu.User.Sid
	if !isPersonAccountSID(sid.String()) {
		return "", false
	}
	account, _, _, err := sid.LookupAccount("")
	if err != nil || !isPersonAccount(sid.String(), account) {
		return "", false
	}
	return account, true
}
