package ctrld

import "strings"

// loginSession is one Windows Terminal Services session as seen by user
// discovery: its ID, its connect state and the user signed in to it.
type loginSession struct {
	id    uint32
	state uint32
	user  string
}

// wtsActive is WTS_CONNECTSTATE_CLASS WTSActive: a user is signed in and the
// session is attached to a display, local or remote.
const wtsActive = 0

// pickSessionUser returns the user of the active session at the physical
// console. With allowRemote it falls back to the user of the active remote
// session with the lowest ID. Disconnected, idle and listener sessions and
// sessions with no user are skipped. method names the source for debug logs;
// it is "" when no session qualifies.
func pickSessionUser(sessions []loginSession, consoleID uint32, allowRemote bool) (user, method string) {
	var remote *loginSession
	for i := range sessions {
		s := &sessions[i]
		if s.state != wtsActive || s.user == "" {
			continue
		}
		if s.id == consoleID {
			return s.user, "console"
		}
		if remote == nil || s.id < remote.id {
			remote = s
		}
	}
	if allowRemote && remote != nil {
		return remote.user, "remote session"
	}
	return "", ""
}

// isPersonAccountSID reports whether sid belongs to a local or domain user
// account (S-1-5-21-...). SYSTEM (S-1-5-18), LOCAL SERVICE (S-1-5-19), NETWORK
// SERVICE (S-1-5-20), service SIDs (S-1-5-80-...) and other well-known
// identities return false.
func isPersonAccountSID(sid string) bool {
	return strings.HasPrefix(sid, "S-1-5-21-")
}

// isPersonAccount reports whether the account with this SID and name is a
// person: a user account SID whose name does not end in "$". Managed service
// accounts (gMSA, sMSA) and computer accounts have S-1-5-21 SIDs too, but
// their names end in "$".
func isPersonAccount(sid, name string) bool {
	return isPersonAccountSID(sid) && name != "" && !strings.HasSuffix(name, "$")
}
