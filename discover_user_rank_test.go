package ctrld

import "testing"

func TestPickSessionUser(t *testing.T) {
	const console = 1
	const disconnected = 4
	tests := []struct {
		name       string
		sessions   []loginSession
		wantUser   string
		wantMethod string
	}{
		{"no sessions", nil, "", ""},
		{"services session only", []loginSession{{id: 0, state: disconnected}}, "", ""},
		{
			"active console user",
			[]loginSession{{id: 0, state: disconnected}, {id: console, state: wtsActive, user: "azazel"}},
			"azazel", "console",
		},
		{
			"console wins over an older remote session",
			[]loginSession{{id: 2, state: wtsActive, user: "remote"}, {id: console, state: wtsActive, user: "azazel"}},
			"azazel", "console",
		},
		{
			"active remote session when nobody is at the console",
			[]loginSession{{id: console, state: wtsActive}, {id: 3, state: wtsActive, user: "azazel"}},
			"azazel", "remote session",
		},
		{
			"lowest remote session ID wins",
			[]loginSession{{id: 5, state: wtsActive, user: "later"}, {id: 3, state: wtsActive, user: "first"}},
			"first", "remote session",
		},
		{
			"disconnected session is skipped",
			[]loginSession{{id: 2, state: disconnected, user: "gone"}},
			"", "",
		},
		{
			"disconnected console user is skipped for an active remote one",
			[]loginSession{{id: console, state: disconnected, user: "gone"}, {id: 4, state: wtsActive, user: "azazel"}},
			"azazel", "remote session",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, method := pickSessionUser(tt.sessions, console, true)
			if user != tt.wantUser || method != tt.wantMethod {
				t.Errorf("pickSessionUser(allowRemote) = (%q, %q), want (%q, %q)", user, method, tt.wantUser, tt.wantMethod)
			}
			// Without remote sessions only a console result survives.
			wantUser, wantMethod := tt.wantUser, tt.wantMethod
			if wantMethod != "console" {
				wantUser, wantMethod = "", ""
			}
			user, method = pickSessionUser(tt.sessions, console, false)
			if user != wantUser || method != wantMethod {
				t.Errorf("pickSessionUser(console only) = (%q, %q), want (%q, %q)", user, method, wantUser, wantMethod)
			}
		})
	}
}

func TestIsPersonAccountSID(t *testing.T) {
	for sid, want := range map[string]bool{
		"S-1-5-21-1004336348-1177238915-682003330-1001": true, // local or domain user
		"S-1-5-21-1004336348-1177238915-682003330-500":  true, // built-in Administrator
		"S-1-5-18": false, // SYSTEM
		"S-1-5-19": false, // LOCAL SERVICE
		"S-1-5-20": false, // NETWORK SERVICE
		"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": false, // service SID
		"S-1-5-32-544": false, // BUILTIN\Administrators
		"":             false,
	} {
		if got := isPersonAccountSID(sid); got != want {
			t.Errorf("isPersonAccountSID(%q) = %v, want %v", sid, got, want)
		}
	}
}

func TestIsPersonAccount(t *testing.T) {
	const user = "S-1-5-21-1004336348-1177238915-682003330-1105"
	for _, tt := range []struct {
		sid, name string
		want      bool
	}{
		{user, "azazel", true},
		{user, "svc-deploy$", false}, // group or standalone managed service account
		{user, "WS01$", false},       // computer account
		{user, "", false},
		{"S-1-5-18", "SYSTEM", false},
		{"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "ctrld", false},
	} {
		if got := isPersonAccount(tt.sid, tt.name); got != tt.want {
			t.Errorf("isPersonAccount(%q, %q) = %v, want %v", tt.sid, tt.name, got, tt.want)
		}
	}
}
