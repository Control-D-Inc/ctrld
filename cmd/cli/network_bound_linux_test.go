package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func stubNetworkBoundLinux(t *testing.T, links []networkBoundLink, tools map[string]string) {
	t.Helper()
	oldLinks, oldCmd, oldRoot := networkBoundLinksFn, networkBoundCommandFn, networkBoundNetifRoot
	networkBoundLinksFn = func() ([]networkBoundLink, error) { return links, nil }
	networkBoundCommandFn = func(name string, _ ...string) ([]byte, error) {
		out, ok := tools[name]
		if !ok {
			return nil, errors.New("not running")
		}
		return []byte(out), nil
	}
	networkBoundNetifRoot = t.TempDir()
	t.Cleanup(func() { networkBoundLinksFn, networkBoundCommandFn, networkBoundNetifRoot = oldLinks, oldCmd, oldRoot })
}

func writeNetif(t *testing.T, kind, idx, content string) {
	t.Helper()
	dir := filepath.Join(networkBoundNetifRoot, kind)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, idx), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func suffixStrings(s []interfaceDNSSuffix) []string {
	var out []string
	for _, x := range s {
		out = append(out, x.Interface+"="+x.Suffix)
	}
	return out
}

// systemd-resolved still lists the office domain on the link ctrld configured
// (ctrld wrote it back), while networkd's lease says the network is home. The
// lease decides; a VPN link's own domain still counts.
func TestInterfaceDNSSuffixesLinuxNetworkdIgnoresCtrldCopy(t *testing.T) {
	stubNetworkBoundLinux(t,
		[]networkBoundLink{{index: 2, name: "ens3", managed: true}, {index: 5, name: "tun0"}},
		map[string]string{"resolvectl": "Global:\nLink 2 (ens3): corp.example.com ~.\nLink 5 (tun0): ~vpn.corp.example.com\n"})
	netFile := filepath.Join(t.TempDir(), "10-ens3.network")
	if err := os.WriteFile(netFile, []byte("[Match]\nName=ens3\n\n[Network]\nDHCP=ipv4\nDomains=static.home.arpa\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// DOMAINS holds what ctrld set through systemd-resolved and is ignored.
	writeNetif(t, "links", "2", "ADMIN_STATE=configured\nNETWORK_FILE="+netFile+"\nDOMAINS=corp.example.com\nROUTE_DOMAINS=.\n")
	writeNetif(t, "leases", "2", "ADDRESS=10.0.2.15\nDOMAINNAME=home.arpa\n")

	got, err := interfaceDNSSuffixes()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ens3=static.home.arpa", "ens3=home.arpa", "tun0=vpn.corp.example.com"}
	if !slices.Equal(suffixStrings(got), want) {
		t.Fatalf("suffixes = %v, want %v", suffixStrings(got), want)
	}
}

// NetworkManager: the DHCP options of the managed device are the network's;
// its IP4.DOMAIN is the applied connection, which carries ctrld's copy.
func TestInterfaceDNSSuffixesLinuxNetworkManager(t *testing.T) {
	stubNetworkBoundLinux(t,
		[]networkBoundLink{{index: 3, name: "wlp2s0", managed: true}, {index: 7, name: "tun0"}},
		map[string]string{"nmcli": "GENERAL.DEVICE:wlp2s0\nIP4.DOMAIN[1]:corp.example.com\nDHCP4.OPTION[1]:domain_name = home.arpa\nDHCP4.OPTION[2]:domain_name_servers = 192.168.1.1\n" +
			"GENERAL.DEVICE:tun0\nIP4.DOMAIN[1]:vpn.corp.example.com\n"})

	got, err := interfaceDNSSuffixes()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"wlp2s0=home.arpa", "tun0=vpn.corp.example.com"}
	if !slices.Equal(suffixStrings(got), want) {
		t.Fatalf("suffixes = %v, want %v", suffixStrings(got), want)
	}
}

// No networkd, NetworkManager or systemd-resolved: a DHCP client writes
// /etc/resolv.conf, and its search list is the source.
func TestInterfaceDNSSuffixesLinuxDirectFallsBackToResolvConf(t *testing.T) {
	stubNetworkBoundLinux(t, []networkBoundLink{{index: 2, name: "eth0", managed: true}}, nil)
	got, err := interfaceDNSSuffixes()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range got {
		if s.Interface != "" {
			t.Fatalf("fallback must read the system search list, got %+v", got)
		}
	}
}

func TestParseResolvectlDomain(t *testing.T) {
	got := parseResolvectlDomain([]byte("Global: corp.example.com\nLink 2 (ens3): home.arpa ~.\nLink 9 (wg-corp): ~corp.example.com\nLink 4 (docker0):\n"))
	if !slices.Equal(got["ens3"], []string{"home.arpa", "~."}) || !slices.Equal(got["wg-corp"], []string{"~corp.example.com"}) || len(got["docker0"]) != 0 {
		t.Fatalf("parsed = %v", got)
	}
}
