package cli

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// On Linux ctrld points the OS DNS at itself, and every DNS manager it uses
// writes the search list it read at that time back with its own nameserver:
// into /etc/resolv.conf, the systemd-resolved link of the interface, or the
// applied NetworkManager connection. The search list and the per-link domains
// of an interface ctrld configured are then ctrld's own copy, and they keep
// the office domain after the endpoint has left the office. So the suffixes
// of such an interface are read where the network put them, which ctrld never
// writes:
//
//   - systemd-networkd: the Domains= of the link's .network file and its DHCP
//     lease (domain name and search list) under /run/systemd/netif;
//   - NetworkManager: the DHCPv4 and DHCPv6 options of the device.
//
// An interface ctrld does not configure (a VPN tunnel, any virtual link)
// keeps its own domains, which systemd-resolved or NetworkManager report per
// link. When none of these sources answers (no networkd, NetworkManager or
// systemd-resolved, so /etc/resolv.conf is written by a DHCP client), the
// search list of /etc/resolv.conf is used: in that "direct" mode ctrld copies
// the search list of each rewrite, so it follows the network.

// networkBoundNetifRoot is the systemd-networkd runtime state directory. A
// test points it at a fixture.
var networkBoundNetifRoot = "/run/systemd/netif"

// networkBoundCommandFn runs a read-only host tool. A test replaces it.
var networkBoundCommandFn = func(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Output()
}

// networkBoundLink is an interface that is up.
type networkBoundLink struct {
	index int
	name  string
	// managed is true when ctrld sets DNS on the interface, so its search
	// list and resolved/NetworkManager domains are ctrld's own copy.
	managed bool
}

// networkBoundLinksFn lists the interfaces that are up. A test replaces it.
var networkBoundLinksFn = func() ([]networkBoundLink, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	// The same set withEachPhysicalInterfaces and the default-route
	// interface choose from: ctrld only sets DNS on non-virtual links.
	physical := validInterfacesMap()
	var out []networkBoundLink
	for _, i := range ifaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		_, managed := physical[i.Name]
		out = append(out, networkBoundLink{index: i.Index, name: i.Name, managed: managed})
	}
	return out, nil
}

func interfaceDNSSuffixes() ([]interfaceDNSSuffix, error) {
	links, err := networkBoundLinksFn()
	if err != nil {
		return nil, err
	}
	var out []interfaceDNSSuffix
	sourced := false
	nm, nmOK := nmcliDeviceDomains()
	resolved, resolvedOK := resolvectlLinkDomains()
	for _, l := range links {
		if l.managed {
			if ds, ok := networkdLinkDomains(l.index); ok {
				sourced = true
				out = appendSuffixes(out, l.name, ds)
			}
			if nmOK {
				sourced = true
				out = appendSuffixes(out, l.name, nm[l.name].dhcp)
			}
			continue
		}
		switch {
		case resolvedOK:
			sourced = true
			out = appendSuffixes(out, l.name, resolved[l.name])
		case nmOK:
			sourced = true
			out = appendSuffixes(out, l.name, nm[l.name].domains)
		}
	}
	if sourced {
		return out, nil
	}
	sds, err := searchDomains()
	if err != nil {
		return nil, err
	}
	for _, d := range sds {
		out = append(out, interfaceDNSSuffix{Suffix: string(d)})
	}
	return out, nil
}

func appendSuffixes(out []interfaceDNSSuffix, iface string, domains []string) []interfaceDNSSuffix {
	for _, d := range domains {
		// "~corp.example" is a routing-only domain; "~." routes everything
		// and names no network.
		d = strings.TrimPrefix(d, "~")
		if d == "" || d == "." {
			continue
		}
		out = append(out, interfaceDNSSuffix{Interface: iface, Suffix: d})
	}
	return out
}

// networkdLinkDomains reads the domains the network gave a link managed by
// systemd-networkd: the Domains= of its .network file and the domain name and
// search list of its DHCP lease. The link state's DOMAINS is not read: it
// includes the domains ctrld sets through systemd-resolved. ok is false when
// networkd does not manage the link.
func networkdLinkDomains(index int) ([]string, bool) {
	idx := strconv.Itoa(index)
	state, err := os.ReadFile(filepath.Join(networkBoundNetifRoot, "links", idx))
	if err != nil {
		return nil, false
	}
	var out []string
	if file := parseEnvFile(state)["NETWORK_FILE"]; file != "" {
		if b, err := os.ReadFile(file); err == nil {
			out = append(out, networkFileDomains(b)...)
		}
	}
	if lease, err := os.ReadFile(filepath.Join(networkBoundNetifRoot, "leases", idx)); err == nil {
		lv := parseEnvFile(lease)
		out = append(out, strings.Fields(lv["DOMAINNAME"])...)
		out = append(out, strings.Fields(lv["DOMAIN_SEARCH_LIST"])...)
	}
	return out, true
}

// networkFileDomains returns the Domains= of the [Network] section of a
// systemd .network file.
func networkFileDomains(b []byte) []string {
	var out []string
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && section == "[Network]" && strings.TrimSpace(k) == "Domains" {
			out = append(out, strings.Fields(v)...)
		}
	}
	return out
}

// parseEnvFile reads KEY=VALUE lines, as systemd writes its state files.
func parseEnvFile(b []byte) map[string]string {
	vals := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		vals[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return vals
}

// nmDevice holds the domains NetworkManager knows for one device.
type nmDevice struct {
	// dhcp are the domains of the DHCPv4/DHCPv6 lease.
	dhcp []string
	// domains are the device's IP4/IP6 domains, the applied configuration.
	domains []string
}

// nmcliDeviceDomains reads every device's domains from NetworkManager. ok is
// false when NetworkManager is not running.
func nmcliDeviceDomains() (map[string]nmDevice, bool) {
	out, err := networkBoundCommandFn("nmcli", "-t", "-f", "GENERAL.DEVICE,IP4.DOMAIN,IP6.DOMAIN,DHCP4.OPTION,DHCP6.OPTION", "device", "show")
	if err != nil {
		return nil, false
	}
	return parseNmcliDeviceShow(out), true
}

// parseNmcliDeviceShow parses "nmcli -t device show" output, for example:
//
//	GENERAL.DEVICE:wlp2s0
//	IP4.DOMAIN[1]:corp.example.com
//	DHCP4.OPTION[5]:domain_name = corp.example.com
//	DHCP4.OPTION[6]:domain_search = corp.example.com eng.corp.example.com
func parseNmcliDeviceShow(b []byte) map[string]nmDevice {
	devs := make(map[string]nmDevice)
	cur := ""
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		field, _, _ := strings.Cut(k, "[")
		switch field {
		case "GENERAL.DEVICE":
			cur = v
			continue
		case "IP4.DOMAIN", "IP6.DOMAIN":
			d := devs[cur]
			d.domains = append(d.domains, strings.Fields(v)...)
			devs[cur] = d
		case "DHCP4.OPTION", "DHCP6.OPTION":
			name, val, ok := strings.Cut(v, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(name) {
			case "domain_name", "domain_search", "dhcp6_domain_search":
				d := devs[cur]
				d.dhcp = append(d.dhcp, strings.Fields(val)...)
				devs[cur] = d
			}
		}
	}
	return devs
}

// resolvectlLinkDomains reads the per-link domains of systemd-resolved. ok is
// false when systemd-resolved is not running.
func resolvectlLinkDomains() (map[string][]string, bool) {
	out, err := networkBoundCommandFn("resolvectl", "domain")
	if err != nil {
		return nil, false
	}
	return parseResolvectlDomain(out), true
}

// parseResolvectlDomain parses "resolvectl domain" output, for example:
//
//	Global:
//	Link 2 (ens3): corp.example.com ~.
//	Link 5 (tun0): ~vpn.corp.example.com
func parseResolvectlDomain(b []byte) map[string][]string {
	links := make(map[string][]string)
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Link ") {
			continue
		}
		open, close := strings.Index(line, "("), strings.Index(line, "):")
		if open < 0 || close < open {
			continue
		}
		links[line[open+1:close]] = strings.Fields(line[close+2:])
	}
	return links
}
