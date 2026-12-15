package clientinfo

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"tailscale.com/net/netmon"

	"github.com/fsnotify/fsnotify"
	"tailscale.com/util/lineread"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/router"
)

type dhcp struct {
	mac2name sync.Map // mac => name
	ip2name  sync.Map // ip  => name
	ip       sync.Map // mac => ip
	mac      sync.Map // ip  => mac

	watcher *fsnotify.Watcher
	selfIP  string

	leaseMu    sync.Mutex
	leaseFiles map[string]os.FileInfo // lease file => file state at the last read
}

func (d *dhcp) init() error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	d.addSelf()
	d.watcher = watcher
	for file, format := range snapshotLeaseFiles() {
		// Ignore errors for default lease files.
		_ = d.addLeaseFile(file, format)
	}
	return nil
}

func (d *dhcp) watchChanges() {
	if d.watcher == nil {
		return
	}
	if dir := router.LeaseFilesDir(); dir != "" {
		if err := d.watcher.Add(dir); err != nil {
			ctrld.ProxyLogger.Load().Err(err).Str("dir", dir).Msg("could not watch lease dir")
		}
	}
	for {
		select {
		case event, ok := <-d.watcher.Events:
			if !ok {
				return
			}
			format, ok := leaseFileFormat(event.Name)
			if !ok {
				continue
			}
			// DHCP servers often replace the lease file by rename, and the
			// watcher drops a file watch on rename or remove. Read it and
			// watch the new inode (and its parent directory) again.
			if err := d.addLeaseFile(event.Name, format); err != nil {
				ctrld.ProxyLogger.Load().Err(err).Str("file", event.Name).Msg("leases file changed but failed to update client info")
			}
		case err, ok := <-d.watcher.Errors:
			if !ok {
				return
			}
			ctrld.ProxyLogger.Load().Err(err).Msg("could not watch client info file")
		}
	}

}

func (d *dhcp) LookupIP(mac string) string {
	val, ok := d.ip.Load(mac)
	if !ok {
		return ""
	}
	return val.(string)
}

func (d *dhcp) LookupMac(ip string) string {
	val, ok := d.mac.Load(ip)
	if !ok {
		return ""
	}
	return val.(string)
}

func (d *dhcp) LookupHostnameByIP(ip string) string {
	val, ok := d.ip2name.Load(ip)
	if !ok {
		return ""
	}
	return val.(string)
}

func (d *dhcp) LookupHostnameByMac(mac string) string {
	val, ok := d.mac2name.Load(mac)
	if !ok {
		return ""
	}
	return val.(string)
}

func (d *dhcp) String() string {
	return "dhcp"
}

func (d *dhcp) List() []string {
	if d == nil {
		return nil
	}
	var ips []string
	d.ip.Range(func(key, value any) bool {
		ips = append(ips, value.(string))
		return true
	})
	d.mac.Range(func(key, value any) bool {
		ips = append(ips, key.(string))
		return true
	})
	return ips
}

func (d *dhcp) lookupIPByHostname(name string, v6 bool) string {
	if d == nil {
		return ""
	}
	var (
		rfc1918Addrs []netip.Addr
		others       []netip.Addr
	)
	d.ip2name.Range(func(key, value any) bool {
		if value != name {
			return true
		}
		if addr, err := netip.ParseAddr(key.(string)); err == nil && addr.Is6() == v6 {
			if addr.IsPrivate() {
				rfc1918Addrs = append(rfc1918Addrs, addr)
			} else {
				others = append(others, addr)
			}
		}
		return true
	})
	result := [][]netip.Addr{rfc1918Addrs, others}
	for _, addrs := range result {
		if len(addrs) > 0 {
			sort.Slice(addrs, func(i, j int) bool {
				return addrs[i].Less(addrs[j])
			})
			return addrs[0].String()
		}
	}
	return ""
}

// addLeaseFile watches the given lease file and reads it into the dhcp table.
func (d *dhcp) addLeaseFile(name string, format ctrld.LeaseFileFormat) error {
	if d.watcher == nil {
		return nil
	}
	d.leaseMu.Lock()
	defer d.leaseMu.Unlock()
	return d.addLeaseFileLocked(name, format)
}

// addLeaseFileLocked does the work of addLeaseFile. d.leaseMu must be held.
//
// The parent directory is watched so a write-to-temp + rename still produces
// events after the old inode is gone. The file itself is watched for in-place
// writes. The watch is added before the read, so a change after the read
// still sends an event.
//
// A lease file that does not exist adds no watch: most default lease paths
// are missing on a given host, and a directory watch on kqueue opens one fd
// per entry in that directory. refresh() picks the file up if it appears.
func (d *dhcp) addLeaseFileLocked(name string, format ctrld.LeaseFileFormat) error {
	name = filepath.Clean(name)
	setLeaseFile(name, format)
	if _, err := os.Stat(name); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("could not stat lease file: %w", err)
	}
	if dir := filepath.Dir(name); dir != "" && dir != "." {
		if err := d.watcher.Add(dir); err != nil {
			ctrld.ProxyLogger.Load().Debug().Err(err).Str("dir", dir).Msg("could not watch lease dir")
		}
	}
	if err := d.watcher.Add(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("could not watch lease file: %w", err)
	}
	fi, err := os.Stat(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("could not stat lease file: %w", err)
	}
	if err := d.readLeaseFile(name, format); err != nil {
		// The file can be removed between the stat and the read, e.g. by a
		// DHCP server that deletes and recreates it. The Create event or the
		// next refresh() reads it once it is back.
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("could not read lease file: %w", err)
	}
	if d.leaseFiles == nil {
		d.leaseFiles = make(map[string]os.FileInfo)
	}
	d.leaseFiles[name] = fi
	return nil
}

// refresh reads again each lease file that is not watched or that changed
// since the last read. It is a fallback for lost watcher events.
func (d *dhcp) refresh() error {
	if d.watcher == nil {
		return nil
	}
	d.leaseMu.Lock()
	defer d.leaseMu.Unlock()
	watched := make(map[string]struct{})
	for _, name := range d.watcher.WatchList() {
		watched[name] = struct{}{}
	}
	for name, format := range snapshotLeaseFiles() {
		fi, err := os.Stat(name)
		if err != nil {
			continue
		}
		_, isWatched := watched[name]
		if prev, ok := d.leaseFiles[name]; ok && isWatched && sameFileState(prev, fi) {
			continue
		}
		if err := d.addLeaseFileLocked(name, format); err != nil {
			ctrld.ProxyLogger.Load().Err(err).Str("file", name).Msg("could not refresh lease file")
		}
	}
	return nil
}

func sameFileState(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// readLeaseFile reads the lease file with given format, saving client information to dhcp table.
func (d *dhcp) readLeaseFile(name string, format ctrld.LeaseFileFormat) error {
	switch format {
	case ctrld.Dnsmasq:
		return d.dnsmasqReadClientInfoFile(name)
	case ctrld.IscDhcpd:
		return d.iscDHCPReadClientInfoFile(name)
	case ctrld.KeaDHCP4:
		return d.keaDhcp4ReadClientInfoFile(name)
	}
	return fmt.Errorf("unsupported format: %s, file: %s", format, name)
}

// dnsmasqReadClientInfoFile populates dhcp table with client info reading from dnsmasq lease file.
func (d *dhcp) dnsmasqReadClientInfoFile(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return d.dnsmasqReadClientInfoReader(f)

}

// dnsmasqReadClientInfoReader performs the same task as dnsmasqReadClientInfoFile,
// but by reading from an io.Reader instead of file.
func (d *dhcp) dnsmasqReadClientInfoReader(reader io.Reader) error {
	return lineread.Reader(reader, func(line []byte) error {
		fields := bytes.Fields(line)
		if len(fields) < 4 {
			return nil
		}

		mac := string(fields[1])
		if _, err := net.ParseMAC(mac); err != nil {
			// The second field is not a dhcp, skip.
			return nil
		}
		ip := normalizeIP(string(fields[2]))
		if net.ParseIP(ip) == nil {
			ctrld.ProxyLogger.Load().Warn().Msgf("invalid ip address entry: %q", ip)
			ip = ""
		}

		d.mac.Store(ip, mac)
		d.ip.Store(mac, ip)
		hostname := string(fields[3])
		if hostname == "*" {
			return nil
		}
		name := normalizeHostname(hostname)
		d.mac2name.Store(mac, name)
		d.ip2name.Store(ip, name)
		return nil
	})
}

// iscDHCPReadClientInfoFile populates dhcp table with client info reading from isc-dhcpd lease file.
func (d *dhcp) iscDHCPReadClientInfoFile(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return d.iscDHCPReadClientInfoReader(f)
}

// iscDHCPReadClientInfoReader performs the same task as iscDHCPReadClientInfoFile,
// but by reading from an io.Reader instead of file.
func (d *dhcp) iscDHCPReadClientInfoReader(reader io.Reader) error {
	s := bufio.NewScanner(reader)
	var ip, mac, hostname string
	for s.Scan() {
		line := s.Text()
		if strings.HasPrefix(line, "}") {
			d.mac.Store(ip, mac)
			d.ip.Store(mac, ip)
			if hostname != "" && hostname != "*" {
				name := normalizeHostname(hostname)
				d.mac2name.Store(mac, name)
				d.ip2name.Store(ip, hostname)
				ip, mac, hostname = "", "", ""
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "lease":
			ip = normalizeIP(strings.ToLower(fields[1]))
			if net.ParseIP(ip) == nil {
				ctrld.ProxyLogger.Load().Warn().Msgf("invalid ip address entry: %q", ip)
				ip = ""
			}
		case "hardware":
			if len(fields) >= 3 {
				mac = strings.ToLower(strings.TrimRight(fields[2], ";"))
				if _, err := net.ParseMAC(mac); err != nil {
					// Invalid dhcp, skip.
					mac = ""
				}
			}
		case "client-hostname":
			hostname = strings.Trim(fields[1], `";`)
		}
	}
	return nil
}

// keaDhcp4ReadClientInfoFile populates dhcp table with client info reading from kea dhcp4 lease file.
func (d *dhcp) keaDhcp4ReadClientInfoFile(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return d.keaDhcp4ReadClientInfoReader(bufio.NewReader(f))

}

// keaDhcp4ReadClientInfoReader performs the same task as keaDhcp4ReadClientInfoFile,
// but by reading from an io.Reader instead of file.
//
// Kea's lease file is not RFC 4180 CSV. Kea splits each row on commas and never
// quotes a field: it escapes commas and other special characters as "&#x<hex>"
// instead. The user_context column holds raw JSON, so its quotes are ordinary
// characters, and a strict CSV reader rejects the row. Each line is split on
// commas here, and a line that cannot be a lease is skipped, not fatal.
func (d *dhcp) keaDhcp4ReadClientInfoReader(r io.Reader) error {
	br := bufio.NewReader(r)
	lineNum, skipped, firstSkipped := 0, 0, 0
	for {
		line, readErr := br.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		if line != "" {
			lineNum++
			if !d.keaDhcp4ReadLeaseLine(strings.TrimRight(line, "\r\n")) {
				if skipped == 0 {
					firstSkipped = lineNum
				}
				skipped++
			}
		}
		if readErr == io.EOF {
			break
		}
	}
	if skipped > 0 {
		ctrld.ProxyLogger.Load().Warn().
			Int("skipped", skipped).
			Int("first_line", firstSkipped).
			Msg("skipped malformed kea dhcp4 lease lines")
	}
	return nil
}

// keaDhcp4ReadLeaseLine stores the client info of one Kea DHCPv4 lease line.
// It returns false for a non-empty line that has too few fields to be a lease.
// The header, blank lines and leases without a valid MAC are skipped silently.
func (d *dhcp) keaDhcp4ReadLeaseLine(line string) bool {
	if strings.TrimSpace(line) == "" {
		return true
	}
	record := strings.Split(line, ",")
	if len(record) < 9 {
		return false // hostname is at 9th field.
	}
	if record[0] == "address" {
		return true // skip header.
	}
	mac := record[1]
	if _, err := net.ParseMAC(mac); err != nil { // skip invalid MAC
		return true
	}
	ip := normalizeIP(record[0])
	if net.ParseIP(ip) == nil {
		ctrld.ProxyLogger.Load().Warn().Msgf("invalid ip address entry: %q", ip)
		ip = ""
	}

	d.mac.Store(ip, mac)
	d.ip.Store(mac, ip)
	hostname := record[8]
	if hostname == "*" {
		return true
	}
	name := normalizeHostname(hostname)
	d.mac2name.Store(mac, name)
	d.ip2name.Store(ip, name)
	return true
}

// addSelf populates current host info to dhcp, so queries from
// the host itself can be attached with proper client info.
func (d *dhcp) addSelf() {
	hostname, err := os.Hostname()
	if err != nil {
		ctrld.ProxyLogger.Load().Err(err).Msg("could not get hostname")
		return
	}
	hostname = normalizeHostname(hostname)
	d.ip2name.Store(ipV4Loopback, hostname)
	d.ip2name.Store(ipv6Loopback, hostname)
	found := false
	netmon.ForeachInterface(func(i netmon.Interface, prefixes []netip.Prefix) {
		mac := i.HardwareAddr.String()
		// Skip loopback interfaces, info was stored above.
		if mac == "" {
			return
		}
		addrs, _ := i.Addrs()
		for _, addr := range addrs {
			if found {
				return
			}
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			d.mac.Store(ip.String(), mac)
			d.ip.Store(mac, ip.String())
			if ip.To4() != nil {
				d.mac.Store(ipV4Loopback, mac)
			} else {
				d.mac.Store(ipv6Loopback, mac)
			}
			d.mac2name.Store(mac, hostname)
			d.ip2name.Store(ip.String(), hostname)
			// If we have self IP set, and this IP is it, use this IP only.
			if ip.String() == d.selfIP {
				found = true
				d.mac.Store(ipV4Loopback, mac)
				d.mac.Store(ipv6Loopback, mac)
			}
		}
	})
	for _, netIface := range router.SelfInterfaces() {
		mac := netIface.HardwareAddr.String()
		if mac == "" {
			return
		}
		d.mac2name.Store(mac, hostname)
		addrs, _ := netIface.Addrs()
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			d.mac.LoadOrStore(ip.String(), mac)
			d.ip.LoadOrStore(mac, ip.String())
			d.ip2name.Store(ip.String(), hostname)
		}
	}
}
