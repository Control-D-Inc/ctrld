package openwrt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kardianos/service"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/internal/router/dnsmasq"
)

const (
	Name                           = "openwrt"
	openwrtDNSMasqConfigName       = "ctrld.conf"
	openwrtDNSMasqDefaultConfigDir = "/tmp/dnsmasq.d"
)

var openwrtDnsmasqDefaultConfigPath = filepath.Join(openwrtDNSMasqDefaultConfigDir, openwrtDNSMasqConfigName)

// dnsmasqConflictingOptions are UCI dnsmasq options that turn into dnsmasq
// keywords ctrld also writes in its dnsmasq config. dnsmasq refuses to start
// when one of them is set twice ("illegal repeated keyword"), so ctrld removes
// them from UCI while it runs and puts them back on cleanup.
var dnsmasqConflictingOptions = []string{
	"cachesize", // --cache-size
	"addsubnet", // --add-subnet
}

type Openwrt struct {
	cfg *ctrld.Config
	// savedDnsmasqOptions holds the UCI values removed by Setup, keyed by option name.
	savedDnsmasqOptions map[string]string
}

// runUCI runs the uci command; tests replace it.
var runUCI = uci

// New returns a router.Router for configuring/setup/run ctrld on Openwrt routers.
func New(cfg *ctrld.Config) *Openwrt {
	return &Openwrt{cfg: cfg}
}

func (o *Openwrt) ConfigureService(svc *service.Config) error {
	svc.Option["SysvScript"] = openWrtScript
	return nil
}

func (o *Openwrt) Install(config *service.Config) error {
	return exec.Command("/etc/init.d/ctrld", "enable").Run()
}

func (o *Openwrt) Uninstall(config *service.Config) error {
	return nil
}

func (o *Openwrt) PreRun() error {
	return nil
}

func (o *Openwrt) Setup() error {
	if o.cfg.FirstListener().IsDirectDnsListener() {
		return nil
	}
	// GL.iNet Manual DNS can be turned on after the install, so check it on
	// each start instead of leaving LAN DNS split between ctrld and dnsproxy.
	if err := glinetManualDNSConflict(o.cfg.FirstListener().Port); err != nil {
		return err
	}

	if err := o.removeConflictingDnsmasqOptions(); err != nil {
		return err
	}

	data, err := dnsmasq.ConfTmpl(dnsmasq.ConfigContentTmpl, o.cfg)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dnsmasqConfPathFromUbus(), []byte(data), 0600); err != nil {
		return err
	}
	// Restart dnsmasq service.
	if err := restartDNSMasq(); err != nil {
		return err
	}
	return nil
}

func (o *Openwrt) Cleanup() error {
	if o.cfg.FirstListener().IsDirectDnsListener() {
		return nil
	}
	// Remove the custom dnsmasq config
	if err := os.Remove(dnsmasqConfPathFromUbus()); err != nil {
		return err
	}

	if err := o.restoreConflictingDnsmasqOptions(); err != nil {
		return err
	}

	// Restart dnsmasq service.
	if err := restartDNSMasq(); err != nil {
		return err
	}
	return nil
}

// removeConflictingDnsmasqOptions saves and deletes every UCI dnsmasq option
// in dnsmasqConflictingOptions that is set, then commits once.
func (o *Openwrt) removeConflictingDnsmasqOptions() error {
	changed := false
	for _, name := range dnsmasqConflictingOptions {
		key := "dhcp.@dnsmasq[0]." + name
		val, err := runUCI("get", key)
		if err != nil {
			continue
		}
		if o.savedDnsmasqOptions == nil {
			o.savedDnsmasqOptions = make(map[string]string)
		}
		o.savedDnsmasqOptions[name] = val
		if _, err := runUCI("delete", key); err != nil {
			return err
		}
		changed = true
	}
	if !changed {
		return nil
	}
	_, err := runUCI("commit", "dhcp")
	return err
}

// restoreConflictingDnsmasqOptions sets back the UCI values saved by
// removeConflictingDnsmasqOptions, then commits once.
func (o *Openwrt) restoreConflictingDnsmasqOptions() error {
	if len(o.savedDnsmasqOptions) == 0 {
		return nil
	}
	for _, name := range dnsmasqConflictingOptions {
		val, ok := o.savedDnsmasqOptions[name]
		if !ok {
			continue
		}
		if _, err := runUCI("set", fmt.Sprintf("dhcp.@dnsmasq[0].%s=%s", name, val)); err != nil {
			return err
		}
	}
	if _, err := runUCI("commit", "dhcp"); err != nil {
		return err
	}
	o.savedDnsmasqOptions = nil
	return nil
}

// glinetDNSProxyConfig is the config of the dnsproxy that GL.iNet firmware
// runs for its "Manual DNS" setting; tests replace it.
var glinetDNSProxyConfig = "/etc/dnsproxy/dnsproxy.yaml"

// ErrGLiNetManualDNSEnabled is returned by Setup when GL.iNet "Manual DNS" is on.
var ErrGLiNetManualDNSEnabled = errors.New(`the GL.iNet "Manual DNS" feature is enabled, which conflicts with ctrld: ` +
	`dnsmasq sends LAN and VPN client DNS to GL.iNet's dnsproxy instead of ctrld, so Control D sees those queries as the router. ` +
	`Turn off Network > DNS > Manual DNS in the GL.iNet admin panel, then restart ctrld`)

// glinetManualDNSConflict reports ErrGLiNetManualDNSEnabled when GL.iNet
// "Manual DNS" is on.
//
// Manual DNS starts GL.iNet's dnsproxy and adds it to the main dnsmasq as a
// loopback server (server='127.0.0.1#5453' on firmware 4.11.0). ctrld adds
// its own server line, so dnsmasq then has two upstreams and can send every
// query to dnsproxy. A loopback server on any port other than ctrld's counts,
// because the dnsproxy port is not fixed.
func glinetManualDNSConflict(ctrldPort int) error {
	if _, err := os.Stat(glinetDNSProxyConfig); err != nil {
		return nil
	}
	servers, err := runUCI("get", "dhcp.@dnsmasq[0].server")
	if err != nil {
		return nil
	}
	for _, server := range strings.Fields(servers) {
		host, port, ok := strings.Cut(server, "#")
		if !ok {
			continue
		}
		switch host {
		case "127.0.0.1", "::1", "localhost":
		default:
			continue
		}
		if port != strconv.Itoa(ctrldPort) {
			return ErrGLiNetManualDNSEnabled
		}
	}
	return nil
}

func restartDNSMasq() error {
	if out, err := exec.Command("/etc/init.d/dnsmasq", "restart").CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %w", string(out), err)
	}
	return nil
}

var errUCIEntryNotFound = errors.New("uci: Entry not found")

func uci(args ...string) (string, error) {
	cmd := exec.Command("uci", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if strings.HasPrefix(stderr.String(), errUCIEntryNotFound.Error()) {
			return "", errUCIEntryNotFound
		}
		return "", fmt.Errorf("%s:%w", stderr.String(), err)
	}
	return strings.TrimSpace(stdout.String()), nil
}

// openwrtServiceList represents openwrt services config.
type openwrtServiceList struct {
	Dnsmasq dnsmasqConf `json:"dnsmasq"`
}

// dnsmasqConf represents dnsmasq config.
type dnsmasqConf struct {
	Instances map[string]confInstances `json:"instances"`
}

// confInstances represents an instance config of a service.
type confInstances struct {
	Mount map[string]string `json:"mount"`
}

// dnsmasqConfPath returns the dnsmasq config path.
//
// Since version 24.10, openwrt makes some changes to dnsmasq to support
// multiple instances of dnsmasq. This change causes breaking changes to
// software which depends on the default dnsmasq path.
//
// There are some discussion/PRs in openwrt repo to address this:
//
// - https://github.com/openwrt/openwrt/pull/16806
// - https://github.com/openwrt/openwrt/pull/16890
//
// In the meantime, workaround this problem by querying the actual config path
// by querying ubus service list.
func dnsmasqConfPath(r io.Reader) string {
	var svc openwrtServiceList
	if err := json.NewDecoder(r).Decode(&svc); err != nil {
		return openwrtDnsmasqDefaultConfigPath
	}
	for _, inst := range svc.Dnsmasq.Instances {
		for mount := range inst.Mount {
			dirName := filepath.Base(mount)
			parts := strings.Split(dirName, ".")
			if len(parts) < 2 {
				continue
			}
			if parts[0] == "dnsmasq" && parts[len(parts)-1] == "d" {
				return filepath.Join(mount, openwrtDNSMasqConfigName)
			}
		}
	}
	return openwrtDnsmasqDefaultConfigPath
}

// dnsmasqConfPathFromUbus get dnsmasq config path from ubus service list.
func dnsmasqConfPathFromUbus() string {
	output, err := exec.Command("ubus", "call", "service", "list").Output()
	if err != nil {
		return openwrtDnsmasqDefaultConfigPath
	}
	return dnsmasqConfPath(bytes.NewReader(output))
}
