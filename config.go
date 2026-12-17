package ctrld

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ameshkov/dnsstamps"
	"github.com/go-playground/validator/v10"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
	"golang.org/x/sync/singleflight"
	"tailscale.com/net/tsaddr"
	"tailscale.com/util/backoff"

	"github.com/Control-D-Inc/ctrld/internal/dnsrcode"
	ctrldnet "github.com/Control-D-Inc/ctrld/internal/net"
)

// IpStackBoth ...
const (
	// IpStackBoth indicates that ctrld will use either ipv4 or ipv6 for connecting to upstream,
	// depending on which stack is available when receiving the DNS query.
	IpStackBoth = "both"
	// IpStackV4 indicates that ctrld will use only ipv4 for connecting to upstream.
	IpStackV4 = "v4"
	// IpStackV6 indicates that ctrld will use only ipv6 for connecting to upstream.
	IpStackV6 = "v6"
	// IpStackSplit indicates that ctrld will use either ipv4 or ipv6 for connecting to upstream,
	// depending on the record type of the DNS query.
	IpStackSplit = "split"

	// FreeDnsDomain is the domain name of free ControlD service.
	FreeDnsDomain = "freedns.controld.com"
	// FreeDNSBoostrapIP is the IP address of freedns.controld.com.
	FreeDNSBoostrapIP = "76.76.2.11"
	// FreeDNSBoostrapIPv6 is the IPv6 address of freedns.controld.com.
	FreeDNSBoostrapIPv6 = "2606:1a40::11"
	// PremiumDnsDomain is the domain name of premium ControlD service.
	PremiumDnsDomain = "dns.controld.com"
	// PremiumDNSBoostrapIP is the IP address of dns.controld.com.
	PremiumDNSBoostrapIP = "76.76.2.22"
	// PremiumDNSBoostrapIPv6 is the IPv6 address of dns.controld.com.
	PremiumDNSBoostrapIPv6 = "2606:1a40::22"

	// freeDnsDomainDev is the domain name of free ControlD service on dev env.
	freeDnsDomainDev = "freedns.controld.dev"
	// freeDNSBoostrapIP is the IP address of freedns.controld.dev.
	freeDNSBoostrapIP = "176.125.239.11"
	// freeDNSBoostrapIPv6 is the IPv6 address of freedns.controld.com.
	freeDNSBoostrapIPv6 = "2606:1a40:f000::11"
	// premiumDnsDomainDev is the domain name of premium ControlD service on dev env.
	premiumDnsDomainDev = "dns.controld.dev"
	// premiumDNSBoostrapIP is the IP address of dns.controld.dev.
	premiumDNSBoostrapIP = "176.125.239.22"
	// premiumDNSBoostrapIPv6 is the IPv6 address of dns.controld.dev.
	premiumDNSBoostrapIPv6 = "2606:1a40:f000::22"

	controlDComDomain = "controld.com"
	controlDNetDomain = "controld.net"
	controlDDevDomain = "controld.dev"

	// nextDNSDomain is the parent domain of the NextDNS DoH endpoints. Beside
	// dns.nextdns.io, NextDNS serves alternative endpoints under it, such as
	// ultralow.dns.nextdns.io and anycast.dns2.nextdns.io, which are the same
	// service and take the same client info headers.
	nextDNSDomain = "nextdns.io"

	endpointPrefixHTTPS = "https://"
	endpointPrefixQUIC  = "quic://"
	endpointPrefixH3    = "h3://"
	endpointPrefixSdns  = "sdns://"

	rebootstrapNotStarted = 0
	rebootstrapStarted    = 1
	rebootstrapInProgress = 2
)

var (
	controldParentDomains  = []string{controlDComDomain, controlDNetDomain, controlDDevDomain}
	controldVerifiedDomain = map[string]string{
		controlDComDomain: "verify.controld.com",
		controlDDevDomain: "verify.controld.dev",
	}
)

// IsControlDVerifyDomain reports whether domain is Control D's verify domain
// (verify.controld.com or verify.controld.dev) or a name under it, such as
// the <resolver id>.verify.controld.com lookup that forces a config refresh.
func IsControlDVerifyDomain(domain string) bool {
	domain = dns.Fqdn(domain)
	for _, verify := range controldVerifiedDomain {
		if dns.IsSubDomain(dns.Fqdn(verify), domain) {
			return true
		}
	}
	return false
}

// SetConfigName set the config name that ctrld will look for.
// DEPRECATED: use SetConfigNameWithPath instead.
func SetConfigName(v *viper.Viper, name string) {
	configPath := "$HOME"
	// viper has its own way to get user home directory:  https://github.com/spf13/viper/blob/v1.14.0/util.go#L134
	// To be consistent, we prefer os.UserHomeDir instead.
	if homeDir, err := os.UserHomeDir(); err == nil {
		configPath = homeDir
	}
	SetConfigNameWithPath(v, name, configPath)
}

// SetConfigNameWithPath set the config path and name that ctrld will look for.
func SetConfigNameWithPath(v *viper.Viper, name, configPath string) {
	v.SetConfigName(name)
	v.AddConfigPath(configPath)
	v.AddConfigPath(".")
}

// InitConfig initializes default config values for given *viper.Viper instance.
func InitConfig(v *viper.Viper, name string) {
	v.SetDefault("listener", map[string]*ListenerConfig{
		"0": {
			IP:   "",
			Port: 0,
			Policy: &ListenerPolicyConfig{
				Name: "Main Policy",
				Networks: []Rule{
					{"network.0": []string{"upstream.0"}},
				},
				Rules: []Rule{
					{"example.com": []string{"upstream.0"}},
					{"*.ads.com": []string{"upstream.1"}},
				},
			},
		},
	})
	v.SetDefault("network", map[string]*NetworkConfig{
		"0": {
			Name:  "Network 0",
			Cidrs: []string{"0.0.0.0/0"},
		},
	})
	v.SetDefault("upstream", map[string]*UpstreamConfig{
		"0": {
			BootstrapIP: FreeDNSBoostrapIP,
			Name:        "Control D - Anti-Malware",
			Type:        ResolverTypeDOH,
			Endpoint:    "https://freedns.controld.com/p1",
			Timeout:     5000,
		},
		"1": {
			BootstrapIP: FreeDNSBoostrapIP,
			Name:        "Control D - No Ads",
			Type:        ResolverTypeDOQ,
			Endpoint:    "p2.freedns.controld.com",
			Timeout:     3000,
		},
	})
}

// Config represents ctrld supported configuration.
type Config struct {
	Service  ServiceConfig              `mapstructure:"service" toml:"service,omitempty"`
	Listener map[string]*ListenerConfig `mapstructure:"listener" toml:"listener" validate:"min=1,dive,keys,listenerkey,endkeys,required"`
	Network  map[string]*NetworkConfig  `mapstructure:"network" toml:"network" validate:"min=1,dive"`
	Upstream map[string]*UpstreamConfig `mapstructure:"upstream" toml:"upstream" validate:"min=1,dive"`
}

// HasUpstreamSendClientInfo reports whether the config has any upstream
// is configured to send client info to Control D DNS server.
func (c *Config) HasUpstreamSendClientInfo() bool {
	for _, uc := range c.Upstream {
		if uc.UpstreamSendClientInfo() {
			return true
		}
	}
	return false
}

// FirstListener returns the listener with the lowest numeric key, or nil if
// no listener key is a number.
func (c *Config) FirstListener() *ListenerConfig {
	key, ok := c.FirstListenerKey()
	if !ok {
		return nil
	}
	return c.Listener[key]
}

// FirstListenerKey returns the key that FirstListener reads. ok is false when
// no key is a number.
func (c *Config) FirstListenerKey() (key string, ok bool) {
	return lowestNumberedKey(c.Listener)
}

// FirstUpstream returns the upstream with the lowest numeric key, or nil if
// no upstream key is a number. It skips the internal_N upstreams that ctrld
// adds itself.
func (c *Config) FirstUpstream() *UpstreamConfig {
	key, ok := lowestNumberedKey(c.Upstream)
	if !ok {
		return nil
	}
	return c.Upstream[key]
}

// lowestNumberedKey returns the key with the lowest number. ok is false when
// no key is a number. It returns the key itself, so a key such as "01" finds
// its own value. Of keys with the same number, such as "1" and "01", the
// plain number wins, as other code looks a key up by its number. Then string
// order decides, so the result is the same each time.
func lowestNumberedKey[V any](m map[string]*V) (key string, ok bool) {
	firstNum := 0
	for k := range m {
		n, err := strconv.Atoi(k)
		if err != nil {
			continue
		}
		if !ok || n < firstNum || (n == firstNum && keyBefore(k, key, n)) {
			key, firstNum, ok = k, n, true
		}
	}
	return key, ok
}

// keyBefore reports whether key a goes before key b, for two keys with the
// number n.
func keyBefore(a, b string, n int) bool {
	canonical := strconv.Itoa(n)
	if a == canonical || b == canonical {
		return a == canonical
	}
	return a < b
}

// ServiceConfig specifies the general ctrld config.
type ServiceConfig struct {
	// AllowUnprivilegedLogSend is a macOS-only, administrator-controlled opt-in.
	AllowUnprivilegedLogSend bool `mapstructure:"allow_unprivileged_log_send" toml:"allow_unprivileged_log_send,omitempty"`

	LogLevel                string         `mapstructure:"log_level" toml:"log_level,omitempty"`
	LogPath                 string         `mapstructure:"log_path" toml:"log_path,omitempty"`
	LogMaxSizeMB            int            `mapstructure:"log_max_size_mb" toml:"log_max_size_mb,omitempty" validate:"omitempty,gte=1,lte=1024"`
	LogMaxBackups           *int           `mapstructure:"log_max_backups" toml:"log_max_backups,omitempty" validate:"omitempty,gte=0,lte=64"`
	CacheEnable             bool           `mapstructure:"cache_enable" toml:"cache_enable,omitempty"`
	CacheSize               int            `mapstructure:"cache_size" toml:"cache_size,omitempty"`
	CacheTTLOverride        int            `mapstructure:"cache_ttl_override" toml:"cache_ttl_override,omitempty"`
	CacheNegativeTTL        int            `mapstructure:"cache_negative_ttl" toml:"cache_negative_ttl,omitempty"`
	CacheServfailTTL        int            `mapstructure:"cache_servfail_ttl" toml:"cache_servfail_ttl,omitempty"`
	CacheTTLMin             int            `mapstructure:"cache_ttl_min" toml:"cache_ttl_min,omitempty"`
	CacheTTLMax             int            `mapstructure:"cache_ttl_max" toml:"cache_ttl_max,omitempty"`
	CacheServeStale         bool           `mapstructure:"cache_serve_stale" toml:"cache_serve_stale,omitempty"`
	CacheFlushDomains       []string       `mapstructure:"cache_flush_domains" toml:"cache_flush_domains" validate:"max=256"`
	MaxConcurrentRequests   *int           `mapstructure:"max_concurrent_requests" toml:"max_concurrent_requests,omitempty" validate:"omitempty,gte=0"`
	DHCPLeaseFile           string         `mapstructure:"dhcp_lease_file_path" toml:"dhcp_lease_file_path" validate:"omitempty,leasefile"`
	DHCPLeaseFileFormat     string         `mapstructure:"dhcp_lease_file_format" toml:"dhcp_lease_file_format" validate:"required_unless=DHCPLeaseFile '',omitempty,oneof=dnsmasq isc-dhcp kea-dhcp4"`
	DiscoverMDNS            *bool          `mapstructure:"discover_mdns" toml:"discover_mdns,omitempty"`
	DiscoverARP             *bool          `mapstructure:"discover_arp" toml:"discover_arp,omitempty"`
	DiscoverDHCP            *bool          `mapstructure:"discover_dhcp" toml:"discover_dhcp,omitempty"`
	DiscoverPtr             *bool          `mapstructure:"discover_ptr" toml:"discover_ptr,omitempty"`
	DiscoverHosts           *bool          `mapstructure:"discover_hosts" toml:"discover_hosts,omitempty"`
	DiscoverRefreshInterval int            `mapstructure:"discover_refresh_interval" toml:"discover_refresh_interval,omitempty"`
	ClientIDPref            string         `mapstructure:"client_id_preference" toml:"client_id_preference,omitempty" validate:"omitempty,oneof=host mac"`
	MetricsQueryStats       bool           `mapstructure:"metrics_query_stats" toml:"metrics_query_stats,omitempty"`
	MetricsListener         string         `mapstructure:"metrics_listener" toml:"metrics_listener,omitempty"`
	DnsWatchdogEnabled      *bool          `mapstructure:"dns_watchdog_enabled" toml:"dns_watchdog_enabled,omitempty"`
	DnsWatchdogInvterval    *time.Duration `mapstructure:"dns_watchdog_interval" toml:"dns_watchdog_interval,omitempty"`
	RefetchTime             *int           `mapstructure:"refetch_time" toml:"refetch_time,omitempty"`
	ForceRefetchWaitTime    *int           `mapstructure:"force_refetch_wait_time" toml:"force_refetch_wait_time,omitempty"`
	LeakOnUpstreamFailure   *bool          `mapstructure:"leak_on_upstream_failure" toml:"leak_on_upstream_failure,omitempty"`
	InterceptMode           string         `mapstructure:"intercept_mode" toml:"intercept_mode,omitempty" validate:"omitempty,oneof=off dns hard"`
	NRPTRecoveryMaxAttempts *int           `mapstructure:"nrpt_recovery_max_attempts" toml:"nrpt_recovery_max_attempts,omitempty" validate:"omitempty,gte=0"`
	NRPTRecoveryCooldown    *time.Duration `mapstructure:"nrpt_recovery_cooldown" toml:"nrpt_recovery_cooldown,omitempty"`
	Daemon                  bool           `mapstructure:"-" toml:"-"`
	AllocateIP              bool           `mapstructure:"-" toml:"-"`
}

// NetworkConfig specifies configuration for networks where ctrld will handle requests.
type NetworkConfig struct {
	Name   string       `mapstructure:"name" toml:"name,omitempty"`
	Cidrs  []string     `mapstructure:"cidrs" toml:"cidrs,omitempty" validate:"dive,cidr"`
	IPNets []*net.IPNet `mapstructure:"-" toml:"-"`
}

// UpstreamConfig specifies configuration for upstreams that ctrld will forward requests to.
type UpstreamConfig struct {
	Name        string `mapstructure:"name" toml:"name,omitempty"`
	Type        string `mapstructure:"type" toml:"type,omitempty" validate:"oneof=doh doh3 dot doq os legacy sdns ''"`
	Endpoint    string `mapstructure:"endpoint" toml:"endpoint,omitempty"`
	BootstrapIP string `mapstructure:"bootstrap_ip" toml:"bootstrap_ip,omitempty"`
	Domain      string `mapstructure:"-" toml:"-"`
	// InternalDomain is set only by ctrld, on the upstreams it generates for
	// organization Internal Domains, to the mode they serve. It is never read
	// from or written to a configuration file, so an upstream a configuration
	// defines is never mistaken for a generated one, whatever it is named.
	InternalDomain string `mapstructure:"-" toml:"-"`
	IPStack        string `mapstructure:"ip_stack" toml:"ip_stack,omitempty" validate:"ipstack"`
	Timeout        int    `mapstructure:"timeout" toml:"timeout,omitempty" validate:"gte=0"`
	// The caller should not access this field directly.
	// Use UpstreamSendClientInfo instead.
	SendClientInfo *bool `mapstructure:"send_client_info" toml:"send_client_info,omitempty"`
	// The caller should not access this field directly.
	// Use IsDiscoverable instead.
	Discoverable *bool `mapstructure:"discoverable" toml:"discoverable"`
	// The caller should not access this field directly.
	// Use AllowsOSFallback instead.
	OSFallback *bool `mapstructure:"os_fallback" toml:"os_fallback,omitempty"`

	g           singleflight.Group
	rebootstrap atomic.Int64
	// rebootstrapHard is set when a pending re-bootstrap must retire the old
	// transports at once, cancelling their active requests. A re-bootstrap
	// requested only by ReBootstrapAfterTimeout leaves it unset, and the old
	// transports then drain (see drainTransports).
	rebootstrapHard atomic.Bool
	// drainMu guards draining: transports replaced after a query timeout that
	// still finish the requests already on them.
	drainMu       sync.Mutex
	draining      []*drainingTransports
	bootstrapIPs  []string
	bootstrapIPs4 []string
	bootstrapIPs6 []string
	// transportMu guards the transport slots below. A query reads them while
	// another query that runs a re-bootstrap replaces them.
	transportMu        sync.RWMutex
	transport          *http.Transport
	transportOnce      sync.Once
	transport4         *http.Transport
	transport6         *http.Transport
	http3RoundTripper  http.RoundTripper
	http3RoundTripper4 http.RoundTripper
	http3RoundTripper6 http.RoundTripper
	doqConnPool        *doqConnPool
	doqConnPool4       *doqConnPool
	doqConnPool6       *doqConnPool
	dotClientPool      *dotConnPool
	dotClientPool4     *dotConnPool
	dotClientPool6     *dotConnPool
	certPool           *x509.CertPool
	u                  *url.URL
	fallbackOnce       sync.Once
	uid                string

	// bootstrapIncomplete is set while the bootstrap addresses lack a family
	// the ip_stack needs; the next re-bootstrap looks them up again.
	bootstrapIncomplete atomic.Bool
	// directFallback is set once FallbackToDirectIP has fired: DoH and DoH3
	// then also try the Control D direct IPs when the bootstrap addresses fail.
	directFallback atomic.Bool
}

// ListenerConfig specifies the networks configuration that ctrld will run on.
type ListenerConfig struct {
	IP              string                `mapstructure:"ip" toml:"ip,omitempty" validate:"iporempty"`
	Port            int                   `mapstructure:"port" toml:"port,omitempty" validate:"gte=0"`
	Restricted      bool                  `mapstructure:"restricted" toml:"restricted,omitempty"`
	AllowWanClients bool                  `mapstructure:"allow_wan_clients" toml:"allow_wan_clients,omitempty"`
	Policy          *ListenerPolicyConfig `mapstructure:"policy" toml:"policy,omitempty"`
}

// IsDirectDnsListener reports whether ctrld can be a direct listener on port 53.
// It returns true only if ctrld can listen on port 53 for all interfaces. That means
// there's no other software listening on port 53.
//
// If someone listening on port 53, or ctrld could only listen on port 53 for a specific
// interface, ctrld could only be configured as a DNS forwarder.
func (lc *ListenerConfig) IsDirectDnsListener() bool {
	if lc == nil || lc.Port != 53 {
		return false
	}
	switch lc.IP {
	case "", "::", "0.0.0.0":
		return true
	default:
		return false
	}
}

// ListenerPolicyConfig specifies the policy rules for ctrld to filter incoming requests.
type ListenerPolicyConfig struct {
	Name                 string   `mapstructure:"name" toml:"name,omitempty"`
	Networks             []Rule   `mapstructure:"networks" toml:"networks,omitempty,inline,multiline" validate:"dive,len=1"`
	Rules                []Rule   `mapstructure:"rules" toml:"rules,omitempty,inline,multiline" validate:"dive,len=1"`
	Macs                 []Rule   `mapstructure:"macs" toml:"macs,omitempty,inline,multiline" validate:"dive,len=1"`
	FailoverRcodes       []string `mapstructure:"failover_rcodes" toml:"failover_rcodes,omitempty" validate:"dive,dnsrcode"`
	FailoverRcodeNumbers []int    `mapstructure:"-" toml:"-"`
}

// Rule is a map from source to list of upstreams.
// ctrld uses rule to perform requests matching and forward
// the request to corresponding upstreams if it's matched.
type Rule map[string][]string

// Init initialized necessary values for an UpstreamConfig.
func (uc *UpstreamConfig) Init() {
	if err := uc.initDnsStamps(); err != nil {
		ProxyLogger.Load().Fatal().Err(err).Msg("invalid DNS Stamps")
	}
	uc.initDoHScheme()
	uc.uid = upstreamUID()
	if u, err := url.Parse(uc.Endpoint); err == nil {
		uc.Domain = u.Hostname()
		switch uc.Type {
		case ResolverTypeDOH, ResolverTypeDOH3:
			uc.u = u
		}
	}
	if uc.Domain == "" {
		if !strings.Contains(uc.Endpoint, ":") {
			uc.Domain = uc.Endpoint
			uc.Endpoint = net.JoinHostPort(uc.Endpoint, defaultPortFor(uc.Type))
		}
		host, _, _ := net.SplitHostPort(uc.Endpoint)
		uc.Domain = host
		if net.ParseIP(uc.Domain) != nil {
			uc.BootstrapIP = uc.Domain
		}
	}
	if uc.IPStack == "" {
		if uc.IsControlD() {
			uc.IPStack = IpStackSplit
		} else {
			uc.IPStack = IpStackBoth
		}
	}
}

// VerifyMsg creates and returns a new DNS message could be used for testing upstream health.
func (uc *UpstreamConfig) VerifyMsg() *dns.Msg {
	msg := new(dns.Msg)
	msg.RecursionDesired = true
	msg.SetQuestion(".", dns.TypeNS)
	msg.SetEdns0(4096, false) // ensure handling of large DNS response
	return msg
}

// VerifyDomain returns the domain name that could be resolved by the upstream endpoint.
// It returns empty for non-ControlD upstream endpoint.
func (uc *UpstreamConfig) VerifyDomain() string {
	domain := uc.Domain
	if domain == "" {
		if u, err := url.Parse(uc.Endpoint); err == nil {
			domain = u.Hostname()
		}
	}
	for _, parent := range controldParentDomains {
		if dns.IsSubDomain(parent, domain) {
			return controldVerifiedDomain[parent]
		}
	}
	return ""
}

// UpstreamSendClientInfo reports whether the upstream is
// configured to send client info to Control D DNS server.
//
// Client info includes:
//   - MAC
//   - Lan IP
//   - Hostname
func (uc *UpstreamConfig) UpstreamSendClientInfo() bool {
	if uc.SendClientInfo != nil {
		return *uc.SendClientInfo
	}
	switch uc.Type {
	case ResolverTypeDOH, ResolverTypeDOH3:
		if uc.IsControlD() || uc.isNextDNS() {
			return true
		}
	}
	return false
}

// AllowsOSFallback reports whether a query that this upstream failed may be
// retried through the OS resolver. It is true unless the configuration sets
// os_fallback = false.
func (uc *UpstreamConfig) AllowsOSFallback() bool {
	if uc == nil || uc.OSFallback == nil {
		return true
	}
	return *uc.OSFallback
}

// IsDiscoverable reports whether the upstream can be used for PTR discovery.
// The caller must ensure uc.Init() was called before calling this.
func (uc *UpstreamConfig) IsDiscoverable() bool {
	if uc.Discoverable != nil {
		return *uc.Discoverable
	}
	switch uc.Type {
	case ResolverTypeOS, ResolverTypeLegacy, ResolverTypePrivate, ResolverTypeLocal:
		if ip, err := netip.ParseAddr(uc.Domain); err == nil {
			return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || tsaddr.CGNATRange().Contains(ip)
		}
	}
	return false
}

// BootstrapIPs returns the bootstrap IPs list of upstreams.
func (uc *UpstreamConfig) BootstrapIPs() []string {
	return uc.bootstrapIPs
}

// SetCertPool sets the system cert pool used for TLS connections.
func (uc *UpstreamConfig) SetCertPool(cp *x509.CertPool) {
	uc.certPool = cp
}

// UID returns the unique identifier of the upstream.
func (uc *UpstreamConfig) UID() string {
	return uc.uid
}

// bootstrapLookupFn resolves domain for bootstrapping. It is a variable so
// tests control the lookup result.
var bootstrapLookupFn = lookupIP

// SetupBootstrapIP manually find all available IPs of the upstream.
// The first usable IP will be used as bootstrap IP of the upstream.
// The upstream domain will be looked up using following orders:
//
// - Current system DNS settings.
// - Direct IPs table for ControlD upstreams.
// - ControlD Bootstrap DNS 76.76.2.22
//
// The later sources fill in what the earlier ones could not: the whole list,
// and also an address family the ip_stack needs that a lookup left out, such
// as an AAAA-only answer for a split-stack upstream, whose A queries need IPv4.
//
// The setup process will block until there's usable IPs found. A result that
// still lacks a needed family is used as it is, and the next re-bootstrap
// looks the missing family up again.
func (uc *UpstreamConfig) SetupBootstrapIP() {
	b := backoff.NewBackoff("setupBootstrapIP", func(format string, args ...any) {}, 10*time.Second)
	nss := initDefaultOsResolver()
	for {
		if ips := uc.lookupBootstrapIPs(nss); len(ips) > 0 {
			uc.setBootstrapIPs(ips)
			break
		}
		ProxyLogger.Load().Warn().Msg("could not resolve bootstrap IPs, retrying...")
		b.BackOff(context.Background(), errors.New("no bootstrap IPs"))
	}
	ProxyLogger.Load().Debug().Msgf("bootstrap IPs: %v", uc.bootstrapIPs)
}

// lookupBootstrapIPs runs one round of the bootstrap lookup through nss and the
// fallback sources, and returns what it found, which may be incomplete for the
// ip_stack or empty.
func (uc *UpstreamConfig) lookupBootstrapIPs(nss []string) []string {
	isControlD := uc.IsControlD()
	ips := bootstrapLookupFn(uc.Domain, uc.Timeout, nss)
	// For ControlD upstream, the bootstrap IPs could not be RFC 1918 addresses,
	// filtering them out here to prevent weird behavior.
	if isControlD {
		n := 0
		for _, ip := range ips {
			netIP := net.ParseIP(ip)
			if netIP != nil && !netIP.IsPrivate() {
				ips[n] = ip
				n++
			}
		}
		ips = ips[:n]
		if !uc.bootstrapComplete(ips) {
			ProxyLogger.Load().Warn().Msgf("incomplete records for %q (%v), filling in from direct IP table", uc.Domain, ips)
			ips = mergeMissingFamilies(ips, bootstrapIPsFromControlDDomain(uc.Domain))
		}
	}
	if !uc.bootstrapComplete(ips) {
		ProxyLogger.Load().Warn().Msgf("incomplete records for %q (%v), using bootstrap server: %s", uc.Domain, ips, PremiumDNSBoostrapIP)
		ips = mergeMissingFamilies(ips, bootstrapLookupFn(uc.Domain, uc.Timeout, []string{net.JoinHostPort(PremiumDNSBoostrapIP, "53")}))
	}
	return ips
}

// setBootstrapIPs replaces the bootstrap addresses, and records whether they
// cover the families the ip_stack needs.
func (uc *UpstreamConfig) setBootstrapIPs(ips []string) {
	ips4, ips6 := splitAddressFamilies(ips)
	uc.bootstrapIPs, uc.bootstrapIPs4, uc.bootstrapIPs6 = ips, ips4, ips6
	complete := uc.bootstrapComplete(ips)
	uc.bootstrapIncomplete.Store(!complete)
	if !complete {
		ProxyLogger.Load().Warn().Msgf("bootstrap IPs for %q lack an address family needed by ip_stack %q: %v; will look up again on re-bootstrap", uc.Domain, uc.IPStack, ips)
	}
}

// bootstrapComplete reports whether ips cover the address families the
// upstream's ip_stack needs: IPv4 for v4, IPv6 for v6, either for both, and
// for split IPv4 for A queries plus IPv6 for the others when the host has IPv6.
// An IPv4-only host never needs IPv6.
func (uc *UpstreamConfig) bootstrapComplete(ips []string) bool {
	ips4, ips6 := splitAddressFamilies(ips)
	switch uc.IPStack {
	case IpStackV4:
		return len(ips4) > 0
	case IpStackV6:
		return len(ips6) > 0
	case IpStackSplit:
		return len(ips4) > 0 && (len(ips6) > 0 || !HasIPv6())
	}
	return len(ips) > 0
}

// splitAddressFamilies returns the IPv4 and the IPv6 addresses of ips.
func splitAddressFamilies(ips []string) (ips4, ips6 []string) {
	for _, ip := range ips {
		if ctrldnet.IsIPv6(ip) {
			ips6 = append(ips6, ip)
		} else {
			ips4 = append(ips4, ip)
		}
	}
	return ips4, ips6
}

// mergeMissingFamilies adds to ips the addresses of extra whose family ips
// does not have at all. A family ips already has is kept as it is.
func mergeMissingFamilies(ips, extra []string) []string {
	ips4, ips6 := splitAddressFamilies(ips)
	extra4, extra6 := splitAddressFamilies(extra)
	merged := append([]string{}, ips...)
	if len(ips4) == 0 {
		merged = append(merged, extra4...)
	}
	if len(ips6) == 0 {
		merged = append(merged, extra6...)
	}
	return merged
}

// refreshIncompleteBootstrap looks the bootstrap addresses up again, once, when
// they lack a family the ip_stack needs. Rebuilding the transports from the
// same incomplete lists would never recover; this picks up the missing family
// once DNS is reachable again. Families it still cannot find keep their current
// addresses.
func (uc *UpstreamConfig) refreshIncompleteBootstrap() {
	if uc.BootstrapIP != "" || !uc.bootstrapIncomplete.Load() {
		return
	}
	ips := uc.lookupBootstrapIPs(initDefaultOsResolver())
	if !uc.bootstrapComplete(ips) {
		ips = mergeMissingFamilies(ips, uc.bootstrapIPs)
	}
	if len(ips) == 0 {
		return
	}
	uc.setBootstrapIPs(ips)
	ProxyLogger.Load().Debug().Msgf("refreshed bootstrap IPs for %q: %v", uc.Domain, ips)
}

// ReBootstrap re-setup the bootstrap IP and the transport. The next query
// builds the new transports and retires the old ones, cancelling the requests
// still active on them. Use it when the old connections are known or likely to
// be dead (network change, sleep, upstream down).
func (uc *UpstreamConfig) ReBootstrap() {
	switch uc.Type {
	case ResolverTypeDOH, ResolverTypeDOH3, ResolverTypeDOQ, ResolverTypeDOT:
	default:
		return
	}
	// Set before the singleflight call: a concurrent ReBootstrapAfterTimeout
	// can share this call's flight, and the hard request must not be lost.
	uc.rebootstrapHard.Store(true)
	uc.requestReBootstrap()
}

// ReBootstrapAfterTimeout is ReBootstrap for a single query that hit its own
// timeout. One slow answer does not mean the connection is broken, so the old
// transports are not closed at once: they finish the requests already on them,
// and are retired when those requests have had their full timeout (see
// drainTransports). New queries use the new transports. A hard ReBootstrap
// pending or requested at the same time wins.
func (uc *UpstreamConfig) ReBootstrapAfterTimeout() {
	switch uc.Type {
	case ResolverTypeDOH, ResolverTypeDOH3, ResolverTypeDOQ, ResolverTypeDOT:
	default:
		return
	}
	uc.requestReBootstrap()
}

func (uc *UpstreamConfig) requestReBootstrap() {
	_, _, _ = uc.g.Do("ReBootstrap", func() (any, error) {
		if uc.rebootstrap.CompareAndSwap(rebootstrapNotStarted, rebootstrapStarted) {
			ProxyLogger.Load().Debug().Msgf("re-bootstrapping upstream ip for %v", uc)
		}
		return true, nil
	})
}

// ForceReBootstrap immediately replaces the upstream transport, closing old
// connections and creating new ones synchronously. Unlike ReBootstrap() which
// sets a lazy flag (new transport created on next query), this ensures the
// transport is ready before any queries arrive. Use when external events
// (e.g. firewall state flush) are known to have killed existing connections.
func (uc *UpstreamConfig) ForceReBootstrap() {
	switch uc.Type {
	case ResolverTypeDOH, ResolverTypeDOH3, ResolverTypeDOQ, ResolverTypeDOT:
	default:
		return
	}
	ProxyLogger.Load().Debug().Msgf("force re-bootstrapping upstream transport for %v", uc)
	uc.refreshIncompleteBootstrap()
	uc.SetupTransport()
	// Clear any pending lazy re-bootstrap flag so ensureSetupTransport()
	// doesn't redundantly recreate the transport we just built.
	uc.rebootstrapHard.Store(false)
	uc.rebootstrap.Store(rebootstrapNotStarted)
}

// CloseTransports retires the upstream's transports, including active DoT and
// HTTP/3 connections. Callers must stop publishing this upstream before calling
// it and must not reuse it without calling SetupTransport.
func (uc *UpstreamConfig) CloseTransports() {
	uc.retireTransports()
}

// upstreamTransports is one generation of an upstream's transports.
type upstreamTransports struct {
	transport, transport4, transport6                         *http.Transport
	http3RoundTripper, http3RoundTripper4, http3RoundTripper6 http.RoundTripper
	doqConnPool, doqConnPool4, doqConnPool6                   *doqConnPool
	dotClientPool, dotClientPool4, dotClientPool6             *dotConnPool
}

// currentTransports returns the transports in the upstream's slots.
func (uc *UpstreamConfig) currentTransports() *upstreamTransports {
	uc.transportMu.RLock()
	defer uc.transportMu.RUnlock()
	return &upstreamTransports{
		transport: uc.transport, transport4: uc.transport4, transport6: uc.transport6,
		http3RoundTripper: uc.http3RoundTripper, http3RoundTripper4: uc.http3RoundTripper4, http3RoundTripper6: uc.http3RoundTripper6,
		doqConnPool: uc.doqConnPool, doqConnPool4: uc.doqConnPool4, doqConnPool6: uc.doqConnPool6,
		dotClientPool: uc.dotClientPool, dotClientPool4: uc.dotClientPool4, dotClientPool6: uc.dotClientPool6,
	}
}

// retireTransports permanently closes DoT pools and HTTP/3 transports before
// their owner discards them, including transports still draining after a query
// timeout. Like closeTransports, it does not acquire an upstream lock: callers
// that serialize slot access must keep that serialization across retirement
// and replacement.
func (uc *UpstreamConfig) retireTransports() {
	uc.currentTransports().retire()
	uc.drainMu.Lock()
	draining := uc.draining
	uc.draining = nil
	uc.drainMu.Unlock()
	for _, d := range draining {
		d.timer.Stop()
		d.ts.retire()
	}
}

// closeTransports closes idle connections on all existing transports.
// It does not retire DoT pools or HTTP/3 transports: active work may continue
// and the resources remain usable. Use retireTransports before replacing them.
func (uc *UpstreamConfig) closeTransports() {
	uc.currentTransports().closeIdle()
}

// retire permanently closes the transports, cancelling their active DoT and
// HTTP/3 requests.
func (ts *upstreamTransports) retire() {
	ts.closeIdle()
	for _, p := range []*dotConnPool{ts.dotClientPool, ts.dotClientPool4, ts.dotClientPool6} {
		if p != nil {
			p.Close()
		}
	}
	// Unlike CloseIdleConnections, Close also cancels pending dials and active
	// HTTP/3 requests, and prevents late requests from reviving the transport.
	for _, rt := range []http.RoundTripper{ts.http3RoundTripper, ts.http3RoundTripper4, ts.http3RoundTripper6} {
		if c, ok := rt.(interface{ Close() error }); ok {
			_ = c.Close()
		}
	}
}

// closeIdle closes the idle connections of the transports.
func (ts *upstreamTransports) closeIdle() {
	for _, t := range []*http.Transport{ts.transport, ts.transport4, ts.transport6} {
		if t != nil {
			t.CloseIdleConnections()
		}
	}
	for _, p := range []*doqConnPool{ts.doqConnPool, ts.doqConnPool4, ts.doqConnPool6} {
		if p != nil {
			p.CloseIdleConnections()
		}
	}
	for _, p := range []*dotConnPool{ts.dotClientPool, ts.dotClientPool4, ts.dotClientPool6} {
		if p != nil {
			p.CloseIdleConnections()
		}
	}
	// http3RoundTripper is stored as http.RoundTripper but the concrete type
	// (*http3.Transport) exposes CloseIdleConnections via this interface.
	type idleCloser interface {
		CloseIdleConnections()
	}
	for _, rt := range []http.RoundTripper{ts.http3RoundTripper, ts.http3RoundTripper4, ts.http3RoundTripper6} {
		if c, ok := rt.(idleCloser); ok {
			c.CloseIdleConnections()
		}
	}
}

// defaultTransportDrainTime is how long replaced transports keep serving the
// requests already on them when the upstream has no timeout.
var defaultTransportDrainTime = 5 * time.Second

// transportDrainTime is how long transports replaced after a query timeout
// keep serving the requests already on them. A query's own deadline is the
// upstream timeout, so when it has passed every request started before the
// replacement has finished or failed on its own.
func (uc *UpstreamConfig) transportDrainTime() time.Duration {
	if uc.Timeout > 0 {
		return time.Duration(uc.Timeout) * time.Millisecond
	}
	return defaultTransportDrainTime
}

// maxDrainingTransports bounds the replaced transports that drain at the same
// time. Under sustained loss every query can time out and replace the
// transports; past this bound the oldest are retired at once, so the number of
// open transports does not grow with the query rate.
const maxDrainingTransports = 2

// drainingTransports is a replaced generation of transports that still finishes
// the requests already on it.
type drainingTransports struct {
	ts    *upstreamTransports
	timer *time.Timer
}

// drainTransports retires replaced transports after transportDrainTime instead
// of at once, so the requests already on a healthy connection are not cancelled
// because another query on it was slow. No new query uses them: the slots
// already hold their replacements.
func (uc *UpstreamConfig) drainTransports(ts *upstreamTransports) {
	d := &drainingTransports{ts: ts}
	uc.drainMu.Lock()
	var evicted []*drainingTransports
	if n := len(uc.draining) - maxDrainingTransports + 1; n > 0 {
		evicted = append(evicted, uc.draining[:n]...)
		uc.draining = append(uc.draining[:0:0], uc.draining[n:]...)
	}
	uc.draining = append(uc.draining, d)
	d.timer = time.AfterFunc(uc.transportDrainTime(), func() {
		if uc.removeDraining(d) {
			d.ts.retire()
		}
	})
	uc.drainMu.Unlock()
	for _, e := range evicted {
		e.timer.Stop()
		e.ts.retire()
	}
}

// removeDraining removes d from the draining transports, and reports whether it
// was there. When it was not, retireTransports or a newer drain retired it.
func (uc *UpstreamConfig) removeDraining(d *drainingTransports) bool {
	uc.drainMu.Lock()
	defer uc.drainMu.Unlock()
	for i, x := range uc.draining {
		if x == d {
			uc.draining = append(uc.draining[:i:i], uc.draining[i+1:]...)
			return true
		}
	}
	return false
}

// SetupTransport initializes the network transport used to connect to upstream servers.
// For now, DoH/DoH3/DoQ/DoT upstreams are supported.
func (uc *UpstreamConfig) SetupTransport() {
	switch uc.Type {
	case ResolverTypeDOH, ResolverTypeDOH3, ResolverTypeDOQ, ResolverTypeDOT:
	default:
		return
	}

	// Retire old DoT/HTTP3 resources before replacing their slots. Idle-only
	// cleanup would leave active queries and late work owning orphaned resources.
	// DoH and DoQ retain their existing cleanup semantics.
	uc.retireTransports()
	uc.buildTransports()
}

// replaceTransportsDraining replaces the transports like SetupTransport, but
// lets the old ones finish the requests already on them (see drainTransports).
func (uc *UpstreamConfig) replaceTransportsDraining() {
	old := uc.currentTransports()
	uc.buildTransports()
	uc.drainTransports(old)
}

// buildTransports creates new transports in the upstream's slots.
func (uc *UpstreamConfig) buildTransports() {
	ips := uc.bootstrapIPs
	switch uc.IPStack {
	case IpStackV4:
		ips = uc.bootstrapIPs4
	case IpStackV6:
		ips = uc.bootstrapIPs6
	}

	ts := &upstreamTransports{
		transport:         uc.newDOHTransport(ips),
		http3RoundTripper: uc.newDOH3Transport(ips),
		doqConnPool:       uc.newDOQConnPool(ips),
		dotClientPool:     uc.newDOTClientPool(ips),
	}
	if uc.IPStack == IpStackSplit {
		// Split picks the transport by query type, not a hard family limit:
		// while a family is missing, its queries borrow the other family's
		// addresses rather than fail on an empty transport until the
		// re-bootstrap finds it (refreshIncompleteBootstrap).
		ips4, ips6 := uc.bootstrapIPs4, uc.bootstrapIPs6
		if len(ips4) == 0 {
			ips4 = ips6
		}
		if len(ips6) == 0 {
			ips6 = ips4
		}
		ts.transport4 = uc.newDOHTransport(ips4)
		ts.http3RoundTripper4 = uc.newDOH3Transport(ips4)
		ts.doqConnPool4 = uc.newDOQConnPool(ips4)
		ts.dotClientPool4 = uc.newDOTClientPool(ips4)
		if HasIPv6() {
			ts.transport6 = uc.newDOHTransport(ips6)
			ts.http3RoundTripper6 = uc.newDOH3Transport(ips6)
			ts.doqConnPool6 = uc.newDOQConnPool(ips6)
			ts.dotClientPool6 = uc.newDOTClientPool(ips6)
		} else {
			ts.transport6 = ts.transport4
			ts.http3RoundTripper6 = ts.http3RoundTripper4
			ts.doqConnPool6 = ts.doqConnPool4
			ts.dotClientPool6 = ts.dotClientPool4
		}
	}
	uc.transportMu.Lock()
	uc.transport, uc.http3RoundTripper, uc.doqConnPool, uc.dotClientPool = ts.transport, ts.http3RoundTripper, ts.doqConnPool, ts.dotClientPool
	if uc.IPStack == IpStackSplit {
		uc.transport4, uc.http3RoundTripper4, uc.doqConnPool4, uc.dotClientPool4 = ts.transport4, ts.http3RoundTripper4, ts.doqConnPool4, ts.dotClientPool4
		uc.transport6, uc.http3RoundTripper6, uc.doqConnPool6, uc.dotClientPool6 = ts.transport6, ts.http3RoundTripper6, ts.doqConnPool6, ts.dotClientPool6
	}
	uc.transportMu.Unlock()
}

func (uc *UpstreamConfig) ensureSetupTransport() {
	uc.transportOnce.Do(func() {
		uc.SetupTransport()
	})
	if uc.rebootstrap.CompareAndSwap(rebootstrapStarted, rebootstrapInProgress) {
		uc.refreshIncompleteBootstrap()
		if uc.rebootstrapHard.Swap(false) {
			uc.SetupTransport()
		} else {
			uc.replaceTransportsDraining()
		}
		uc.endReBootstrap()
	}
}

// endReBootstrap ends a rebuild. A hard ReBootstrap that ran during the rebuild
// found it in progress and could not start another one; its flag is still set.
// Start it now, so the next query retires the transports at once instead of
// the flag waiting for an unrelated query timeout.
func (uc *UpstreamConfig) endReBootstrap() {
	uc.rebootstrap.Store(rebootstrapNotStarted)
	if uc.rebootstrapHard.Load() {
		uc.rebootstrap.CompareAndSwap(rebootstrapNotStarted, rebootstrapStarted)
	}
}

// HTTP/2 health check for DoH connections: after dohSendPingTimeout without a
// received frame, send a PING; close the connection if no reply arrives within
// dohPingTimeout. Variables only so tests can shorten them.
var (
	dohSendPingTimeout = 10 * time.Second
	dohPingTimeout     = 5 * time.Second
)

func (uc *UpstreamConfig) newDOHTransport(addrs []string) *http.Transport {
	if uc.Type != ResolverTypeDOH {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = 100
	transport.TLSClientConfig = &tls.Config{
		RootCAs:            uc.certPool,
		ClientSessionCache: tls.NewLRUClientSessionCache(0),
		MinVersion:         tls.VersionTLS12,
	}

	// Prevent bad tcp connection hanging the requests for too long.
	// See: https://github.com/golang/go/issues/36026
	transport.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: dohSendPingTimeout,
		PingTimeout:     dohPingTimeout,
	}

	dialerTimeoutMs := 2000
	if uc.Timeout > 0 && uc.Timeout < dialerTimeoutMs {
		dialerTimeoutMs = uc.Timeout
	}
	dialerTimeout := time.Duration(dialerTimeoutMs) * time.Millisecond
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		pd := &ctrldnet.ParallelDialer{}
		pd.Timeout = dialerTimeout
		pd.KeepAlive = dialerTimeout
		if uc.BootstrapIP != "" {
			dialer := net.Dialer{Timeout: dialerTimeout, KeepAlive: dialerTimeout}
			addr := net.JoinHostPort(uc.BootstrapIP, port)
			Log(ctx, ProxyLogger.Load().Debug(), "sending doh request to: %s", addr)
			conn, err := dialer.DialContext(ctx, network, addr)
			if err == nil {
				return conn, nil
			}
			// A pinned bootstrap IP of one family cannot be reached on a
			// network that has only the other one, such as 76.76.2.22 on an
			// IPv6-only network without CLAT (#752). Once the direct-IP
			// fallback has fired, try the other Control D direct IPs too.
			direct := uc.directFallbackIPsExcept(uc.BootstrapIP)
			if len(direct) == 0 {
				return nil, err
			}
			Log(ctx, ProxyLogger.Load().Debug().Err(err), "bootstrap IP failed, dialing direct IPs %v", direct)
			conn, directErr := pd.DialContext(ctx, network, joinHostPorts(direct, port), ProxyLogger.Load())
			if directErr != nil {
				return nil, errors.Join(err, directErr)
			}
			Log(ctx, ProxyLogger.Load().Debug(), "sending doh request to: %s", conn.RemoteAddr())
			return conn, nil
		}
		conn, err := pd.DialContext(ctx, network, joinHostPorts(addrs, port), ProxyLogger.Load())
		if err != nil {
			direct := uc.directFallbackIPs()
			if len(direct) == 0 {
				return nil, err
			}
			Log(ctx, ProxyLogger.Load().Debug().Err(err), "bootstrap addresses failed, dialing direct IPs %v", direct)
			var directErr error
			if conn, directErr = pd.DialContext(ctx, network, joinHostPorts(direct, port), ProxyLogger.Load()); directErr != nil {
				return nil, errors.Join(err, directErr)
			}
		}
		Log(ctx, ProxyLogger.Load().Debug(), "sending doh request to: %s", conn.RemoteAddr())
		return conn, nil
	}
	// No finalizer here: once a transport has spoken HTTP/2 it is in a reference
	// cycle with its HTTP/2 transport, and a cycle with a finalizer is never
	// collected. retireTransports closes the idle connections of a transport
	// that is replaced, and IdleConnTimeout closes the rest.
	return transport
}

// Ping warms up the connection to a DoH, DoH3 or DoQ upstream.
func (uc *UpstreamConfig) Ping() {
	if err := uc.ping(); err != nil {
		ProxyLogger.Load().Debug().Err(err).Msgf("upstream ping failed: %s", uc.Endpoint)
		_ = uc.FallbackToDirectIP()
	}
}

// ErrorPing is like Ping, but return an error if any.
func (uc *UpstreamConfig) ErrorPing() error {
	return uc.ping()
}

func (uc *UpstreamConfig) ping() error {
	switch uc.Type {
	case ResolverTypeDOH, ResolverTypeDOH3, ResolverTypeDOQ:
	default:
		return nil
	}

	ping := func(t http.RoundTripper) error {
		if t == nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "HEAD", uc.Endpoint, nil)
		if err != nil {
			return err
		}
		resp, err := t.RoundTrip(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}

	warmUp := func(f func(context.Context) error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := f(ctx); err != nil {
			ProxyLogger.Load().Debug().Err(err).Msgf("upstream warm-up failed: %s", uc.Endpoint)
		}
	}

	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		switch uc.Type {
		case ResolverTypeDOH:
			if err := ping(uc.dohTransport(typ)); err != nil {
				return err
			}
		case ResolverTypeDOH3:
			if err := ping(uc.doh3Transport(typ)); err != nil {
				return err
			}
		case ResolverTypeDOQ:
			// DoQ has no HTTP request to send, so complete a handshake
			// instead. A failure is not an upstream failure: the first
			// query dials again.
			if pool := uc.doqTransport(typ); pool != nil {
				warmUp(pool.warmUp)
			}
		case ResolverTypeDOT:
			// For DoT, we just ensure transport is set up by calling dotTransport
			// DoT doesn't use HTTP, so we can't ping it the same way
			_ = uc.dotTransport(typ)
		}
	}

	return nil
}

// IsControlD reports whether this is a ControlD upstream.
func (uc *UpstreamConfig) IsControlD() bool {
	domain := uc.Domain
	if domain == "" {
		if u, err := url.Parse(uc.Endpoint); err == nil {
			domain = u.Hostname()
		}
	}
	for _, parent := range controldParentDomains {
		if dns.IsSubDomain(parent, domain) {
			return true
		}
	}
	return false
}

// isNextDNS reports whether this is a NextDNS upstream.
func (uc *UpstreamConfig) isNextDNS() bool {
	domain := uc.Domain
	if domain == "" {
		if u, err := url.Parse(uc.Endpoint); err == nil {
			domain = u.Hostname()
		}
	}
	return dns.IsSubDomain(nextDNSDomain, domain)
}

func (uc *UpstreamConfig) dohTransport(dnsType uint16) http.RoundTripper {
	uc.ensureSetupTransport()
	uc.transportMu.RLock()
	defer uc.transportMu.RUnlock()
	return transportByIpStack(uc.IPStack, dnsType, uc.transport, uc.transport4, uc.transport6)
}

func (uc *UpstreamConfig) netForDNSType(dnsType uint16) (string, string) {
	switch uc.IPStack {
	case IpStackBoth:
		return "tcp-tls", "udp"
	case IpStackV4:
		return "tcp4-tls", "udp4"
	case IpStackV6:
		return "tcp6-tls", "udp6"
	case IpStackSplit:
		switch dnsType {
		case dns.TypeA:
			return "tcp4-tls", "udp4"
		default:
			if HasIPv6() {
				return "tcp6-tls", "udp6"
			}
			return "tcp4-tls", "udp4"
		}
	}
	return "tcp-tls", "udp"
}

// initDoHScheme initializes the endpoint scheme for DoH/DoH3 upstream if not present.
func (uc *UpstreamConfig) initDoHScheme() {
	if strings.HasPrefix(uc.Endpoint, endpointPrefixH3) && uc.Type == "" {
		uc.Type = ResolverTypeDOH3
	}
	switch uc.Type {
	case ResolverTypeDOH:
	case ResolverTypeDOH3:
		if after, found := strings.CutPrefix(uc.Endpoint, endpointPrefixH3); found {
			uc.Endpoint = endpointPrefixHTTPS + after
		}
	default:
		return
	}
	if !strings.HasPrefix(uc.Endpoint, endpointPrefixHTTPS) {
		uc.Endpoint = endpointPrefixHTTPS + uc.Endpoint
	}
}

// initDnsStamps initializes upstream config based on encoded DNS Stamps Endpoint.
func (uc *UpstreamConfig) initDnsStamps() error {
	if strings.HasPrefix(uc.Endpoint, endpointPrefixSdns) && uc.Type == "" {
		uc.Type = ResolverTypeSDNS
	}
	if uc.Type != ResolverTypeSDNS {
		return nil
	}
	sdns, err := dnsstamps.NewServerStampFromString(uc.Endpoint)
	if err != nil {
		return err
	}
	ip, port, _ := net.SplitHostPort(sdns.ServerAddrStr)
	providerName, port2, _ := net.SplitHostPort(sdns.ProviderName)
	if port2 != "" {
		port = port2
	}
	if providerName == "" {
		providerName = sdns.ProviderName
	}
	switch sdns.Proto {
	case dnsstamps.StampProtoTypeDoH:
		uc.Type = ResolverTypeDOH
		host := sdns.ProviderName
		if port != "" && port != defaultPortFor(uc.Type) {
			host = net.JoinHostPort(providerName, port)
		}
		uc.Endpoint = "https://" + host + sdns.Path
	case dnsstamps.StampProtoTypeTLS:
		uc.Type = ResolverTypeDOT
		uc.Endpoint = net.JoinHostPort(providerName, port)
	case dnsstamps.StampProtoTypeDoQ:
		uc.Type = ResolverTypeDOQ
		uc.Endpoint = net.JoinHostPort(providerName, port)
	case dnsstamps.StampProtoTypePlain:
		uc.Type = ResolverTypeLegacy
		uc.Endpoint = sdns.ServerAddrStr
	default:
		return fmt.Errorf("unsupported stamp protocol %q", sdns.Proto)
	}
	uc.BootstrapIP = ip
	return nil
}

// Context returns a new context with timeout set from upstream config.
func (uc *UpstreamConfig) Context(ctx context.Context) (context.Context, context.CancelFunc) {
	if uc.Timeout > 0 {
		return context.WithTimeout(ctx, time.Millisecond*time.Duration(uc.Timeout))
	}
	return context.WithCancel(ctx)
}

// controlDDirectIPsFn returns the direct IPs of a Control D domain. It is a
// variable so tests can point the fallback at local listeners.
var controlDDirectIPsFn = bootstrapIPsFromControlDDomain

// directFallbackIPs returns the Control D direct IPs that DoH and DoH3 try
// when the bootstrap addresses fail, once FallbackToDirectIP has fired, or nil.
// They are limited to the families the ip_stack dials: an IPv6-only upstream
// must not be sent to an IPv4 literal it cannot reach.
func (uc *UpstreamConfig) directFallbackIPs() []string {
	if !uc.directFallback.Load() {
		return nil
	}
	ips4, ips6 := splitAddressFamilies(controlDDirectIPsFn(uc.Domain))
	switch uc.IPStack {
	case IpStackV4:
		return ips4
	case IpStackV6:
		return ips6
	}
	return append(ips4, ips6...)
}

// directFallbackIPsExcept is directFallbackIPs without ip, for an upstream
// whose pinned bootstrap IP has already failed.
func (uc *UpstreamConfig) directFallbackIPsExcept(ip string) []string {
	direct := uc.directFallbackIPs()
	out := direct[:0:0]
	for _, d := range direct {
		if d != ip {
			out = append(out, d)
		}
	}
	return out
}

// joinHostPorts returns ips joined with port.
func joinHostPorts(ips []string, port string) []string {
	addrs := make([]string, len(ips))
	for i, ip := range ips {
		addrs[i] = net.JoinHostPort(ip, port)
	}
	return addrs
}

// FallbackToDirectIP lets a ControlD DoH/DoH3 upstream also dial its direct
// IPs, which DoH and DoH3 try only when the bootstrap addresses are empty or
// all fail. The bootstrap list keeps precedence, so a working or refreshed
// list is used again as soon as it can be, and nothing is pinned. The request
// URL keeps the domain, so TLS still verifies the certificate for it.
func (uc *UpstreamConfig) FallbackToDirectIP() bool {
	if !uc.IsControlD() {
		return false
	}
	if uc.u == nil || uc.Domain == "" {
		return false
	}

	done := false
	uc.fallbackOnce.Do(func() {
		ips := controlDDirectIPsFn(uc.Domain)
		if len(ips) == 0 {
			return
		}
		ProxyLogger.Load().Warn().Msgf("falling back to direct IPs for %q when its bootstrap addresses fail: %v", uc.Endpoint, ips)
		uc.directFallback.Store(true)
		done = true
	})
	return done
}

// Init initialized necessary values for an ListenerConfig.
func (lc *ListenerConfig) Init() {
	if lc.Policy != nil {
		lc.Policy.FailoverRcodeNumbers = make([]int, len(lc.Policy.FailoverRcodes))
		for i, rcode := range lc.Policy.FailoverRcodes {
			lc.Policy.FailoverRcodeNumbers[i] = dnsrcode.FromString(rcode)
		}
	}
}

// ValidateConfig validates the given config.
func ValidateConfig(validate *validator.Validate, cfg *Config) error {
	_ = validate.RegisterValidation("dnsrcode", validateDnsRcode)
	_ = validate.RegisterValidation("ipstack", validateIpStack)
	_ = validate.RegisterValidation("iporempty", validateIpOrEmpty)
	_ = validate.RegisterValidation("listenerkey", validateListenerKey)
	_ = validate.RegisterValidation("leasefile", validateLeaseFile)
	validate.RegisterStructValidation(upstreamConfigStructLevelValidation, UpstreamConfig{})
	return validate.Struct(cfg)
}

func validateDnsRcode(fl validator.FieldLevel) bool {
	return dnsrcode.FromString(fl.Field().String()) != -1
}

func validateIpStack(fl validator.FieldLevel) bool {
	switch fl.Field().String() {
	case IpStackBoth, IpStackV4, IpStackV6, IpStackSplit, "":
		return true
	default:
		return false
	}
}

// validateLeaseFile accepts a lease file path that does not exist yet.
//
// The lease file only names clients. dnsmasq creates it after it hands out
// the first lease, so it can be missing at boot, or after the DHCP server
// failed, and refusing to start on it took down all DNS on the router. Client
// discovery reads the file once it appears. A path that exists must not be a
// directory, and a path that cannot be checked (for example EACCES, or ENOTDIR
// on Unix) is still rejected. Windows reports a path below a regular file as
// not found, so there it is accepted like any missing file.
func validateLeaseFile(fl validator.FieldLevel) bool {
	fi, err := os.Stat(fl.Field().String())
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	return !fi.IsDir()
}

func validateListenerKey(fl validator.FieldLevel) bool {
	return IsListenerKey(fl.Field().String())
}

// ListenerKeyRule says which keys IsListenerKey accepts, for error messages.
const ListenerKeyRule = "a number such as 0 or 1, with no sign or leading zero"

// IsListenerKey reports whether key can name a listener: a decimal number
// with no sign and no leading zero. Code finds a listener by the number that
// it parses from the key, so for a key such as "01" or "main" it finds none.
func IsListenerKey(key string) bool {
	n, err := strconv.Atoi(key)
	return err == nil && n >= 0 && strconv.Itoa(n) == key
}

func validateIpOrEmpty(fl validator.FieldLevel) bool {
	val := fl.Field().String()
	if val == "" {
		return true
	}
	return net.ParseIP(val) != nil
}

func upstreamConfigStructLevelValidation(sl validator.StructLevel) {
	uc := sl.Current().Addr().Interface().(*UpstreamConfig)
	if uc.Type == ResolverTypeOS {
		return
	}

	// Endpoint is required for non os resolver.
	if uc.Endpoint == "" {
		sl.ReportError(uc.Endpoint, "endpoint", "Endpoint", "required_unless", "")
		return
	}

	// Empty type is ok only for endpoints starts with "h3://" and "sdns://".
	if uc.Type == "" && !strings.HasPrefix(uc.Endpoint, endpointPrefixH3) && !strings.HasPrefix(uc.Endpoint, endpointPrefixSdns) {
		sl.ReportError(uc.Endpoint, "type", "type", "oneof", "doh doh3 dot doq os legacy sdns")
		return
	}

	// initDoHScheme/initDnsStamps may change upstreams information,
	// so restoring changed values after validation to keep original one.
	defer func(ep, typ string) {
		uc.Endpoint = ep
		uc.Type = typ
	}(uc.Endpoint, uc.Type)

	if err := uc.initDnsStamps(); err != nil {
		sl.ReportError(uc.Endpoint, "endpoint", "Endpoint", "http_url", "")
		return
	}
	uc.initDoHScheme()
	// DoH/DoH3 requires endpoint is an HTTP url.
	if uc.Type == ResolverTypeDOH || uc.Type == ResolverTypeDOH3 {
		u, err := url.Parse(uc.Endpoint)
		if err != nil || u.Host == "" {
			sl.ReportError(uc.Endpoint, "endpoint", "Endpoint", "http_url", "")
			return
		}
	}
}

func defaultPortFor(typ string) string {
	switch typ {
	case ResolverTypeDOH, ResolverTypeDOH3:
		return "443"
	case ResolverTypeDOQ, ResolverTypeDOT:
		return "853"
	case ResolverTypeLegacy:
		return "53"
	}
	return "53"
}

// ResolverTypeFromEndpoint tries guessing the resolver type with a given endpoint
// using following rules:
//
// - If endpoint is an IP address ->  ResolverTypeLegacy
// - If endpoint starts with "https://" -> ResolverTypeDOH
// - If endpoint starts with "quic://" -> ResolverTypeDOQ
// - If endpoint starts with "h3://" -> ResolverTypeDOH3
// - If endpoint starts with "sdns://" -> ResolverTypeSDNS
// - For anything else -> ResolverTypeDOT
func ResolverTypeFromEndpoint(endpoint string) string {
	switch {
	case strings.HasPrefix(endpoint, endpointPrefixHTTPS):
		return ResolverTypeDOH
	case strings.HasPrefix(endpoint, endpointPrefixQUIC):
		return ResolverTypeDOQ
	case strings.HasPrefix(endpoint, endpointPrefixH3):
		return ResolverTypeDOH3
	case strings.HasPrefix(endpoint, endpointPrefixSdns):
		return ResolverTypeSDNS
	}
	host := endpoint
	if strings.Contains(endpoint, ":") {
		host, _, _ = net.SplitHostPort(host)
	}
	if ip := net.ParseIP(host); ip != nil {
		return ResolverTypeLegacy
	}
	return ResolverTypeDOT
}

// upstreamUID generates an unique identifier for an upstream.
func upstreamUID() string {
	b := make([]byte, 4)
	for {
		if _, err := crand.Read(b); err != nil {
			ProxyLogger.Load().Warn().Err(err).Msg("could not generate uid for upstream, retrying...")
			continue
		}
		return hex.EncodeToString(b)
	}
}

// String returns a string representation of the UpstreamConfig for logging.
func (uc *UpstreamConfig) String() string {
	if uc == nil {
		return "<nil>"
	}
	return fmt.Sprintf("{name: %q, type: %q, endpoint: %q, bootstrap_ip: %q, domain: %q, ip_stack: %q}",
		uc.Name, uc.Type, uc.Endpoint, uc.BootstrapIP, uc.Domain, uc.IPStack)
}

// bootstrapIPsFromControlDDomain returns bootstrap IPs for ControlD domain.
func bootstrapIPsFromControlDDomain(domain string) []string {
	switch {
	case dns.IsSubDomain(PremiumDnsDomain, domain):
		return []string{PremiumDNSBoostrapIP, PremiumDNSBoostrapIPv6}
	case dns.IsSubDomain(FreeDnsDomain, domain):
		return []string{FreeDNSBoostrapIP, FreeDNSBoostrapIPv6}
	case dns.IsSubDomain(premiumDnsDomainDev, domain):
		return []string{premiumDNSBoostrapIP, premiumDNSBoostrapIPv6}
	case dns.IsSubDomain(freeDnsDomainDev, domain):
		return []string{freeDNSBoostrapIP, freeDNSBoostrapIPv6}
	}
	return nil
}

func transportByIpStack[T any](ipStack string, dnsType uint16, transport, transport4, transport6 T) T {
	switch ipStack {
	case IpStackBoth, IpStackV4, IpStackV6:
		return transport
	case IpStackSplit:
		switch dnsType {
		case dns.TypeA:
			return transport4
		default:
			return transport6
		}
	}
	return transport
}
