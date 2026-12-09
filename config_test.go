package ctrld_test

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Control-D-Inc/ctrld"
	"github.com/Control-D-Inc/ctrld/testhelper"
)

func TestLoadConfig(t *testing.T) {
	cfg := testhelper.SampleConfig(t)
	validate := validator.New()
	require.NoError(t, ctrld.ValidateConfig(validate, cfg))

	assert.Equal(t, "info", cfg.Service.LogLevel)
	assert.Equal(t, "/path/to/log.log", cfg.Service.LogPath)
	assert.Equal(t, false, *cfg.Service.DnsWatchdogEnabled)
	assert.Equal(t, time.Duration(20*time.Second), *cfg.Service.DnsWatchdogInvterval)

	assert.Len(t, cfg.Network, 2)
	assert.Contains(t, cfg.Network, "0")
	assert.Contains(t, cfg.Network, "1")

	assert.Len(t, cfg.Upstream, 4)
	assert.Contains(t, cfg.Upstream, "0")
	assert.Contains(t, cfg.Upstream, "1")
	assert.Contains(t, cfg.Upstream, "2")
	assert.Contains(t, cfg.Upstream, "3")
	assert.NotNil(t, cfg.Upstream["3"].SendClientInfo)

	assert.Len(t, cfg.Listener, 2)
	assert.Contains(t, cfg.Listener, "0")
	assert.Contains(t, cfg.Listener, "1")

	require.NotNil(t, cfg.Listener["0"].Policy)
	assert.Equal(t, "My Policy", cfg.Listener["0"].Policy.Name)
	require.NotNil(t, cfg.Listener["0"].Policy.Networks)
	assert.Len(t, cfg.Listener["0"].Policy.Networks, 3)

	require.NotNil(t, cfg.Listener["0"].Policy.Rules)
	assert.Len(t, cfg.Listener["0"].Policy.Rules, 2)
	assert.Contains(t, cfg.Listener["0"].Policy.Rules[0], "*.ru")
	assert.Contains(t, cfg.Listener["0"].Policy.Rules[1], "*.local.host")

	assert.True(t, cfg.HasUpstreamSendClientInfo())
}

func TestLoadDefaultConfig(t *testing.T) {
	cfg := defaultConfig(t)
	validate := validator.New()
	require.NoError(t, ctrld.ValidateConfig(validate, cfg))
	if assert.Len(t, cfg.Listener, 1) {
		l0 := cfg.Listener["0"]
		require.NotNil(t, l0.Policy)
		assert.Len(t, l0.Policy.Networks, 1)
		assert.Len(t, l0.Policy.Rules, 2)
	}
	assert.Len(t, cfg.Upstream, 2)
}

func TestAllowUnprivilegedLogSendConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want bool
	}{
		{"absent", "[service]\n", false},
		{"disabled", "[service]\nallow_unprivileged_log_send = false\n", false},
		{"enabled", "[service]\nallow_unprivileged_log_send = true\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("toml")
			require.NoError(t, v.ReadConfig(strings.NewReader(tc.body)))
			var cfg ctrld.Config
			require.NoError(t, v.Unmarshal(&cfg))
			assert.Equal(t, tc.want, cfg.Service.AllowUnprivilegedLogSend)
		})
	}
}

func TestConfigOverride(t *testing.T) {
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))
	ctrld.InitConfig(v, "test_load_config")
	v.SetConfigType("toml")
	require.NoError(t, v.ReadConfig(strings.NewReader(testhelper.SampleConfigStr(t))))
	cfg := ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{
		"0": {IP: "127.0.0.1", Port: 53},
	}}
	require.NoError(t, v.Unmarshal(&cfg))

	assert.Equal(t, "10.10.42.69", cfg.Listener["1"].IP)
	assert.Equal(t, 1337, cfg.Listener["1"].Port)
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *ctrld.Config
		wantErr bool
	}{
		{"invalid Config", &ctrld.Config{}, true},
		{"default Config", defaultConfig(t), false},
		{"sample Config", testhelper.SampleConfig(t), false},
		{"empty listener IP", emptyListenerIP(t), false},
		{"invalid cidr", invalidNetworkConfig(t), true},
		{"invalid upstream type", invalidUpstreamType(t), true},
		{"invalid upstream timeout", invalidUpstreamTimeout(t), true},
		{"invalid upstream missing endpoint", invalidUpstreamMissingEndpoind(t), true},
		{"invalid listener ip", invalidListenerIP(t), true},
		{"invalid listener port", invalidListenerPort(t), true},
		{"listener key with a leading zero", configWithListenerKey(t, "01"), true},
		{"listener key that is a name", configWithListenerKey(t, "main"), true},
		{"listener key with a sign", configWithListenerKey(t, "+1"), true},
		{"negative listener key", configWithListenerKey(t, "-1"), true},
		{"listener key with two digits", configWithListenerKey(t, "10"), false},
		{"listener with no settings", configWithNilListener(t), true},
		{"os upstream", configWithOsUpstream(t), false},
		{"invalid rules", configWithInvalidRules(t), true},
		{"invalid dns rcodes", configWithInvalidRcodes(t), true},
		{"invalid max concurrent requests", configWithInvalidMaxConcurrentRequests(t), true},
		{"lease file that does not exist yet", configWithNonExistedLeaseFile(t), false},
		{"lease file path that is a directory", configWithLeaseFileDir(t), true},
		{"lease file path that cannot be checked", configWithUncheckableLeaseFile(t), runtime.GOOS != "windows"},
		{"lease file format required if lease file exist", configWithExistedLeaseFile(t), true},
		{"invalid lease file format", configWithInvalidLeaseFileFormat(t), true},
		{"invalid doh/doh3 endpoint", configWithInvalidDoHEndpoint(t), true},
		{"invalid client id pref", configWithInvalidClientIDPref(t), true},
		{"doh endpoint without scheme", dohUpstreamEndpointWithoutScheme(t), false},
		{"doh endpoint without type", dohUpstreamEndpointWithoutType(t), true},
		{"doh3 endpoint without type", doh3UpstreamEndpointWithoutType(t), false},
		{"sdns endpoint without type", sdnsUpstreamEndpointWithoutType(t), false},
		{"maximum number of flush cache domains", configWithInvalidFlushCacheDomain(t), true},
		{"kea dhcp4 format", configWithDhcp4KeaFormat(t), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			validate := validator.New()
			err := ctrld.ValidateConfig(validate, tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error, but got nil: %+v", tc.cfg)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if err != nil {
				t.Logf("%v", err)
			}
		})
	}
}

func TestConfigValidationDoNotChangeEndpoint(t *testing.T) {
	cfg := configWithInvalidDoHEndpoint(t)
	endpointMap := map[string]struct{}{}
	for _, uc := range cfg.Upstream {
		endpointMap[uc.Endpoint] = struct{}{}
	}
	validate := validator.New()
	_ = ctrld.ValidateConfig(validate, cfg)
	for _, uc := range cfg.Upstream {
		if _, ok := endpointMap[uc.Endpoint]; !ok {
			t.Fatalf("expected endpoint '%s' to exist", uc.Endpoint)
		}
	}
}

func TestConfigDiscoverOverride(t *testing.T) {
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))
	ctrld.InitConfig(v, "test_config_discover_override")
	v.SetConfigType("toml")
	configStr := `
[service]
discover_arp = false
discover_dhcp = false
discover_hosts = false
discover_mdns = false
discover_ptr = false
`
	require.NoError(t, v.ReadConfig(strings.NewReader(configStr)))
	cfg := ctrld.Config{}
	require.NoError(t, v.Unmarshal(&cfg))

	require.False(t, *cfg.Service.DiscoverARP)
	require.False(t, *cfg.Service.DiscoverDHCP)
	require.False(t, *cfg.Service.DiscoverHosts)
	require.False(t, *cfg.Service.DiscoverMDNS)
	require.False(t, *cfg.Service.DiscoverPtr)
}

func TestLogMaxKeys(t *testing.T) {
	tests := []struct {
		name        string
		serviceKeys string
		wantSize    int
		wantBackups *int
	}{
		{"size and backups set", "log_max_size_mb = 20\nlog_max_backups = 1", 20, intPtr(1)},
		{"size zero, backups absent", "log_max_size_mb = 0", 0, nil},
		{"backups zero", "log_max_backups = 0", 0, intPtr(0)},
		{"the largest values the keys take", "log_max_size_mb = 1024\nlog_max_backups = 64", 1024, intPtr(64)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := configWithServiceKeys(t, tc.serviceKeys)
			validate := validator.New()
			require.NoError(t, ctrld.ValidateConfig(validate, cfg))
			require.Equal(t, tc.wantSize, cfg.Service.LogMaxSizeMB)
			if tc.wantBackups == nil {
				require.Nil(t, cfg.Service.LogMaxBackups)
				return
			}
			require.NotNil(t, cfg.Service.LogMaxBackups)
			require.Equal(t, *tc.wantBackups, *cfg.Service.LogMaxBackups)
		})
	}
}

func TestLogMaxKeysOutOfRange(t *testing.T) {
	tests := []struct {
		name        string
		serviceKeys string
		wantField   string
	}{
		{"negative size", "log_max_size_mb = -1", "LogMaxSizeMB"},
		{"negative backups", "log_max_backups = -1", "LogMaxBackups"},
		{"size above the limit", "log_max_size_mb = 1025", "LogMaxSizeMB"},
		{"backups above the limit", "log_max_backups = 65", "LogMaxBackups"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := configWithServiceKeys(t, tc.serviceKeys)
			validate := validator.New()
			err := ctrld.ValidateConfig(validate, cfg)
			require.ErrorContains(t, err, tc.wantField)
		})
	}
}

func configWithServiceKeys(t *testing.T, serviceKeys string) *ctrld.Config {
	t.Helper()
	v := viper.NewWithOptions(viper.KeyDelimiter("::"))
	ctrld.InitConfig(v, "test_log_max_keys")
	v.SetConfigType("toml")
	require.NoError(t, v.ReadConfig(strings.NewReader("[service]\n"+serviceKeys+"\n")))
	var cfg ctrld.Config
	require.NoError(t, v.Unmarshal(&cfg))
	return &cfg
}

func intPtr(n int) *int {
	return &n
}

func defaultConfig(t *testing.T) *ctrld.Config {
	v := viper.New()
	ctrld.InitConfig(v, "test_load_default_config")
	_, ok := v.ReadInConfig().(viper.ConfigFileNotFoundError)
	require.True(t, ok)

	var cfg ctrld.Config
	require.NoError(t, v.Unmarshal(&cfg))
	return &cfg
}

func invalidNetworkConfig(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Network["0"].Cidrs = []string{"172.16.256.255/16", "2001:cdba:0000:0000:0000:0000:3257:9652/256"}
	return cfg
}

func invalidUpstreamType(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["0"].Type = "DOH"
	return cfg
}

func dohUpstreamEndpointWithoutScheme(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["0"].Endpoint = "freedns.controld.com/p1"
	return cfg
}

func dohUpstreamEndpointWithoutType(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["0"].Endpoint = "https://freedns.controld.com/p1"
	cfg.Upstream["0"].Type = ""
	return cfg
}

func doh3UpstreamEndpointWithoutType(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["0"].Endpoint = "h3://freedns.controld.com/p1"
	cfg.Upstream["0"].Type = ""
	return cfg
}

func sdnsUpstreamEndpointWithoutType(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["0"].Endpoint = "sdns://AgMAAAAAAAAACjc2Ljc2LjIuMTEAFGZyZWVkbnMuY29udHJvbGQuY29tAy9wMQ"
	cfg.Upstream["0"].Type = ""
	return cfg
}

func invalidUpstreamTimeout(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["0"].Timeout = -1
	return cfg
}

func invalidUpstreamMissingEndpoind(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["0"].Endpoint = ""
	return cfg
}

func invalidListenerIP(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Listener["0"].IP = "invalid ip"
	return cfg
}

// configWithListenerKey moves the default listener to the given key.
func configWithListenerKey(t *testing.T, key string) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Listener = map[string]*ctrld.ListenerConfig{key: cfg.Listener["0"]}
	return cfg
}

func configWithNilListener(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Listener["0"] = nil
	return cfg
}

func emptyListenerIP(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Listener["0"].IP = ""
	return cfg
}

func invalidListenerPort(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Listener["0"].Port = -1
	return cfg
}

func configWithOsUpstream(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["os"] = &ctrld.UpstreamConfig{
		Name:     "OS",
		Type:     "os",
		Endpoint: "",
	}
	return cfg
}

func configWithInvalidRules(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Listener["0"].Policy = &ctrld.ListenerPolicyConfig{
		Name:     "Invalid Policy",
		Networks: []ctrld.Rule{{"*.com": []string{"upstream.1"}, "*.net": []string{"upstream.0"}}},
		Rules:    nil,
	}
	return cfg
}

func configWithInvalidRcodes(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Listener["0"].Policy = &ctrld.ListenerPolicyConfig{
		Name:           "Policy with invalid Rcodes",
		Networks:       []ctrld.Rule{{"*.com": []string{"upstream.0"}}},
		FailoverRcodes: []string{"foo"},
	}
	return cfg
}

func configWithInvalidMaxConcurrentRequests(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	n := -1
	cfg.Service.MaxConcurrentRequests = &n
	return cfg
}

// dnsmasq creates the lease file only after its first lease, so the file can
// be missing at boot. A missing file must not stop ctrld from starting.
func configWithNonExistedLeaseFile(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Service.DHCPLeaseFile = filepath.Join(t.TempDir(), "dnsmasq.leases")
	cfg.Service.DHCPLeaseFileFormat = "dnsmasq"
	return cfg
}

func configWithLeaseFileDir(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Service.DHCPLeaseFile = t.TempDir()
	cfg.Service.DHCPLeaseFileFormat = "dnsmasq"
	return cfg
}

// A path below a regular file fails with ENOTDIR, not "does not exist".
// Windows returns ERROR_PATH_NOT_FOUND for it, which Go maps to
// fs.ErrNotExist, so there it is accepted like any missing file.
func configWithUncheckableLeaseFile(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	parent := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(parent, nil, 0o600))
	cfg.Service.DHCPLeaseFile = filepath.Join(parent, "dnsmasq.leases")
	cfg.Service.DHCPLeaseFileFormat = "dnsmasq"
	return cfg
}

func configWithExistedLeaseFile(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Service.DHCPLeaseFile = exe
	return cfg
}

func configWithInvalidLeaseFileFormat(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Service.DHCPLeaseFileFormat = "invalid"
	return cfg
}

func configWithDhcp4KeaFormat(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Service.DHCPLeaseFileFormat = "kea-dhcp4"
	return cfg
}

func configWithInvalidDoHEndpoint(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Upstream["0"].Endpoint = "/1.1.1.1"
	cfg.Upstream["0"].Type = ctrld.ResolverTypeDOH
	return cfg
}

func configWithInvalidClientIDPref(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Service.ClientIDPref = "foo"
	return cfg
}

func configWithInvalidFlushCacheDomain(t *testing.T) *ctrld.Config {
	cfg := defaultConfig(t)
	cfg.Service.CacheFlushDomains = make([]string, 257)
	for i := range cfg.Service.CacheFlushDomains {
		cfg.Service.CacheFlushDomains[i] = fmt.Sprintf("%d.com", i)
	}
	return cfg
}

// FirstListenerKey returns the key of the lowest number, as it is in the
// config, so a key such as "01" finds its own listener.
func TestConfigFirstListenerKey(t *testing.T) {
	tests := []struct {
		name   string
		keys   []string
		want   string
		wantOK bool
	}{
		{"lowest number", []string{"abc", "10", "2"}, "2", true},
		{"leading zero", []string{"01", "2"}, "01", true},
		{"negative number", []string{"0", "-1"}, "-1", true},
		{"no number", []string{"abc"}, "", false},
		{"no listener", nil, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &ctrld.Config{Listener: map[string]*ctrld.ListenerConfig{}}
			for _, key := range tc.keys {
				cfg.Listener[key] = &ctrld.ListenerConfig{}
			}
			key, ok := cfg.FirstListenerKey()
			require.Equal(t, tc.wantOK, ok)
			require.Equal(t, tc.want, key)
		})
	}
}
