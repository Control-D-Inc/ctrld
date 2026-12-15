package clientinfo

import (
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/Control-D-Inc/ctrld"
)

func Test_readClientInfoReader(t *testing.T) {
	d := &dhcp{}
	tests := []struct {
		name     string
		in       string
		readFunc func(r io.Reader) error
		mac      string
		hostname string
	}{
		{
			"good dnsmasq",
			`1683329857 e6:20:59:b8:c1:6d 192.168.1.186 host1 01:e6:20:59:b8:c1:6d
`,
			d.dnsmasqReadClientInfoReader,
			"e6:20:59:b8:c1:6d",
			"host1",
		},
		{
			"bad dnsmasq seen on UDMdream machine",
			`1683329857 e6:20:59:b8:c1:6e 192.168.1.111 host1 01:e6:20:59:b8:c1:6e
duid 00:01:00:01:2b:e4:2e:2c:52:52:14:26:dc:1c
1683322985 117442354 2600:4040:b0e6:b700::111 ASDASD 00:01:00:01:2a:d0:b9:81:00:07:32:4c:1c:07
`,
			d.dnsmasqReadClientInfoReader,
			"e6:20:59:b8:c1:6e",
			"host1",
		},
		{
			"isc-dhcpd good",
			`lease 192.168.1.1 {
    hardware ethernet 00:00:00:00:00:01;
    client-hostname "host-1";
}
`,
			d.iscDHCPReadClientInfoReader,
			"00:00:00:00:00:01",
			"host-1",
		},
		{
			"isc-dhcpd bad dhcp",
			`lease 192.168.1.1 {
    hardware ethernet invalid-dhcp;
    client-hostname "host-1";
}

lease 192.168.1.2 {
    hardware ethernet 00:00:00:00:00:02;
    client-hostname "host-2";
}
`,
			d.iscDHCPReadClientInfoReader,
			"00:00:00:00:00:02",
			"host-2",
		},
		{
			"",
			`1685794060 00:00:00:00:00:04 192.168.0.209 example 00:00:00:00:00:04 9`,
			d.dnsmasqReadClientInfoReader,
			"00:00:00:00:00:04",
			"example",
		},
		{
			"kea-dhcp4 good",
			`address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.168.0.123,00:00:00:00:00:05,00:00:00:00:00:05,7200,1703290639,1,0,0,foo,0,,0
`,
			d.keaDhcp4ReadClientInfoReader,
			"00:00:00:00:00:05",
			"foo",
		},
		{
			"kea-dhcp4 no-header",
			`192.168.0.123,00:00:00:00:00:05,00:00:00:00:00:05,7200,1703290639,1,0,0,foo,0,,0`,
			d.keaDhcp4ReadClientInfoReader,
			"00:00:00:00:00:05",
			"foo",
		},
		{
			"kea-dhcp4 hostname *",
			`address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.168.0.123,00:00:00:00:00:05,00:00:00:00:00:05,7200,1703290639,1,0,0,*,0,,0
`,
			d.keaDhcp4ReadClientInfoReader,
			"00:00:00:00:00:05",
			"*",
		},
		{
			"kea-dhcp4 bad",
			`address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.168.0.123,00:00:00:00:00:05,00:00:00:00:00:05,7200,1703290639,1,0,0,foo,0,,0
192.168.0.124,invalid_MAC,00:00:00:00:00:05,7200,1703290639,1,0,0,foo,0,,0
`,
			d.keaDhcp4ReadClientInfoReader,
			"00:00:00:00:00:05",
			"foo",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d.mac2name.Delete(tc.mac)
			if err := tc.readFunc(strings.NewReader(tc.in)); err != nil {
				t.Errorf("readClientInfoReader() error = %v", err)
			}
			val, existed := d.mac2name.Load(tc.mac)
			if tc.hostname == "*" {
				if existed {
					t.Errorf("* hostname must be skipped")
				}
				return
			}
			if !existed {
				t.Error("client info missing")
			}
			hostname := val.(string)
			if existed && hostname != tc.hostname {
				t.Errorf("hostname mismatched, want: %q, got: %q", tc.hostname, hostname)
			}
		})
	}
}

func Test_dhcp_lookupIPByHostname(t *testing.T) {
	d := &dhcp{}
	want := "192.168.1.123"
	d.ip2name.Store(want, "foo")
	d.ip2name.Store("127.0.0.1", "foo")
	d.ip2name.Store("169.254.123.123", "foo")

	if got := d.lookupIPByHostname("foo", false); got != want {
		t.Fatalf("unexpected result, want: %s, got: %s", want, got)
	}
}

const keaDhcp4Header = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n"

// captureKeaProxyLog sends the proxy log to a buffer and puts the previous
// logger back when the test ends.
func captureKeaProxyLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	logger := zerolog.New(buf)
	previous := ctrld.ProxyLogger.Load()
	ctrld.ProxyLogger.Store(&logger)
	t.Cleanup(func() { ctrld.ProxyLogger.Store(previous) })
	return buf
}

func Test_keaDhcp4ReadClientInfoReader_userContext(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		names map[string]string // mac => hostname
	}{
		{
			"json user_context between normal leases",
			keaDhcp4Header +
				"192.168.1.2,02:00:00:00:00:02,,7200,1703290639,1,0,0,before-device,0,,0\n" +
				`192.168.1.1,02:00:00:00:00:01,01:02:00:00:00:00:01,7200,1703290639,1,1,1,json-device.example.lan,0,{ "ISC": { "binding-variables": { "domain-name": "example.lan" } } },0` + "\n" +
				"192.168.1.3,02:00:00:00:00:03,,7200,1703290639,1,0,0,after-device,0,,0\n",
			map[string]string{
				"02:00:00:00:00:02": "before-device",
				"02:00:00:00:00:01": "json-device",
				"02:00:00:00:00:03": "after-device",
			},
		},
		{
			"json user_context with escaped commas",
			keaDhcp4Header +
				`192.168.1.4,02:00:00:00:00:04,,7200,1703290639,1,0,0,escaped-device,0,{ "a": 1&#x2c "b": "x&#x2cy" },0` + "\n" +
				"192.168.1.5,02:00:00:00:00:05,,7200,1703290639,1,0,0,next-device,0,,0\n",
			map[string]string{
				"02:00:00:00:00:04": "escaped-device",
				"02:00:00:00:00:05": "next-device",
			},
		},
		{
			"no trailing newline, CRLF line endings",
			strings.ReplaceAll(keaDhcp4Header, "\n", "\r\n") +
				`192.168.1.6,02:00:00:00:00:06,,7200,1703290639,1,0,0,crlf-device,0,{ "k": "v" },0` + "\r\n" +
				"192.168.1.7,02:00:00:00:00:07,,7200,1703290639,1,0,0,last-device,0,,0",
			map[string]string{
				"02:00:00:00:00:06": "crlf-device",
				"02:00:00:00:00:07": "last-device",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureKeaProxyLog(t)
			d := &dhcp{}
			if err := d.keaDhcp4ReadClientInfoReader(strings.NewReader(tc.in)); err != nil {
				t.Fatalf("keaDhcp4ReadClientInfoReader() error = %v", err)
			}
			for mac, want := range tc.names {
				if got := d.LookupHostnameByMac(mac); got != want {
					t.Errorf("hostname for %s: want %q, got %q", mac, want, got)
				}
			}
			if logs.Len() != 0 {
				t.Errorf("unexpected log output: %s", logs.String())
			}
		})
	}
}

func Test_keaDhcp4ReadClientInfoReader_malformedLines(t *testing.T) {
	logs := captureKeaProxyLog(t)
	in := keaDhcp4Header +
		"192.168.1.2,02:00:00:00:00:02,,7200,1703290639,1,0,0,first-device,0,,0\n" +
		"truncated,line\n" +
		"192.168.1.3,02:00:00:00:00:03,,7200\n" +
		"\n" +
		"192.168.1.4,02:00:00:00:00:04,,7200,1703290639,1,0,0,second-device,0,,0\n"
	d := &dhcp{}
	if err := d.keaDhcp4ReadClientInfoReader(strings.NewReader(in)); err != nil {
		t.Fatalf("keaDhcp4ReadClientInfoReader() error = %v", err)
	}
	for mac, want := range map[string]string{
		"02:00:00:00:00:02": "first-device",
		"02:00:00:00:00:04": "second-device",
	} {
		if got := d.LookupHostnameByMac(mac); got != want {
			t.Errorf("hostname for %s: want %q, got %q", mac, want, got)
		}
	}
	if got := d.LookupHostnameByMac("02:00:00:00:00:03"); got != "" {
		t.Errorf("truncated lease must be skipped, got hostname %q", got)
	}
	out := logs.String()
	if n := strings.Count(out, "skipped malformed kea dhcp4 lease lines"); n != 1 {
		t.Fatalf("want exactly one malformed-line warning, got %d: %s", n, out)
	}
	if !strings.Contains(out, `"skipped":2`) || !strings.Contains(out, `"first_line":3`) {
		t.Errorf("warning must report 2 skipped lines starting at line 3: %s", out)
	}
}
