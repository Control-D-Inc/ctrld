package ctrld

import (
	"slices"
	"testing"
)

// #768: the network-change recovery keeps ctrld's DNS settings, so the
// network's DNS servers come from the DHCP lease in the registry.
func TestDhcpNameServerValue(t *testing.T) {
	local := map[string]struct{}{"192.168.77.125": {}}
	for _, tc := range []struct {
		value string
		want  []string
	}{
		{"192.168.77.1", []string{"192.168.77.1"}},
		{"10.10.10.5 10.10.10.6", []string{"10.10.10.5", "10.10.10.6"}},
		{"10.10.10.5,10.10.10.6\x00", []string{"10.10.10.5", "10.10.10.6"}},
		{"127.0.0.1 192.168.77.125 0.0.0.0", nil},
		{"", nil},
	} {
		if got := dhcpNameServerValue(tc.value, local); !slices.Equal(got, tc.want) {
			t.Errorf("dhcpNameServerValue(%q) = %v, want %v", tc.value, got, tc.want)
		}
	}
}

// An adapter whose DNS the user set by hand keeps only its saved static
// servers: the lease's resolver is not added, and the lease is not read.
func TestLeaseNameserversUnlessStatic(t *testing.T) {
	reads := 0
	lease := func() []string { reads++; return []string{"192.168.77.1"} }

	if got := leaseNameserversUnlessStatic([]string{"9.9.9.9"}, lease); got != nil || reads != 0 {
		t.Fatalf("manual DNS: got %v after %d lease reads, want no lease servers and no read", got, reads)
	}
	if got := leaseNameserversUnlessStatic(nil, lease); !slices.Equal(got, []string{"192.168.77.1"}) {
		t.Fatalf("DHCP DNS: got %v, want the lease's server", got)
	}
}
