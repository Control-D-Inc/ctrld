package openwrt

import (
	"reflect"
	"strings"
	"testing"
)

// fakeUCI is an in-memory stand-in for the uci command.
type fakeUCI struct {
	values map[string]string
	calls  []string
}

func (f *fakeUCI) run(args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	switch args[0] {
	case "get":
		v, ok := f.values[args[1]]
		if !ok {
			return "", errUCIEntryNotFound
		}
		return v, nil
	case "delete":
		delete(f.values, args[1])
	case "set":
		k, v, _ := strings.Cut(args[1], "=")
		f.values[k] = v
	}
	return "", nil
}

func withFakeUCI(t *testing.T, values map[string]string) *fakeUCI {
	t.Helper()
	f := &fakeUCI{values: values}
	old := runUCI
	runUCI = f.run
	t.Cleanup(func() { runUCI = old })
	return f
}

func countCommits(calls []string) int {
	n := 0
	for _, c := range calls {
		if c == "commit dhcp" {
			n++
		}
	}
	return n
}

// A UCI addsubnet makes OpenWrt write add-subnet into the main dnsmasq config,
// and dnsmasq refuses to start when ctrld's config repeats it.
func TestConflictingDnsmasqOptions_RemovedAndRestored(t *testing.T) {
	orig := map[string]string{
		"dhcp.@dnsmasq[0].cachesize": "1000",
		"dhcp.@dnsmasq[0].addsubnet": "32,128",
		"dhcp.@dnsmasq[0].addmac":    "1",
	}
	values := make(map[string]string)
	for k, v := range orig {
		values[k] = v
	}
	f := withFakeUCI(t, values)
	o := &Openwrt{}

	if err := o.removeConflictingDnsmasqOptions(); err != nil {
		t.Fatalf("remove: %v", err)
	}
	for _, k := range []string{"dhcp.@dnsmasq[0].cachesize", "dhcp.@dnsmasq[0].addsubnet"} {
		if _, ok := f.values[k]; ok {
			t.Errorf("%s still set after Setup removal", k)
		}
	}
	if f.values["dhcp.@dnsmasq[0].addmac"] != "1" {
		t.Errorf("addmac changed; a repeated add-mac is allowed and must be left alone")
	}
	if n := countCommits(f.calls); n != 1 {
		t.Errorf("commits after remove = %d, want 1", n)
	}

	if err := o.restoreConflictingDnsmasqOptions(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !reflect.DeepEqual(f.values, orig) {
		t.Errorf("after restore = %v, want %v", f.values, orig)
	}
	if n := countCommits(f.calls); n != 2 {
		t.Errorf("commits after restore = %d, want 2", n)
	}
}

func TestConflictingDnsmasqOptions_NoneSet(t *testing.T) {
	f := withFakeUCI(t, map[string]string{})
	o := &Openwrt{}
	if err := o.removeConflictingDnsmasqOptions(); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := o.restoreConflictingDnsmasqOptions(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	for _, c := range f.calls {
		if !strings.HasPrefix(c, "get ") {
			t.Errorf("unexpected uci call %q with nothing to change", c)
		}
	}
	if len(f.values) != 0 {
		t.Errorf("values = %v, want none", f.values)
	}
}

func TestConflictingDnsmasqOptions_OnlyAddSubnet(t *testing.T) {
	f := withFakeUCI(t, map[string]string{"dhcp.@dnsmasq[0].addsubnet": "24,56"})
	o := &Openwrt{}
	if err := o.removeConflictingDnsmasqOptions(); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, ok := f.values["dhcp.@dnsmasq[0].addsubnet"]; ok {
		t.Fatal("addsubnet still set")
	}
	if err := o.restoreConflictingDnsmasqOptions(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := f.values["dhcp.@dnsmasq[0].addsubnet"]; got != "24,56" {
		t.Errorf("addsubnet = %q, want 24,56", got)
	}
	if _, ok := f.values["dhcp.@dnsmasq[0].cachesize"]; ok {
		t.Error("cachesize created by restore although it was never set")
	}
}
