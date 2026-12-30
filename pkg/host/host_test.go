package host

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestParseLinks(t *testing.T) {
	links, err := ParseLinks(read(t, "ip-link.json"))
	if err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{Interfaces: links}

	bond := snap.FindInterface("bond0")
	if bond == nil || bond.Kind != "bond" || bond.Bond == nil || bond.Bond.Mode != "802.3ad" || bond.Bond.ActiveAggregator != 1 {
		t.Fatalf("bond0: %+v", bond)
	}
	eno2 := snap.FindInterface("eno2")
	if eno2.BondMember == nil || eno2.BondMember.MIIStatus != "DOWN" || eno2.BondMember.AggregatorID != 2 || eno2.Master != "bond0" {
		t.Errorf("eno2: %+v %+v", eno2, eno2.BondMember)
	}
	if !eno2.IsDown() {
		t.Error("eno2 has no UP flag and must be down")
	}
	vlan := snap.FindInterface("bond0.100")
	if vlan.VLAN == nil || vlan.VLAN.ID != 100 || vlan.Parent != "bond0" || vlan.Master != "br1" {
		t.Errorf("bond0.100: %+v", vlan)
	}
	if br := snap.FindInterface("br1"); br.Bridge == nil || !br.Bridge.VLANFiltering || br.MTU != 1500 {
		t.Errorf("br1: %+v", br)
	}
	if veth := snap.FindInterface("veth5c6f2b9e"); veth.PeerNetnsID == nil || *veth.PeerNetnsID != 0 {
		t.Errorf("veth peer netns: %+v", veth)
	}
	if lo := snap.FindInterface("lo"); lo.IsDown() {
		t.Error("UNKNOWN operstate with UP flag must not be considered down")
	}
	if got := len(snap.Members("bond0")); got != 2 {
		t.Errorf("bond0 members = %d", got)
	}
	if _, err := ParseLinks([]byte("not json")); err == nil {
		t.Error("expected error")
	}
}

func TestParseAddressesAndRoutes(t *testing.T) {
	addrs, err := ParseAddresses(read(t, "ip-addr.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(addrs["br1"], []string{"192.0.2.11/24", "2001:db8::11/64"}) {
		t.Errorf("br1 addrs = %v", addrs["br1"])
	}

	r4, err := ParseRoutes(read(t, "ip-route4.json"), false)
	if err != nil {
		t.Fatal(err)
	}
	want := []Route{
		{Table: "main", Dst: "0.0.0.0/0", Gateway: "192.0.2.1", Dev: "br1", Protocol: "static", Metric: 100},
		{Table: "main", Dst: "192.0.2.0/24", Dev: "br1", Protocol: "kernel"},
		{Table: "main", Dst: "198.51.100.7/32", Gateway: "192.0.2.254", Dev: "br1"},
		{Table: "local", Dst: "192.0.2.11/32", Dev: "br1", Protocol: "kernel", Type: "local"},
	}
	if !reflect.DeepEqual(r4, want) {
		t.Errorf("routes:\n got %+v\nwant %+v", r4, want)
	}
	r6, err := ParseRoutes(read(t, "ip-route6.json"), true)
	if err != nil || len(r6) != 1 || r6[0].Dst != "2001:db8::/64" {
		t.Errorf("ipv6 routes: %+v %v", r6, err)
	}
	if def, _ := ParseRoutes([]byte(`[{"dst":"default","dev":"eth0"}]`), true); def[0].Dst != "::/0" {
		t.Errorf("ipv6 default = %s", def[0].Dst)
	}

	// Unnamed protocols and table IDs may be printed as numbers; table 254 is main.
	numeric, err := ParseRoutes([]byte(`[{"type":"blackhole","dst":"192.0.2.0/24","protocol":80},
		{"dst":"198.51.100.0/24","dev":"eth0","table":254},{"dst":"203.0.113.0/24","dev":"eth0","table":100}]`), false)
	if err != nil {
		t.Fatalf("numeric fields: %v", err)
	}
	if numeric[0].Protocol != "80" || numeric[0].Type != "blackhole" || numeric[1].Table != "main" || numeric[2].Table != "100" {
		t.Errorf("numeric fields: %+v", numeric)
	}
	if _, err := ParseRoutes([]byte(`[{"dst":"192.0.2.0/24","protocol":{"x":1}}]`), false); err == nil {
		t.Error("an object where a string or number is expected must fail")
	}
}

func TestParseBridgeVLANs(t *testing.T) {
	vlans, err := ParseBridgeVLANs(read(t, "bridge-vlan.json"))
	if err != nil {
		t.Fatal(err)
	}
	snap := &Snapshot{BridgeVLANs: vlans}
	got, ok := snap.PortVLANs("bond0.100")
	want := []PortVLANs{{Min: 1, Max: 1, PVID: true, Untagged: true}, {Min: 100, Max: 100}, {Min: 200, Max: 210}}
	if !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("bond0.100 vlans = %+v", got)
	}

	legacy, err := ParseBridgeVLANs(read(t, "bridge-vlan-legacy.json"))
	if err != nil || len(legacy) != 1 || legacy[0].Port != "eth1" || len(legacy[0].VLANs) != 2 {
		t.Errorf("legacy form: %+v %v", legacy, err)
	}
}

func TestParseNeighbors(t *testing.T) {
	if n, err := ParseNeighbors(nil); err != nil || n != nil {
		t.Errorf("empty output: %v %v", n, err)
	}
	got, err := ParseNeighbors(read(t, "ip-neigh.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Neighbor{
		{Address: "192.0.2.1", Dev: "br1", MAC: "52:54:00:12:34:56", State: "REACHABLE"},
		{Address: "192.0.2.254", Dev: "br1", MAC: "52:54:00:12:34:57", State: "STALE"},
		{Address: "198.51.100.1", Dev: "eno1", MAC: "52:54:00:12:34:58", State: "FAILED"},
		{Address: "2001:db8::1", Dev: "br1", State: "INCOMPLETE"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("neighbors:\n got %+v\nwant %+v", got, want)
	}
	// Entries without a destination are local and carry no route evidence.
	local, err := ParseNeighbors([]byte(`[{"dev":"lo","state":["REACHABLE"]},{"dst":"192.0.2.1","dev":"eth0","lladdr":"aa:bb:cc:dd:ee:ff","state":"STALE"}]`))
	if err != nil || len(local) != 1 || local[0].Address != "192.0.2.1" {
		t.Errorf("local entry: %+v %v", local, err)
	}
	if _, err := ParseNeighbors([]byte(`[{"dst":"192.0.2.1","state":{"x":1}}]`)); err == nil {
		t.Error("an object where a state is expected must fail")
	}
}

func TestParseNamespaces(t *testing.T) {
	if ns, err := ParseNamespaces(nil); err != nil || ns != nil {
		t.Errorf("empty output: %v %v", ns, err)
	}
	ns, err := ParseNamespaces([]byte(`[{"name":"cni-0000","id":0},{"name":"cni-0001"}]`))
	if err != nil || !reflect.DeepEqual(ns, []string{"cni-0000", "cni-0001"}) {
		t.Errorf("namespaces: %v %v", ns, err)
	}
}

func TestParseProcBonding(t *testing.T) {
	b := ParseProcBonding(read(t, "proc-bonding-bond0.txt"))
	if b.ActiveAggregator != "1" || !strings.Contains(b.Mode, "802.3ad") {
		t.Errorf("bond: %+v", b)
	}
	if m := b.Members["eno1"]; m.PartnerMAC != "02:aa:00:00:00:01" || m.AggregatorID != "1" || m.MIIStatus != "up" {
		t.Errorf("eno1: %+v", m)
	}
	// The actor PDU's system mac must not be mistaken for the partner's.
	if m := b.Members["eno2"]; m.PartnerMAC != "02:bb:00:00:00:02" || m.AggregatorID != "2" {
		t.Errorf("eno2: %+v", m)
	}
}

func TestParseOVSDB(t *testing.T) {
	ovs, err := ParseOVSDB(read(t, "ovs-bridge.json"), read(t, "ovs-port.json"), read(t, "ovs-interface.json"))
	if err != nil {
		t.Fatal(err)
	}
	br := ovs.FindBridge("br-data")
	if br == nil || !reflect.DeepEqual(br.Ports, []string{"bond1", "br-data", "veth8a1b2c3d"}) {
		t.Fatalf("br-data: %+v", br)
	}
	if sec := ovs.FindBridge("br-secure"); sec.FailMode != "secure" {
		t.Errorf("br-secure fail mode = %q", sec.FailMode)
	}
	bond := ovs.FindPort("bond1")
	if bond.Bridge != "br-data" || !reflect.DeepEqual(bond.Interfaces, []string{"ens1f0", "ens1f1"}) ||
		!reflect.DeepEqual(bond.Trunks, []int{200, 300}) || bond.Tag != nil || bond.BondMode != "balance-tcp" || bond.LACP != "active" {
		t.Errorf("bond1: %+v", bond)
	}
	pod := ovs.FindPort("veth8a1b2c3d")
	if pod.Tag == nil || *pod.Tag != 200 || pod.VLANMode != "access" ||
		pod.ExternalIDs[ExternalIDOwner] != OVSCNIOwner || pod.ExternalIDs[ExternalIDContIface] != "eth0" {
		t.Errorf("pod port: %+v", pod)
	}
	if bond.ExternalIDs != nil {
		t.Errorf("empty map must decode to nil, got %v", bond.ExternalIDs)
	}
	i3 := ovs.FindInterface("ens1f1")
	if i3.LinkState != "down" || i3.MTU == nil || *i3.MTU != 9000 || i3.OFPort != 2 {
		t.Errorf("ens1f1: %+v", i3)
	}
	if e := ovs.FindInterface("br-secure").Error; e != "could not open network device" {
		t.Errorf("error column = %q", e)
	}
	if _, err := ParseOVSDB([]byte(`{"data":[["x"]],"headings":["a","b"]}`), read(t, "ovs-port.json"), read(t, "ovs-interface.json")); err == nil {
		t.Error("expected column count error")
	}
}

func TestParseOVSBondAndLACP(t *testing.T) {
	bonds := ParseOVSBondShow(read(t, "ovs-bond-show.txt"))
	if len(bonds) != 1 || bonds[0].Name != "bond1" || bonds[0].Mode != "balance-tcp" || bonds[0].LACPStatus != "negotiated" {
		t.Fatalf("bonds: %+v", bonds)
	}
	bonds = MergeOVSLACPShow(bonds, read(t, "ovs-lacp-show.txt"))
	want := []OVSBondMember{
		{Name: "ens1f0", Enabled: true, LACPState: "current attached", PartnerSysID: "02:aa:00:00:00:01"},
		{Name: "ens1f1", Enabled: false, LACPState: "defaulted detached", PartnerSysID: "00:00:00:00:00:00"},
	}
	if !reflect.DeepEqual(bonds[0].Members, want) {
		t.Errorf("members:\n got %+v\nwant %+v", bonds[0].Members, want)
	}
}

func TestParseOVSFlows(t *testing.T) {
	if s := ParseOVSFlows(read(t, "ovs-flows-br-data.txt")); s.Count != 1 || !s.HasNormal {
		t.Errorf("br-data flows: %+v", s)
	}
	if s := ParseOVSFlows(read(t, "ovs-flows-br-secure.txt")); s.Count != 0 || s.HasNormal {
		t.Errorf("br-secure flows: %+v", s)
	}
}

// fakeRunner maps command lines to fixture files or errors.
type fakeRunner struct {
	files          map[string]string
	data           map[string][]byte
	errs           map[string]error
	missing        map[string]bool
	executed       []string
	blockUntilDone bool
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if f.missing[name] {
		return "", errors.New("executable file not found in $PATH")
	}
	return "/usr/sbin/" + name, nil
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	line := strings.Join(append([]string{name}, args...), " ")
	f.executed = append(f.executed, line)
	if f.blockUntilDone {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err, ok := f.errs[line]; ok {
		return nil, err
	}
	if d, ok := f.data[line]; ok {
		return d, nil
	}
	file, ok := f.files[line]
	if !ok {
		return nil, nil
	}
	data, err := os.ReadFile(filepath.Join("testdata", file))
	return data, err
}

func allCommands() map[string]string {
	return map[string]string{
		strings.Join(cmdLinks, " "):       "ip-link.json",
		strings.Join(cmdAddrs, " "):       "ip-addr.json",
		strings.Join(cmdRoutes4, " "):     "ip-route4.json",
		strings.Join(cmdRoutes6, " "):     "ip-route6.json",
		strings.Join(cmdNeighbors, " "):   "ip-neigh.json",
		strings.Join(cmdBridgeVLANs, " "): "bridge-vlan.json",
		strings.Join(cmdOVSBridges, " "):  "ovs-bridge.json",
		strings.Join(cmdOVSPorts, " "):    "ovs-port.json",
		strings.Join(cmdOVSIfaces, " "):   "ovs-interface.json",
		strings.Join(cmdOVSSystem, " "):   "ovs-open-vswitch.json",
		strings.Join(cmdOVSBondShow, " "): "ovs-bond-show.txt",
		strings.Join(cmdOVSLACPShow, " "): "ovs-lacp-show.txt",
		"ovs-ofctl dump-flows br-data":    "ovs-flows-br-data.txt",
		"ovs-ofctl dump-flows br-secure":  "ovs-flows-br-secure.txt",
	}
}

func procFS(t *testing.T) fstest.MapFS {
	return fstest.MapFS{"proc/net/bonding/bond0": {Data: read(t, "proc-bonding-bond0.txt")}}
}

var fixedNow = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }

func statuses(s *Snapshot) map[string]string {
	out := map[string]string{}
	for _, src := range s.Sources {
		out[src.Name] = src.Status
	}
	return out
}

func TestCollectFull(t *testing.T) {
	r := &fakeRunner{files: allCommands()}
	snap, err := Collect(context.Background(), r, procFS(t), CollectOptions{NodeName: "worker-1", Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	for name, st := range statuses(snap) {
		if st != StatusOK {
			t.Errorf("source %s = %s", name, st)
		}
	}
	if snap.NodeName != "worker-1" || snap.CollectedAt != "2026-01-01T00:00:00Z" || snap.SchemaVersion != SchemaVersion {
		t.Errorf("metadata: %+v", snap)
	}
	if br := snap.FindInterface("br1"); len(br.Addresses) != 2 {
		t.Errorf("addresses not merged: %+v", br)
	}
	if eno1 := snap.FindInterface("eno1"); eno1.BondMember.PartnerMAC != "02:aa:00:00:00:01" {
		t.Errorf("partner MAC not merged from /proc: %+v", eno1.BondMember)
	}
	if snap.OVS == nil || snap.OVS.FindBridge("br-data").Flows == nil || snap.OVS.FindBond("bond1") == nil {
		t.Fatalf("OVS: %+v", snap.OVS)
	}
	if m := snap.OVS.OVNBridgeMappings; m["physnet"] != "breth0" || m["physnet-tenant"] != "br-tenant" || len(m) != 2 {
		t.Errorf("ovn-bridge-mappings: %v", m)
	}
	if f := snap.OVS.FindBridge("br-secure").Flows; f == nil || f.Count != 0 {
		t.Errorf("br-secure flows: %+v", f)
	}
	if len(snap.Neighbors) != 4 {
		t.Errorf("neighbors not collected: %+v", snap.Neighbors)
	}
	// Only allowlisted commands may run.
	allowed := allCommands()
	for _, line := range r.executed {
		if _, ok := allowed[line]; !ok && line != strings.Join(cmdNetns, " ") {
			t.Errorf("unexpected command executed: %q", line)
		}
	}
}

func TestCollectWithoutOVSAndWithoutPrivileges(t *testing.T) {
	denied := errors.New("exit status 1: ovs-vsctl: unix:/var/run/openvswitch/db.sock: database connection failed (Permission denied)")
	r := &fakeRunner{
		files: allCommands(),
		errs:  map[string]error{strings.Join(cmdOVSBridges, " "): denied},
	}
	snap, err := Collect(context.Background(), r, fstest.MapFS{}, CollectOptions{NodeName: "worker-1", Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	st := statuses(snap)
	if st[SourceOVSDB] != StatusFailed || snap.OVS != nil {
		t.Errorf("ovsdb = %s, ovs = %+v", st[SourceOVSDB], snap.OVS)
	}
	src, _ := snap.Source(SourceOVSDB)
	if !strings.Contains(src.Message, "elevated privileges") {
		t.Errorf("permission hint missing: %q", src.Message)
	}
	if st[SourceBonding] != StatusFailed {
		t.Errorf("unreadable /proc/net/bonding must be Failed, got %s", st[SourceBonding])
	}
	if st[SourceLinks] != StatusOK {
		t.Errorf("Linux sources must still be collected: %v", st)
	}

	r = &fakeRunner{files: allCommands(), missing: map[string]bool{"ovs-vsctl": true}}
	snap, _ = Collect(context.Background(), r, procFS(t), CollectOptions{Now: fixedNow})
	if statuses(snap)[SourceOVSDB] != StatusNotInstalled {
		t.Errorf("missing ovs-vsctl must be NotInstalled: %v", statuses(snap))
	}

	snap, _ = Collect(context.Background(), &fakeRunner{files: allCommands()}, procFS(t), CollectOptions{SkipOVS: true, Now: fixedNow})
	if statuses(snap)[SourceOVSDB] != StatusSkipped || snap.OVS != nil {
		t.Errorf("--skip-ovs: %v", statuses(snap))
	}
}

func TestCollectTimeoutAndCancellation(t *testing.T) {
	r := &fakeRunner{blockUntilDone: true}
	snap, err := Collect(context.Background(), r, fstest.MapFS{}, CollectOptions{SkipOVS: true, CommandTimeout: 10 * time.Millisecond, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	src, _ := snap.Source(SourceLinks)
	if src.Status != StatusFailed || !strings.Contains(src.Message, "timed out") {
		t.Errorf("links: %+v", src)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Collect(ctx, &fakeRunner{blockUntilDone: true}, fstest.MapFS{}, CollectOptions{Now: fixedNow}); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled context: err = %v", err)
	}
}

func TestBridgeNameValidation(t *testing.T) {
	for name, want := range map[string]bool{
		"br-data": true, "br_ex": true, "br0.100": true,
		"-oProtocols": false, "": false, "a b": false, "br;rm": false, strings.Repeat("a", 65): false,
	} {
		if got := validBridgeName(name); got != want {
			t.Errorf("validBridgeName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestNamesAgree(t *testing.T) {
	for _, tc := range []struct {
		node, hostname string
		want           bool
	}{
		{"worker-1", "worker-1", true},
		{"worker-1.example.internal", "worker-1", true},
		{"Worker-1.example.internal", "worker-1.lab", true},
		{"worker-2.example.internal", "worker-1", false},
		{"worker-1", "", true},
	} {
		if got := NamesAgree(tc.node, tc.hostname); got != tc.want {
			t.Errorf("NamesAgree(%q, %q) = %v", tc.node, tc.hostname, got)
		}
	}
}

// TestCollectLinkDetailsFallback reproduces a lab host whose iproute2 crashed
// on "ip -j -d link show": basic attributes still come from one dump, and
// details are read per interface, so only the interface that breaks
// iproute2 loses them, and it is flagged rather than guessed.
func TestCollectLinkDetailsFallback(t *testing.T) {
	var full []map[string]any
	if err := json.Unmarshal(read(t, "ip-link.json"), &full); err != nil {
		t.Fatal(err)
	}
	segv := errors.New("signal: segmentation fault (core dumped)")
	r := &fakeRunner{
		files: allCommands(),
		data:  map[string][]byte{},
		errs:  map[string]error{strings.Join(cmdLinks, " "): segv},
	}
	var basic []map[string]any
	for _, l := range full {
		name := l["ifname"].(string)
		one, _ := json.Marshal([]map[string]any{l})
		r.data[strings.Join(cmdLinkDetails, " ")+" "+name] = one
		b := map[string]any{}
		for k, v := range l {
			if k != "linkinfo" {
				b[k] = v
			}
		}
		basic = append(basic, b)
	}
	r.data[strings.Join(cmdLinksBasic, " ")], _ = json.Marshal(basic)
	r.errs[strings.Join(cmdLinkDetails, " ")+" eno2"] = segv

	snap, err := Collect(context.Background(), r, procFS(t), CollectOptions{SkipOVS: true, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	links, _ := snap.Source(SourceLinks)
	if links.Status != StatusOK || !strings.Contains(links.Message, "segmentation fault") {
		t.Errorf("links: %+v", links)
	}
	details, _ := snap.Source(SourceLinkDetails)
	if details.Status != StatusFailed || !strings.Contains(details.Message, "eno2") || strings.Contains(details.Message, "br1") {
		t.Errorf("link-details: %+v", details)
	}
	if len(snap.Interfaces) != len(full) {
		t.Fatalf("interfaces: got %d, want %d", len(snap.Interfaces), len(full))
	}
	br := snap.FindInterface("br1")
	if br.DetailsUnavailable || br.Kind != "bridge" || br.Bridge == nil || len(br.Addresses) != 2 {
		t.Errorf("br1 details must come from the per-interface read: %+v", br)
	}
	if v := snap.FindInterface("bond0.100"); v.VLAN == nil || v.VLAN.ID != 100 {
		t.Errorf("bond0.100: %+v", v)
	}
	eno2 := snap.FindInterface("eno2")
	if !eno2.DetailsUnavailable || eno2.BondMember != nil || eno2.Master != "bond0" || eno2.OperState == "" {
		t.Errorf("eno2 must keep basic attributes and be flagged: %+v", eno2)
	}
}

func TestCollectLinksFailWithoutFallback(t *testing.T) {
	segv := errors.New("signal: segmentation fault (core dumped)")
	r := &fakeRunner{files: allCommands(), errs: map[string]error{
		strings.Join(cmdLinks, " "):      segv,
		strings.Join(cmdLinksBasic, " "): segv,
	}}
	snap, _ := Collect(context.Background(), r, procFS(t), CollectOptions{SkipOVS: true, Now: fixedNow})
	links, _ := snap.Source(SourceLinks)
	if links.Status != StatusFailed || len(snap.Interfaces) != 0 {
		t.Errorf("links: %+v, interfaces %d", links, len(snap.Interfaces))
	}
	if _, ok := snap.Source(SourceLinkDetails); ok {
		t.Error("link-details must not be recorded when no links were collected")
	}
}

func TestInterfaceNameValidation(t *testing.T) {
	for name, want := range map[string]bool{
		"eth0": true, "bond0.100": true, "tap1dba23260aa": true, "k6t-eth0": true,
		"": false, "-help": false, "a/b": false, "a b": false, "eth0:1": false, strings.Repeat("a", 16): false,
	} {
		if got := validInterfaceName(name); got != want {
			t.Errorf("validInterfaceName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestParseOVNBridgeMappings(t *testing.T) {
	got, warnings := ParseOVNBridgeMappings(" physnet:breth0, ,bad,:br-x,tenant:br:odd")
	want := map[string]string{"physnet": "breth0", "tenant": "br:odd"}
	if len(got) != len(want) || got["physnet"] != "breth0" || got["tenant"] != "br:odd" {
		t.Errorf("mappings = %v, want %v", got, want)
	}
	if len(warnings) != 2 {
		t.Errorf("warnings = %q, want 2 (bad, :br-x)", warnings)
	}
}

func TestParseOVSSystem(t *testing.T) {
	m, _, err := ParseOVSSystem(read(t, "ovs-open-vswitch.json"))
	if err != nil || m["physnet"] != "breth0" {
		t.Fatalf("mappings = %v, err = %v", m, err)
	}
	m, _, err = ParseOVSSystem([]byte(`{"data":[[["map",[["system-id","x"]]]]],"headings":["external_ids"]}`))
	if err != nil || m != nil {
		t.Errorf("unset key: mappings = %v, err = %v; want nil, nil", m, err)
	}
	if _, _, err := ParseOVSSystem([]byte(`{"data":[],"headings":["external_ids"]}`)); err == nil {
		t.Error("an empty Open_vSwitch table must be an error")
	}
}

func TestCollectOVSSystemUnset(t *testing.T) {
	r := &fakeRunner{files: allCommands(), data: map[string][]byte{
		strings.Join(cmdOVSSystem, " "): []byte(`{"data":[[["map",[]]]],"headings":["external_ids"]}`),
	}}
	snap, err := Collect(context.Background(), r, procFS(t), CollectOptions{Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	src, _ := snap.Source(SourceOVSSystem)
	if src.Status != StatusOK || snap.OVS.OVNBridgeMappings != nil || !strings.Contains(src.Message, "not set") {
		t.Errorf("source = %+v, mappings = %v", src, snap.OVS.OVNBridgeMappings)
	}
}
