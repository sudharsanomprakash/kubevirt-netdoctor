package hostpath

import (
	"strings"
	"testing"

	"github.com/sudharsanomprakash/kubevirt-netdoctor/internal/host"
)

func ovnPodIface(name, uid, nad string) host.OVSInterface {
	return host.OVSInterface{Name: name, ExternalIDs: map[string]string{
		host.OVNIfaceID: "x", host.OVNIfaceIDVer: uid, host.OVNNADExternalID: nad,
	}}
}

func ovnSnapshot(mappings map[string]string, ifaces ...host.OVSInterface) *host.Snapshot {
	ovs := &host.OVS{
		Bridges: []host.OVSBridge{{Name: "br-int"}, {Name: "br-loc", Ports: []string{"br-loc", "eno2", "patch-sec_ovn_localnet_port-to-br-int"}}},
		Ports: []host.OVSPort{
			{Name: "br-loc", Bridge: "br-loc", Interfaces: []string{"br-loc"}},
			{Name: "eno2", Bridge: "br-loc", Interfaces: []string{"eno2"}},
			{Name: "patch-sec_ovn_localnet_port-to-br-int", Bridge: "br-loc", Interfaces: []string{"patch-sec_ovn_localnet_port-to-br-int"},
				ExternalIDs: map[string]string{host.OVNLocalnetPortKey: "sec_ovn_localnet_port"}},
		},
		Interfaces: []host.OVSInterface{
			{Name: "br-loc", Type: "internal"}, {Name: "eno2"}, {Name: "patch-sec_ovn_localnet_port-to-br-int", Type: "patch"},
		},
		OVNBridgeMappings: mappings,
	}
	for _, i := range ifaces {
		ovs.Interfaces = append(ovs.Interfaces, i)
		ovs.Ports = append(ovs.Ports, host.OVSPort{Name: i.Name, Bridge: "br-int", Interfaces: []string{i.Name}})
	}
	return &host.Snapshot{NodeName: "worker-1", Sources: ok(host.SourceOVSDB, host.SourceOVSSystem), OVS: ovs}
}

func TestOVNLocalnetDefaultPhysnetAndPatchPort(t *testing.T) {
	topo := withNAD(t, `{"name":"sec","type":"ovn-k8s-cni-overlay","topology":"localnet"}`, "pod1")
	p := only(t, Correlate(topo, ovnSnapshot(map[string]string{"sec": "br-loc"}, ovnPodIface("veth1", podUID, "demo/sec"))))
	if p.Kind != KindOVNLocalnet || p.PhysicalNetwork != "sec" || p.MappingState != Found || p.DeviceState != Found || p.DeclaredDevice != "br-loc" {
		t.Fatalf("path: %+v", p)
	}
	if p.PatchPort != "patch-sec_ovn_localnet_port-to-br-int" || len(p.Uplinks) != 1 || p.Uplinks[0].Name != "eno2" {
		t.Errorf("patch port %q / uplinks %+v: the OVN patch port must be recognized and excluded", p.PatchPort, p.Uplinks)
	}
	if p.PodPortState != Found || p.PodPort.Name != "veth1" || p.PodPort.Bridge != "br-int" || p.PodPort.Tag != nil {
		t.Errorf("pod port: %s %+v", p.PodPortState, p.PodPort)
	}
	if !strings.Contains(strings.Join(p.Notes, "\n"), `uses the network name "sec"`) {
		t.Errorf("defaulted physical network must be noted: %q", p.Notes)
	}
}

func TestOVNLocalnetMappingStates(t *testing.T) {
	topo := withNAD(t, `{"name":"sec","type":"ovn-k8s-cni-overlay","topology":"localnet","physicalNetworkName":"tenant"}`, "pod1")

	s := ovnSnapshot(map[string]string{"other": "br-loc"})
	if p := only(t, Correlate(topo, s)); p.MappingState != Missing || p.DeviceState != NotApplicable || p.DeclaredDevice != "" {
		t.Errorf("unmapped physical network: %+v", p)
	}

	s.Sources = ok(host.SourceOVSDB) // snapshot from before the ovs-system source existed
	if p := only(t, Correlate(topo, s)); p.MappingState != Unknown || p.DeviceState != Unknown {
		t.Errorf("mappings not collected: %+v", p)
	}

	s = ovnSnapshot(map[string]string{"tenant": "br-gone"})
	if p := only(t, Correlate(topo, s)); p.MappingState != Found || p.DeviceState != Missing || p.DeclaredDevice != "br-gone" {
		t.Errorf("mapped bridge absent: %+v", p)
	}
}

func TestOVNPodPortStates(t *testing.T) {
	topo := withNAD(t, `{"name":"sec","type":"ovn-k8s-cni-overlay","topology":"layer3"}`, "pod1")

	// Same pod, other NAD: not this attachment.
	p := only(t, Correlate(topo, ovnSnapshot(nil, ovnPodIface("veth1", podUID, "demo/other"))))
	if p.Kind != KindOVNOverlay || p.DeviceState != NotApplicable || p.PodPortState != Missing || p.PodPortIdentification != IdentifiedByPodUID {
		t.Errorf("other NAD: %+v", p)
	}

	p = only(t, Correlate(topo, ovnSnapshot(nil)))
	if p.PodPortState != Missing || p.PodPortIdentification != IdentificationUnavailable {
		t.Errorf("no OVN-Kubernetes interfaces at all: %+v", p)
	}

	p = only(t, Correlate(topo, ovnSnapshot(nil, ovnPodIface("veth1", podUID, "demo/sec"), ovnPodIface("veth2", podUID, "demo/sec"))))
	if p.PodPortState != Unknown || !strings.Contains(strings.Join(p.Notes, "\n"), "veth1, veth2") {
		t.Errorf("ambiguous match: %+v", p)
	}

	topo.Launcher.Selected = nil
	if p := only(t, Correlate(topo, ovnSnapshot(nil))); p.PodPortState != Unknown {
		t.Errorf("no launcher pod: %+v", p)
	}
}

func TestOVNUnmodeledTopologyAndMissingOVS(t *testing.T) {
	topo := withNAD(t, `{"name":"sec","type":"ovn-k8s-cni-overlay"}`, "")
	if p := only(t, Correlate(topo, ovnSnapshot(nil))); p.Kind != KindNotModeled {
		t.Errorf("unset topology: %+v", p)
	}

	topo = withNAD(t, `{"name":"sec","type":"ovn-k8s-cni-overlay","topology":"localnet"}`, "")
	s := &host.Snapshot{NodeName: "worker-1", Sources: []host.SourceStatus{{Name: host.SourceOVSDB, Status: host.StatusNotInstalled}}}
	if p := only(t, Correlate(topo, s)); p.DeviceState != Unknown || p.PodPortState != Unknown {
		t.Errorf("OVS not installed: %+v", p)
	}
}
