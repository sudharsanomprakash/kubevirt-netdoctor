package hostpath

import (
	"fmt"
	"sort"
	"strings"

	"github.com/sudharsanomprakash/kubevirt-netdoctor/internal/host"
	"github.com/sudharsanomprakash/kubevirt-netdoctor/internal/multus"
	"github.com/sudharsanomprakash/kubevirt-netdoctor/internal/topology"
)

// correlateOVNKubernetes handles OVN-Kubernetes secondary networks.
//
// The OVN-Kubernetes CNI plugs every pod interface into br-int and records
// the pod UID (iface-id-ver) and the NAD key (k8s.ovn.org/nad) in the
// Interface external_ids. A localnet network then reaches the physical
// network through a patch port from br-int to the bridge that the node's
// ovn-bridge-mappings assigns to the NAD's physical network; VLAN tagging
// for "vlanID" happens in OpenFlow, not on an OVS port tag.
func correlateOVNKubernetes(p *NetworkPath, n topology.NetworkPath, prim *multus.CNIPlugin, snap *host.Snapshot, podUID string) {
	switch prim.Topology {
	case multus.OVNTopologyLocalnet:
		p.Kind = KindOVNLocalnet
	case multus.OVNTopologyLayer2, multus.OVNTopologyLayer3:
		p.Kind = KindOVNOverlay
		p.Notes = append(p.Notes, fmt.Sprintf("OVN-Kubernetes %s networks leave the node through the Geneve overlay; only the br-int pod port is checked", prim.Topology))
	default:
		p.Kind = KindNotModeled
		p.Notes = append(p.Notes, fmt.Sprintf("OVN-Kubernetes topology %q is not modeled", displayTopology(prim.Topology)))
		return
	}

	src, recorded := snap.Source(host.SourceOVSDB)
	switch {
	case recorded && src.Status == host.StatusNotInstalled:
		p.DeviceState, p.PodPortState = Unknown, Unknown
		p.DeviceReason = "Open vSwitch tools are not installed where the snapshot was collected; OVN-Kubernetes nodes run OVS, so the collector may not have had access to it"
		return
	case snap.OVS == nil:
		p.DeviceState, p.PodPortState = Unknown, Unknown
		p.DeviceReason = "OVS state was not collected"
		return
	}

	if p.Kind == KindOVNLocalnet {
		p.PhysicalNetwork = prim.PhysicalNetworkName
		if prim.PhysicalNetworkDefaulted {
			p.Notes = append(p.Notes, fmt.Sprintf(`NAD sets no "physicalNetworkName"; OVN-Kubernetes uses the network name %q`, p.PhysicalNetwork))
		}
		correlateOVNBridge(p, snap, localnetPortName(n))
	}
	nadKey := ""
	if n.NAD != nil {
		nadKey = n.NAD.Ref.String()
	}
	correlateOVNPodPort(p, snap.OVS, podUID, nadKey)
}

func displayTopology(t string) string {
	if t == "" {
		return "<unset>"
	}
	return t
}

// correlateOVNBridge resolves the localnet physical network to an OVS bridge
// through ovn-bridge-mappings and collects the bridge's uplinks.
func correlateOVNBridge(p *NetworkPath, snap *host.Snapshot, localnetPort string) {
	ovs := snap.OVS
	switch {
	case p.PhysicalNetwork == "":
		p.MappingState, p.DeviceState = Unknown, Unknown
		p.DeviceReason = "the NAD has no physical network name and no network name"
		return
	case !snap.SourceOK(host.SourceOVSSystem):
		p.MappingState, p.DeviceState = Unknown, Unknown
		p.DeviceReason = host.OVNBridgeMappingsKey + " was not collected, so the bridge for physical network " + p.PhysicalNetwork + " is unknown"
		return
	}
	bridge, ok := ovs.OVNBridgeMappings[p.PhysicalNetwork]
	if !ok {
		p.MappingState, p.DeviceState = Missing, NotApplicable
		p.DeviceReason = fmt.Sprintf("%s has no entry for physical network %q", host.OVNBridgeMappingsKey, p.PhysicalNetwork)
		return
	}
	p.MappingState, p.DeclaredDevice = Found, bridge
	br := ovs.FindBridge(bridge)
	if br == nil {
		p.DeviceState = Missing
		p.DeviceReason = fmt.Sprintf("%s maps physical network %q to %q, but OVSDB has no bridge with this name", host.OVNBridgeMappingsKey, p.PhysicalNetwork, bridge)
		return
	}
	p.DeviceState = Found
	p.Device = &DeviceView{Name: br.Name, Type: "ovs-bridge", FailMode: br.FailMode, Flows: br.Flows}
	if iface := ovs.FindInterface(br.Name); iface != nil {
		p.Device.MTU = iface.MTU
		p.Device.OperState = iface.LinkState
	}
	for _, name := range br.Ports {
		port := ovs.FindPort(name)
		if port == nil {
			continue
		}
		if isOVNPatchPort(port) {
			if localnetPort != "" && port.ExternalIDs[host.OVNLocalnetPortKey] == localnetPort {
				p.PatchPort = port.Name
			}
			continue
		}
		if port.Name == br.Name || isInternalPort(port, ovs) {
			continue
		}
		p.Uplinks = append(p.Uplinks, ovsUplink(port, snap))
	}
	if len(p.Uplinks) == 0 {
		p.Notes = append(p.Notes, fmt.Sprintf("bridge %s has no port other than internal ports and OVN patch ports", br.Name))
	}
	if p.PatchPort == "" && localnetPort != "" {
		p.Notes = append(p.Notes, fmt.Sprintf("bridge %s has no patch port with external_ids %s=%s; ovn-controller creates it once the network has a port bound on this node",
			br.Name, host.OVNLocalnetPortKey, localnetPort))
	}
}

// localnetPortName is the logical port OVN-Kubernetes creates for a localnet
// network: the network name with "-" and "/" replaced by ".", then
// "_ovn_localnet_port".
func localnetPortName(n topology.NetworkPath) string {
	if n.NAD == nil || n.NAD.Config == nil || n.NAD.Config.Name == "" {
		return ""
	}
	return strings.NewReplacer("-", ".", "/", ".").Replace(n.NAD.Config.Name) + "_ovn_localnet_port"
}

// isOVNPatchPort reports whether ovn-controller created the port to connect
// br-int with a mapped bridge. Such ports lead back into OVN, not off the
// node.
func isOVNPatchPort(port *host.OVSPort) bool {
	_, ok := port.ExternalIDs[host.OVNLocalnetPortKey]
	return ok
}

// correlateOVNPodPort finds the br-int port the OVN-Kubernetes CNI created
// for this attachment, by the pod UID and NAD key it records.
func correlateOVNPodPort(p *NetworkPath, ovs *host.OVS, podUID, nadKey string) {
	switch {
	case podUID == "":
		p.PodPortState = Unknown
		p.Notes = append(p.Notes, "no virt-launcher pod was selected, so its OVN-Kubernetes port cannot be identified")
		return
	case nadKey == "":
		p.PodPortState = Unknown
		p.Notes = append(p.Notes, "the NAD reference is unknown, so the OVN-Kubernetes port cannot be identified")
		return
	}
	p.PodPortIdentification = IdentifiedByPodUID
	var matches []*host.OVSInterface
	ovnPorts := 0
	for i := range ovs.Interfaces {
		iface := &ovs.Interfaces[i]
		ids := iface.ExternalIDs
		if ids[host.OVNIfaceID] == "" {
			continue
		}
		ovnPorts++
		if ids[host.OVNIfaceIDVer] == podUID && ids[host.OVNNADExternalID] == nadKey {
			matches = append(matches, iface)
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].Name < matches[j].Name })
	switch {
	case len(matches) == 0:
		p.PodPortState = Missing
		if ovnPorts == 0 {
			p.PodPortIdentification = IdentificationUnavailable
			p.Notes = append(p.Notes, "no OVS interface on this node carries OVN-Kubernetes external_ids (iface-id)")
		}
		return
	case len(matches) > 1:
		var names []string
		for _, m := range matches {
			names = append(names, m.Name)
		}
		p.PodPortState = Unknown
		p.Notes = append(p.Notes, fmt.Sprintf("%d OVS interfaces match the pod UID and NAD (%s)", len(matches), strings.Join(names, ", ")))
		return
	}
	iface := matches[0]
	view := &OVSPortView{Name: iface.Name, MTU: iface.MTU,
		MatchedBy: fmt.Sprintf("Interface external_ids %s+%s", host.OVNIfaceIDVer, host.OVNNADExternalID)}
	if port := portOfInterface(ovs, iface.Name); port != nil {
		view.Name, view.Bridge = port.Name, port.Bridge
	}
	p.PodPort = view
	p.PodPortState = Found
}

func portOfInterface(ovs *host.OVS, iface string) *host.OVSPort {
	for i := range ovs.Ports {
		for _, name := range ovs.Ports[i].Interfaces {
			if name == iface {
				return &ovs.Ports[i]
			}
		}
	}
	return nil
}
