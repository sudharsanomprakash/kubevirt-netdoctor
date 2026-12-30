#!/usr/bin/env bash
# OVN-Kubernetes lab: builds a kind cluster with OVN-Kubernetes, Multus and
# KubeVirt, adds a localnet physical network (VLAN 120) and a layer2 network,
# starts a VM on both, and checks netdoctor's OVN-Kubernetes findings against
# faults injected on the lab nodes (each reverted and re-checked).
#
#   sudo hack/lab-ovnk/run-all.sh            # everything (idempotent; resumes)
#   sudo hack/lab-ovnk/run-all.sh tests      # only the test phase
#
# Disposable lab only: the tests change OVS configuration on the kind nodes.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1
SRC="$PWD"
STATE=/var/lib/netdoctor-lab
mkdir -p "$STATE"
rm -f "$STATE/finished"

export HOME="${HOME:-/root}"
export PATH="/usr/local/go/bin:/usr/local/bin:$HOME/.local/bin:$PATH"
export KUBECONFIG="$HOME/ovn.conf"
GO_VERSION="${GO_VERSION:-1.26.11}"
HELM_VERSION="${HELM_VERSION:-v3.16.4}"
OVN_IMAGE="${OVN_IMAGE:-ghcr.io/ovn-kubernetes/ovn-kubernetes/ovn-kube-ubuntu:master}"
OVN_SRC=/opt/ovn-kubernetes
CLUSTER=ovn
NS=lab-ovnk
NET=tenant-net
OUT="${OUT:-$STATE/results}"
ND=kubectl-netdoctor

LOG() { echo "=== $(date -u +%FT%TZ) $*"; }

phase_setup() {
	LOG "packages"
	apt-get update -q
	DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io jq pipx git make curl ca-certificates
	systemctl enable --now docker
	if ! command -v kubectl >/dev/null; then
		curl -fsSL "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" -o /usr/local/bin/kubectl
		chmod +x /usr/local/bin/kubectl
	fi
	if ! command -v kind >/dev/null; then
		curl -fsSL https://github.com/kubernetes-sigs/kind/releases/latest/download/kind-linux-amd64 -o /usr/local/bin/kind
		chmod +x /usr/local/bin/kind
	fi
	if ! command -v helm >/dev/null; then
		curl -fsSL "https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz" | tar -xz -C /tmp
		install -m 0755 /tmp/linux-amd64/helm /usr/local/bin/helm
	fi
	command -v jinjanate >/dev/null || pipx install 'jinjanator[yaml]'

	LOG "build netdoctor (Go $GO_VERSION)"
	if ! go version 2>/dev/null | grep -q "go$GO_VERSION"; then
		curl -fsSL "https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz" -o /tmp/go.tgz
		rm -rf /usr/local/go && tar -C /usr/local -xzf /tmp/go.tgz
	fi
	(cd "$SRC" && GOTOOLCHAIN=local make build) || return 1
	install -m 0755 "$SRC/bin/kubectl-netdoctor" /usr/local/bin/kubectl-netdoctor
	$ND version
}

phase_cluster() {
	if [ -e "$STATE/cluster-ok" ] && kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
		LOG "kind cluster $CLUSTER exists"
		return 0
	fi
	# A cluster left by a failed run is rebuilt from scratch.
	kind get clusters 2>/dev/null | grep -qx "$CLUSTER" && kind delete cluster --name "$CLUSTER"
	[ -d "$OVN_SRC" ] || git clone --depth 1 https://github.com/ovn-kubernetes/ovn-kubernetes "$OVN_SRC" || return 1
	# kind.sh loads -ov images into the nodes from the local image store; it does not pull.
	docker pull -q "$OVN_IMAGE" || return 1
	LOG "kind + OVN-Kubernetes ($OVN_IMAGE) + Multus + KubeVirt (about 15-20 minutes)"
	(cd "$OVN_SRC/contrib" && ./kind.sh -ov "$OVN_IMAGE" -mne -ikv -wk 2) || return 1
	kubectl get nodes -o wide
	touch "$STATE/cluster-ok"
}

nodes() { kind get nodes --name "$CLUSTER" | sort; }

# tenant_if NODE: the node's interface on the tenant docker network.
tenant_if() {
	local mac
	mac="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").MacAddress}}" "$1")"
	docker exec "$1" ip -o link show | awk -v m="$mac" '$0 ~ m {sub(":","",$2); sub("@.*","",$2); print $2; exit}'
}

mappings() { docker exec "$1" ovs-vsctl get Open_vSwitch . external_ids:ovn-bridge-mappings 2>/dev/null | tr -d '"'; }
set_mappings() { docker exec "$1" ovs-vsctl set Open_vSwitch . "external_ids:ovn-bridge-mappings=$2"; }

phase_network() {
	LOG "localnet physical network physnet-tenant -> br-tenant on every node"
	docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
	local n ifc cur
	for n in $(nodes); do
		docker inspect -f '{{json .NetworkSettings.Networks}}' "$n" | grep -q "\"$NET\"" || docker network connect "$NET" "$n"
		ifc="$(tenant_if "$n")"
		[ -n "$ifc" ] || { echo "no tenant interface on $n"; return 1; }
		docker exec "$n" ovs-vsctl --may-exist add-br br-tenant -- --may-exist add-port br-tenant "$ifc"
		docker exec "$n" ip addr flush dev "$ifc"
		docker exec "$n" ip link set br-tenant up
		cur="$(mappings "$n")"
		case ",$cur," in
		*,physnet-tenant:br-tenant,*) ;;
		*) set_mappings "$n" "${cur:+$cur,}physnet-tenant:br-tenant" ;;
		esac
		echo "$n: uplink $ifc, ovn-bridge-mappings=$(mappings "$n")"
	done
}

phase_workloads() {
	local kv
	kv="$(kubectl get kubevirt -n kubevirt kubevirt -o jsonpath='{.status.observedKubeVirtVersion}')"
	LOG "workloads (KubeVirt $kv)"
	kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
	kubectl apply -n "$NS" -f - <<-EOF || return 1
		apiVersion: k8s.cni.cncf.io/v1
		kind: NetworkAttachmentDefinition
		metadata: {name: tenant-vlan120}
		spec:
		  config: '{"cniVersion":"0.3.1","name":"tenant-vlan120","type":"ovn-k8s-cni-overlay","topology":"localnet","physicalNetworkName":"physnet-tenant","vlanID":120,"mtu":1500,"subnets":"192.168.120.0/24","netAttachDefName":"$NS/tenant-vlan120"}'
		---
		apiVersion: k8s.cni.cncf.io/v1
		kind: NetworkAttachmentDefinition
		metadata: {name: east-l2}
		spec:
		  config: '{"cniVersion":"0.3.1","name":"east-l2","type":"ovn-k8s-cni-overlay","topology":"layer2","mtu":1400,"subnets":"10.200.0.0/16","netAttachDefName":"$NS/east-l2"}'
		---
		apiVersion: kubevirt.io/v1
		kind: VirtualMachine
		metadata: {name: vm-ovnk}
		spec:
		  runStrategy: Always
		  template:
		    spec:
		      domain:
		        devices:
		          disks: [{name: root, disk: {bus: virtio}}]
		          interfaces:
		            - {name: default, masquerade: {}}
		            - {name: tenant, bridge: {}}
		            - {name: east, bridge: {}}
		        resources: {requests: {memory: 256Mi}}
		      networks:
		        - {name: default, pod: {}}
		        - {name: tenant, multus: {networkName: tenant-vlan120}}
		        - {name: east, multus: {networkName: east-l2}}
		      volumes:
		        - {name: root, containerDisk: {image: quay.io/kubevirt/cirros-container-disk-demo:$kv}}
		---
		apiVersion: v1
		kind: Pod
		metadata:
		  name: app-a
		  labels: {app: lab-ovnk-probe}
		  annotations: {k8s.v1.cni.cncf.io/networks: tenant-vlan120}
		spec:
		  affinity:
		    podAntiAffinity:
		      requiredDuringSchedulingIgnoredDuringExecution:
		        - {labelSelector: {matchLabels: {app: lab-ovnk-probe}}, topologyKey: kubernetes.io/hostname}
		  containers: [{name: c, image: docker.io/library/busybox:1.36, command: [sleep, infinity]}]
		---
		apiVersion: v1
		kind: Pod
		metadata:
		  name: app-b
		  labels: {app: lab-ovnk-probe}
		  annotations: {k8s.v1.cni.cncf.io/networks: tenant-vlan120}
		spec:
		  affinity:
		    podAntiAffinity:
		      requiredDuringSchedulingIgnoredDuringExecution:
		        - {labelSelector: {matchLabels: {app: lab-ovnk-probe}}, topologyKey: kubernetes.io/hostname}
		  containers: [{name: c, image: docker.io/library/busybox:1.36, command: [sleep, infinity]}]
	EOF
	kubectl wait -n "$NS" --for=condition=Ready pod/app-a pod/app-b --timeout=300s || return 1
	kubectl wait -n "$NS" --for=condition=Ready vmi/vm-ovnk --timeout=600s || {
		kubectl get vmi,pods -n "$NS" -o wide; kubectl describe vmi -n "$NS" vm-ovnk | tail -30; return 1; }
	kubectl get vmi,pods -n "$NS" -o wide
}

# ---- tests ---------------------------------------------------------------

PASS=0 FAIL=0
log() { printf '%s\n' "$*" | tee -a "$OUT/summary.txt"; }
pass() { PASS=$((PASS + 1)); log "  PASS  $*"; }
fail() { FAIL=$((FAIL + 1)); log "  FAIL  $*"; }

snapshot() { # snapshot LABEL -> path of a host snapshot of the VM's node
	docker cp /usr/local/bin/kubectl-netdoctor "$VMNODE:/usr/local/bin/kubectl-netdoctor" >/dev/null
	docker exec "$VMNODE" kubectl-netdoctor host collect --node-name "$VMNODE" -f /tmp/snap.json >/dev/null 2>>"$OUT/stderr.log"
	docker cp "$VMNODE:/tmp/snap.json" "$OUT/$1.snapshot.json" >/dev/null
	echo "$OUT/$1.snapshot.json"
}
diag() { # diag LABEL SNAPSHOT -> $OUT/LABEL.json
	$ND diagnose vm/vm-ovnk -n "$NS" -o json --host-snapshot "$2" >"$OUT/$1.json" 2>>"$OUT/stderr.log"
	[ "$?" -ne 1 ] || { fail "$1: diagnose could not run (see stderr.log)"; return 1; }
}
ids() { jq -r '.findings[].id' "$OUT/$1.json" | sort -u | tr '\n' ' '; }
has() { jq -e --arg id "$2" '.findings | any(.id == $id)' "$OUT/$1.json" >/dev/null; }
path() { jq -r --arg n "$2" ".host.paths[] | select(.network == \$n) | $3" "$OUT/$1.json"; }
expect() { # expect LABEL ID
	if has "$1" "$2"; then pass "$1: $2 reported"; else fail "$1: expected $2, got [$(ids "$1")]"; fi
}

baseline() {
	local l="$1" snap
	snap="$(snapshot "$l")"
	diag "$l" "$snap" || return
	local errs
	errs="$(jq '[.findings[] | select(.severity == "Error")] | length' "$OUT/$l.json")"
	if [ "$errs" -eq 0 ]; then pass "$l: no Error findings (findings: $(ids "$l"))"
	else fail "$l: Error findings: $(jq -c '[.findings[] | select(.severity=="Error") | {id,summary}]' "$OUT/$l.json")"; fi
	local got
	got="$(path "$l" tenant '[.kind,.mappingState,.deviceState,.podPortState,(.patchPort // "-")] | join(" ")')"
	case "$got" in
	"OVNLocalnet Found Found Found patch-"*) pass "$l: tenant localnet path fully correlated ($got)" ;;
	*) fail "$l: tenant path is [$got], expected OVNLocalnet Found Found Found patch-..." ;;
	esac
	got="$(path "$l" east '[.kind,.podPortState] | join(" ")')"
	[ "$got" = "OVNOverlay Found" ] && pass "$l: east layer2 br-int port found" || fail "$l: east path is [$got]"
}

phase_tests() {
	mkdir -p "$OUT"; : >"$OUT/summary.txt"
	VMNODE="$(kubectl get vmi -n "$NS" vm-ovnk -o jsonpath='{.status.nodeName}')"
	local ifc orig
	ifc="$(tenant_if "$VMNODE")"
	orig="$(mappings "$VMNODE")"
	log "VM node: $VMNODE  tenant uplink: $ifc  ovn-bridge-mappings: $orig"

	log "[1] baseline"
	baseline baseline

	log "[2] sanity: localnet VLAN 120 carries traffic between nodes"
	local ipb
	ipb="$(kubectl get pod -n "$NS" app-b -o jsonpath='{.metadata.annotations.k8s\.v1\.cni\.cncf\.io/network-status}' | jq -r '.[] | select(.name|endswith("tenant-vlan120")) | .ips[0]')"
	if kubectl exec -n "$NS" app-a -- ping -c 3 -W 2 "$ipb" >/dev/null 2>&1; then pass "app-a reaches app-b ($ipb) over localnet"
	else fail "app-a cannot reach app-b ($ipb) over localnet: the lab network itself is broken, findings below are not meaningful"; fi

	log "[3] bridge mapping removed"
	set_mappings "$VMNODE" "$(echo "$orig" | tr ',' '\n' | grep -v '^physnet-tenant:' | paste -sd,)"
	diag mapping-missing "$(snapshot mapping-missing)" && expect mapping-missing OVNK_BRIDGE_MAPPING_MISSING
	set_mappings "$VMNODE" "$orig"; sleep 5

	log "[4] mapping points at a bridge that does not exist"
	set_mappings "$VMNODE" "$(echo "$orig" | sed 's/physnet-tenant:br-tenant/physnet-tenant:br-gone/')"
	diag bridge-missing "$(snapshot bridge-missing)" && expect bridge-missing HOST_INTERFACE_MISSING
	set_mappings "$VMNODE" "$orig"; sleep 5

	log "[5] uplink does not carry VLAN 120"
	docker exec "$VMNODE" ovs-vsctl set port "$ifc" trunks=100,110
	diag vlan "$(snapshot vlan)" && expect vlan VLAN_MISMATCH
	docker exec "$VMNODE" ovs-vsctl clear port "$ifc" trunks

	log "[6] uplink MTU below the NAD MTU"
	docker exec "$VMNODE" ovs-vsctl set interface "$ifc" mtu_request=1400; sleep 2
	diag mtu "$(snapshot mtu)" && expect mtu MTU_MISMATCH
	docker exec "$VMNODE" ovs-vsctl set interface "$ifc" mtu_request=1500; sleep 2
	docker exec "$VMNODE" ovs-vsctl clear interface "$ifc" mtu_request

	log "[7] snapshot from an older netdoctor (no ovs-system source)"
	jq 'del(.ovs.ovnBridgeMappings) | .sources |= map(select(.name != "ovs-system"))' "$OUT/baseline.snapshot.json" >"$OUT/old.snapshot.json"
	if diag old "$OUT/old.snapshot.json"; then
		expect old TOPOLOGY_INCOMPLETE
		has old OVNK_BRIDGE_MAPPING_MISSING && fail "old: must not claim a missing mapping" || pass "old: no false OVNK_BRIDGE_MAPPING_MISSING"
	fi

	log "[8] topology shows br-int patched to the mapped bridge"
	if $ND topology vm/vm-ovnk -n "$NS" --host-snapshot "$OUT/baseline.snapshot.json" >"$OUT/topology.txt" 2>>"$OUT/stderr.log" &&
		grep -q 'patched-to -> OVSBridge br-tenant' "$OUT/topology.txt"; then pass "topology: br-int patched-to br-tenant"
	else fail "topology: no patched-to edge (see topology.txt)"; fi
	$ND diagnose vm/vm-ovnk -n "$NS" -o text --host-snapshot "$OUT/baseline.snapshot.json" >"$OUT/diagnose.txt" 2>>"$OUT/stderr.log"

	log "[9] baseline after all reverts"
	baseline final

	log ""
	log "RESULT: $PASS passed, $FAIL failed  (details in $OUT)"
	[ "$FAIL" -eq 0 ]
}

status=0
run() {
	LOG "netdoctor-ovnk-lab: $1 started"
	if "phase_$1"; then LOG "netdoctor-ovnk-lab: $1 OK"; else status=1; LOG "netdoctor-ovnk-lab: $1 FAILED"; fi
}
if [ "${1:-}" = tests ]; then
	run tests
else
	for p in setup cluster network workloads tests; do
		run "$p"
		[ "$status" -eq 0 ] || break
	done
fi
if [ "$status" -eq 0 ]; then echo "netdoctor-ovnk-lab: FINISHED OK"; else echo "netdoctor-ovnk-lab: FINISHED WITH FAILURE"; fi
echo "$status" >"$STATE/finished"
exit "$status"
