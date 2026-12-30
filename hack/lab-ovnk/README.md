# OVN-Kubernetes lab

A disposable lab that validates netdoctor's OVN-Kubernetes support against a real
OVN-Kubernetes data path. Do not run it against a cluster you care about: the tests
change OVS configuration on the lab nodes (and revert it).

## What it builds

- A GCE VM (Ubuntu 24.04, n2-standard-8, nested virtualization), shared with the
  [OVS/Linux bridge lab](../lab/README.md) tooling.
- A kind cluster built by OVN-Kubernetes' own `contrib/kind.sh`: OVN-Kubernetes
  (prebuilt `ovn-kube-ubuntu:master` image), Multus, KubeVirt, one control-plane node
  and two workers.
- A second docker network attached to every node. Its interface is the uplink of a new
  OVS bridge `br-tenant`, mapped as physical network `physnet-tenant` in
  `ovn-bridge-mappings`.
- Namespace `lab-ovnk`:
  - NAD `tenant-vlan120`: localnet, `physicalNetworkName: physnet-tenant`, `vlanID: 120`.
  - NAD `east-l2`: layer2.
  - VM `vm-ovnk` on the pod network plus both NADs.
  - Pods `app-a` and `app-b` on the localnet network, on different nodes, as a
    connectivity sanity check.

## Run it

From Cloud Shell:

```sh
git clone https://github.com/sudharsanomprakash/kubevirt-netdoctor
cd kubevirt-netdoctor
export LAB_NAME=netdoctor-ovnk LAB_SCRIPT=hack/lab-ovnk/run-all.sh
hack/lab/create-vm.sh auto        # builds and tests unattended (about 30-40 minutes)
hack/lab/create-vm.sh results     # progress, or the summary when finished
hack/lab/create-vm.sh stop        # stop billing when done (delete removes everything)
```

Set `LAB_BRANCH=<branch>` to test a branch other than `main`.

## Tests

`host collect` runs inside the VM's kind node (OVN-Kubernetes installs the OVS client
tools there). Each fault is injected on that node, checked, and reverted:

| # | Fault | Expected |
| --- | --- | --- |
| 1 | none (baseline) | No Error findings; localnet path mapped, bridge found, br-int and patch ports found; layer2 br-int port found |
| 2 | none | `app-a` pings `app-b` over VLAN 120 (the lab network works) |
| 3 | `physnet-tenant` removed from `ovn-bridge-mappings` | `OVNK_BRIDGE_MAPPING_MISSING` |
| 4 | mapping points at a bridge that does not exist | `HOST_INTERFACE_MISSING` |
| 5 | uplink port trunks only VLANs 100 and 110 | `VLAN_MISMATCH` |
| 6 | uplink MTU 1400 (NAD MTU 1500) | `MTU_MISMATCH` |
| 7 | snapshot without the `ovs-system` source (older netdoctor) | `TOPOLOGY_INCOMPLETE`, no false mapping finding |
| 8 | none | topology shows `br-int` patched to `br-tenant` |
| 9 | none (after all reverts) | same as 1 |

Results are in `/var/lib/netdoctor-lab/results/` on the VM. Re-run only the tests with
`sudo hack/lab-ovnk/run-all.sh tests` from `/opt/kubevirt-netdoctor`.
