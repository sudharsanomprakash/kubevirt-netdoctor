package ebpf

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// SchemaVersion versions the trace file format.
const SchemaVersion = "netdoctor.trace/v1alpha1"

// ErrUnsupported is returned on platforms without eBPF support.
var ErrUnsupported = errors.New("eBPF tracing requires Linux")

// Event types in the trace file.
const (
	TypeDrop           = "drop"
	TypeTCPRetransmit  = "tcp_retransmit"
	TypeTCPResetRecv   = "tcp_reset_received"
	TypeTCPResetSent   = "tcp_reset_sent"
	TypeTCPStateChange = "tcp_state"
)

// Event groups selectable with Options.Events.
const (
	GroupDrops      = "drops"
	GroupTCP        = "tcp"
	GroupInterfaces = "interfaces"
	// GroupSched measures how long the target's threads wait for a CPU
	// (run-queue latency) and which cgroups preempt them. It needs a
	// cgroup filter (Options.Cgroups).
	GroupSched = "sched"
)

// AllGroups lists every event group, in display order.
var AllGroups = []string{GroupDrops, GroupTCP, GroupInterfaces, GroupSched}

// Limits enforced on every trace.
const (
	DefaultDuration  = 30 * time.Second
	MaxDuration      = 10 * time.Minute
	DefaultMaxEvents = 10000
	DefaultRingBytes = 1 << 20
	MinRingBytes     = 1 << 12
	MaxRingBytes     = 1 << 26
	MaxFilterEntries = 256
	MaxCgroupFilters = 1024
)

// Options configure a trace.
type Options struct {
	Duration time.Duration
	// Events selects event groups (GroupDrops, GroupTCP, GroupInterfaces,
	// GroupSched).
	Events []string
	// Interfaces and Addresses form the in-kernel filter. An event is kept
	// when it matches either.
	Interfaces []InterfaceFilter
	Addresses  []netip.Addr
	// Unfiltered traces node-wide; events are then unattributed. It must be
	// requested explicitly and is never the default.
	Unfiltered bool
	// Cgroups selects the tasks GroupSched measures (cgroup v2 IDs).
	Cgroups   []CgroupFilter
	MaxEvents int
	RingBytes int

	// ready, when set, is called once all programs are attached (tests).
	ready func()
	// eventsDefaulted records that Events was filled in by Validate.
	eventsDefaulted bool
}

// CgroupFilter selects a cgroup (v2) by its ID, the inode number of its
// directory under the cgroup2 mount.
type CgroupFilter struct {
	ID   uint64 `json:"id"`
	Path string `json:"path,omitempty"`
}

// InterfaceFilter selects an interface by index in a network namespace.
type InterfaceFilter struct {
	Name    string `json:"name,omitempty"`
	Index   uint32 `json:"index"`
	NetnsID uint32 `json:"netns"`
}

// Validate checks options and applies defaults.
func (o *Options) Validate() error {
	if o.Duration == 0 {
		o.Duration = DefaultDuration
	}
	if o.Duration < 0 || o.Duration > MaxDuration {
		return fmt.Errorf("duration %s is outside (0, %s]", o.Duration, MaxDuration)
	}
	if len(o.Events) == 0 {
		o.Events = append([]string(nil), AllGroups...)
		o.eventsDefaulted = true
	}
	for _, g := range o.Events {
		if g != GroupDrops && g != GroupTCP && g != GroupInterfaces && g != GroupSched {
			return fmt.Errorf("unknown event group %q (use %s, %s, %s or %s)", g, GroupDrops, GroupTCP, GroupInterfaces, GroupSched)
		}
	}
	if o.has(GroupSched) && len(o.Cgroups) == 0 {
		if !o.eventsDefaulted {
			return errors.New("the sched group needs a cgroup filter (use --plan or --cgroup)")
		}
		o.Events = without(o.Events, GroupSched)
	}
	if !o.Unfiltered && len(o.Interfaces) == 0 && len(o.Addresses) == 0 && len(o.Cgroups) == 0 {
		return errors.New("a filter is required: interfaces, addresses and/or cgroups (node-wide tracing needs the explicit unfiltered option)")
	}
	if len(o.Cgroups) > MaxCgroupFilters {
		return fmt.Errorf("at most %d cgroups can be filtered", MaxCgroupFilters)
	}
	if len(o.Interfaces) > MaxFilterEntries || len(o.Addresses) > MaxFilterEntries {
		return fmt.Errorf("at most %d interfaces and %d addresses can be filtered", MaxFilterEntries, MaxFilterEntries)
	}
	if o.MaxEvents == 0 {
		o.MaxEvents = DefaultMaxEvents
	}
	if o.MaxEvents < 0 {
		return errors.New("max events must be positive")
	}
	if o.RingBytes == 0 {
		o.RingBytes = DefaultRingBytes
	}
	if o.RingBytes < MinRingBytes || o.RingBytes > MaxRingBytes || o.RingBytes&(o.RingBytes-1) != 0 {
		return fmt.Errorf("ring buffer size must be a power of two between %d and %d bytes", MinRingBytes, MaxRingBytes)
	}
	return nil
}

// PlanOptions validates the duration and event groups of a trace plan and
// applies defaults. Filters (interfaces, addresses, cgroups) are resolved
// later, on the node, so they are not required here.
func PlanOptions(d time.Duration, events []string) (time.Duration, []string, error) {
	o := Options{Duration: d, Events: events, Unfiltered: true, Cgroups: []CgroupFilter{{}}}
	if err := o.Validate(); err != nil {
		return 0, nil, err
	}
	return o.Duration, o.Events, nil
}

func without(groups []string, drop string) []string {
	var out []string
	for _, g := range groups {
		if g != drop {
			out = append(out, g)
		}
	}
	return out
}

func (o *Options) has(group string) bool {
	for _, g := range o.Events {
		if g == group {
			return true
		}
	}
	return false
}

// Trace is the result of one trace window.
type Trace struct {
	SchemaVersion string `json:"schemaVersion"`
	NodeName      string `json:"nodeName,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
	Kernel        string `json:"kernel,omitempty"`
	StartedAt     string `json:"startedAt"`
	EndedAt       string `json:"endedAt"`
	// Target identifies what the filter was built for, when known (for
	// example the VM from a trace plan).
	Target *Target `json:"target,omitempty"`
	// LauncherNetns is the network namespace ID of the target's pod.
	LauncherNetns uint32            `json:"launcherNetns,omitempty"`
	Filter        Filter            `json:"filter"`
	Programs      []ProgramStatus   `json:"programs"`
	Counters      Counters          `json:"counters"`
	Overhead      Overhead          `json:"overhead"`
	Ifaces        []InterfaceCounts `json:"interfaces"`
	Events        []Event           `json:"events"`
	// Sched holds CPU scheduling measurements for the target's threads
	// (GroupSched); nil when the group was not traced.
	Sched *SchedStats `json:"sched,omitempty"`
	// Limitations explain what this trace could not observe.
	Limitations []string `json:"limitations"`
}

// Target identifies the workload a trace was filtered for.
type Target struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	PodUID    string `json:"podUID,omitempty"`
}

// Filter records the filter actually applied.
type Filter struct {
	Events     []string          `json:"events"`
	Interfaces []InterfaceFilter `json:"interfaces,omitempty"`
	Addresses  []string          `json:"addresses,omitempty"`
	Unfiltered bool              `json:"unfiltered,omitempty"`
	Cgroups    []CgroupFilter    `json:"cgroups,omitempty"`
	MaxEvents  int               `json:"maxEvents"`
	RingBytes  int               `json:"ringBytes"`
}

// ProgramStatus reports one kernel program.
type ProgramStatus struct {
	Name       string `json:"name"`
	Hook       string `json:"hook"`
	Attached   bool   `json:"attached"`
	Error      string `json:"error,omitempty"`
	RunCount   uint64 `json:"runCount"`
	RunTimeNs  uint64 `json:"runTimeNs"`
	StatsValid bool   `json:"statsValid"`
}

// Counters are kernel-side totals of matched events. They are counted
// even when an event could not be delivered.
type Counters struct {
	Drops           uint64 `json:"drops"`
	TCPRetransmits  uint64 `json:"tcpRetransmits"`
	TCPResetsRecv   uint64 `json:"tcpResetsReceived"`
	TCPResetsSent   uint64 `json:"tcpResetsSent"`
	TCPStateChanges uint64 `json:"tcpStateChanges"`
	// LostEvents were matched but the ring buffer was full.
	LostEvents uint64 `json:"lostEvents"`
	// SuppressedEvents were delivered after MaxEvents and not recorded.
	SuppressedEvents uint64 `json:"suppressedEvents"`
}

// Overhead is the measured cost of the instrumentation.
type Overhead struct {
	// Measured is false when the kernel could not report BPF run-time
	// statistics (requires Linux 5.8 and CAP_SYS_ADMIN).
	Measured      bool    `json:"measured"`
	TotalRunNs    uint64  `json:"totalRunTimeNs"`
	TotalRuns     uint64  `json:"totalRuns"`
	AvgNsPerRun   float64 `json:"avgNsPerRun"`
	CPUPercentOne float64 `json:"cpuPercentOfOneCore"`
}

// InterfaceCounts are packets matching the filter, per interface and
// direction, counted at netif_receive_skb (rx) and net_dev_queue (tx).
type InterfaceCounts struct {
	Name      string `json:"name,omitempty"`
	Index     uint32 `json:"index"`
	NetnsID   uint32 `json:"netns"`
	Direction string `json:"direction"`
	Packets   uint64 `json:"packets"`
	Bytes     uint64 `json:"bytes"`
}

// Event is one normalized kernel observation.
type Event struct {
	Time       string   `json:"time"`
	Type       string   `json:"type"`
	Interface  string   `json:"interface,omitempty"`
	IfIndex    uint32   `json:"ifindex,omitempty"`
	NetnsID    uint32   `json:"netns,omitempty"`
	Protocol   string   `json:"protocol,omitempty"`
	Src        string   `json:"src,omitempty"`
	Dst        string   `json:"dst,omitempty"`
	SrcPort    uint16   `json:"srcPort,omitempty"`
	DstPort    uint16   `json:"dstPort,omitempty"`
	Length     uint32   `json:"length,omitempty"`
	DropReason string   `json:"dropReason,omitempty"`
	Location   string   `json:"location,omitempty"`
	OldState   string   `json:"oldState,omitempty"`
	NewState   string   `json:"newState,omitempty"`
	SRTTMicros uint32   `json:"srttMicros,omitempty"`
	PID        uint32   `json:"pid,omitempty"`
	MatchedBy  []string `json:"matchedBy"`
	// Attribution says how strongly the event is tied to the target
	// workload (see package traceplan). Empty when no target was given.
	Attribution string `json:"attribution,omitempty"`
}

// tcpStates are the kernel's TCP state names (include/net/tcp_states.h).
var tcpStates = map[uint8]string{
	1: "ESTABLISHED", 2: "SYN_SENT", 3: "SYN_RECV", 4: "FIN_WAIT1", 5: "FIN_WAIT2",
	6: "TIME_WAIT", 7: "CLOSE", 8: "CLOSE_WAIT", 9: "LAST_ACK", 10: "LISTEN",
	11: "CLOSING", 12: "NEW_SYN_RECV", 13: "BOUND_INACTIVE",
}

// TCPStateName returns the kernel name of a TCP state.
func TCPStateName(s uint8) string {
	if n, ok := tcpStates[s]; ok {
		return n
	}
	return fmt.Sprintf("STATE_%d", s)
}

var protocols = map[uint8]string{1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}

// ProtocolName returns a protocol name, or its number.
func ProtocolName(p uint8) string {
	if p == 0 {
		return ""
	}
	if n, ok := protocols[p]; ok {
		return n
	}
	return fmt.Sprintf("ip-proto-%d", p)
}

// addrFrom converts a 16-byte kernel address (IPv4-mapped for IPv4).
func addrFrom(b [16]uint8, family uint16) string {
	if family != 2 && family != 10 {
		return ""
	}
	a := netip.AddrFrom16(b).Unmap()
	if !a.IsValid() || a.IsUnspecified() {
		return ""
	}
	return a.String()
}

// AddrKey converts an address to the 16-byte filter key.
func AddrKey(a netip.Addr) [16]uint8 {
	if a.Is4() {
		return netip.AddrFrom16(a.As16()).As16()
	}
	return a.As16()
}

// Thread classes for run-queue statistics.
const (
	ClassVCPU  = "vcpu"  // QEMU vCPU threads ("CPU <n>/KVM")
	ClassVhost = "vhost" // vhost-net kernel workers ("vhost-<pid>")
	ClassOther = "other"
)

// classNames is indexed by the kernel's class number.
var classNames = []string{ClassVCPU, ClassVhost, ClassOther}

// SchedStats are CPU scheduling measurements for the traced cgroups.
type SchedStats struct {
	// Classes holds run-queue latency per thread class: the time from a
	// thread becoming runnable (woken, or preempted while runnable) until
	// it runs again.
	Classes []RunqClass `json:"classes"`
	// Preempted and Voluntary count switch-outs of target threads:
	// involuntary (preempted while runnable) and voluntary (blocked).
	Preempted uint64 `json:"preempted"`
	Voluntary uint64 `json:"voluntarySwitches"`
	// Preemptors are the cgroups whose tasks took the CPU from a target
	// thread, most frequent first.
	Preemptors []Preemptor `json:"preemptors"`
}

// RunqClass is the run-queue latency distribution of one thread class.
// Percentiles come from a log2 histogram and are reported as the upper
// bound of the bucket that contains them ("at most").
type RunqClass struct {
	Class      string       `json:"class"`
	Samples    uint64       `json:"samples"`
	AvgMicros  float64      `json:"avgMicros"`
	MaxMicros  float64      `json:"maxMicros"`
	P50LeMicro uint64       `json:"p50LeMicros"`
	P90LeMicro uint64       `json:"p90LeMicros"`
	P99LeMicro uint64       `json:"p99LeMicros"`
	Histogram  []RunqBucket `json:"histogram"`
}

// RunqBucket counts waits shorter than LeMicros (and at least half of it,
// except for the first bucket, which starts at 0).
type RunqBucket struct {
	LeMicros uint64 `json:"leMicros"`
	Count    uint64 `json:"count"`
}

// Preemptor is a cgroup that preempted target threads.
type Preemptor struct {
	CgroupID    uint64 `json:"cgroupID"`
	Path        string `json:"path,omitempty"`
	PodUID      string `json:"podUID,omitempty"`
	TargetClass string `json:"targetClass"`
	Count       uint64 `json:"count"`
	// SameTarget is true when the preempting task belongs to the traced
	// cgroups (for example a vCPU thread preempted by the VM's own vhost
	// worker).
	SameTarget bool `json:"sameTarget"`
}

// bucketBound is the exclusive upper bound, in microseconds, of log2
// bucket b: bucket 0 holds [0,2), bucket b holds [2^b, 2^(b+1)).
func bucketBound(b int) uint64 { return uint64(1) << uint(b+1) }

// runqClass summarizes one class from its histogram and totals.
func runqClass(name string, hist []uint64, count, sumNs, maxNs uint64) RunqClass {
	rc := RunqClass{Class: name, Samples: count, Histogram: []RunqBucket{}}
	var total uint64
	for b, n := range hist {
		total += n
		if n > 0 {
			rc.Histogram = append(rc.Histogram, RunqBucket{LeMicros: bucketBound(b), Count: n})
		}
	}
	if count > 0 {
		rc.AvgMicros = float64(sumNs) / float64(count) / 1000
		rc.MaxMicros = float64(maxNs) / 1000
	}
	pct := func(q float64) uint64 {
		if total == 0 {
			return 0
		}
		need := uint64(q*float64(total) + 0.999999)
		var cum uint64
		for b, n := range hist {
			cum += n
			if cum >= need {
				return bucketBound(b)
			}
		}
		return bucketBound(len(hist) - 1)
	}
	rc.P50LeMicro, rc.P90LeMicro, rc.P99LeMicro = pct(0.50), pct(0.90), pct(0.99)
	return rc
}

var podInPath = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)

// podUIDFromCgroup extracts a kubelet pod UID from a cgroup path.
func podUIDFromCgroup(path string) string {
	m := podInPath.FindStringSubmatch(path)
	if m == nil {
		return ""
	}
	return strings.ReplaceAll(m[1], "_", "-")
}
