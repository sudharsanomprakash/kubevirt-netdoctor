//go:build linux

package ebpf

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// startInCgroup starts a CPU-burning shell loop pinned to CPU 0 inside a new
// cgroup v2 group. When comm is set, the shell renames its own thread first
// (QEMU names vCPU threads "CPU <n>/KVM").
func startInCgroup(t *testing.T, root, name, comm string) (dir string) {
	t.Helper()
	dir = filepath.Join(root, fmt.Sprintf("netdoctor-test-%s-%d", name, os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Skipf("cannot create a cgroup v2 group: %v", err)
	}
	script := "while :; do :; done"
	if comm != "" {
		script = fmt.Sprintf("printf %%s %q > /proc/$$/comm; %s", comm, script)
	}
	// The shell moves itself into the cgroup before it starts burning CPU.
	cmd := exec.Command("taskset", "-c", "0", "bash", "-c",
		fmt.Sprintf("echo $$ > %s/cgroup.procs && %s", dir, script))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = os.Remove(dir)
	})
	// Wait until the process is in the cgroup.
	for i := 0; i < 100; i++ {
		b, _ := os.ReadFile(filepath.Join(dir, "cgroup.procs"))
		if strings.TrimSpace(string(b)) == strconv.Itoa(cmd.Process.Pid) {
			return dir
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("process did not join %s", dir)
	return ""
}

func TestTraceSchedNoisyNeighbor(t *testing.T) {
	if os.Getenv("NETDOCTOR_BPF_TESTS") == "0" || os.Geteuid() != 0 {
		t.Skip("needs root (set NETDOCTOR_BPF_TESTS=0 to skip)")
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		t.Skip("kernel BTF not available")
	}
	if _, err := exec.LookPath("taskset"); err != nil {
		t.Skip("taskset not available")
	}
	root, err := Cgroup2Root()
	if err != nil {
		t.Skip(err)
	}
	victim := startInCgroup(t, root, "victim", "CPU 0/KVM")
	noisy := startInCgroup(t, root, "noisy", "")

	filters, err := ResolveCgroup(victim)
	if err != nil || len(filters) != 1 {
		t.Fatalf("resolve victim cgroup: %v %+v", err, filters)
	}
	noisyID, err := cgroupID(noisy)
	if err != nil {
		t.Fatal(err)
	}

	tr, err := Run(context.Background(), Options{
		Duration: 2 * time.Second,
		Events:   []string{GroupSched},
		Cgroups:  filters,
	}, Meta{NodeName: "test"})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if tr.Sched == nil {
		t.Fatalf("no sched stats; programs=%+v limitations=%v", tr.Programs, tr.Limitations)
	}
	var vcpu *RunqClass
	for i := range tr.Sched.Classes {
		if tr.Sched.Classes[i].Class == ClassVCPU {
			vcpu = &tr.Sched.Classes[i]
		}
	}
	if vcpu == nil || vcpu.Samples == 0 {
		t.Fatalf("no vCPU run-queue samples: %+v", tr.Sched)
	}
	// Two CPU hogs share one CPU: each waits roughly a scheduler slice.
	if vcpu.P50LeMicro < 64 {
		t.Errorf("median run-queue latency %d us is implausibly low for two hogs on one CPU", vcpu.P50LeMicro)
	}
	if tr.Sched.Preempted == 0 {
		t.Error("victim was never preempted")
	}
	var found *Preemptor
	for i := range tr.Sched.Preemptors {
		if tr.Sched.Preemptors[i].CgroupID == noisyID {
			found = &tr.Sched.Preemptors[i]
		}
	}
	if found == nil || found.SameTarget || found.TargetClass != ClassVCPU || !strings.Contains(found.Path, "netdoctor-test-noisy") {
		t.Fatalf("noisy cgroup %d not reported as a vCPU preemptor: %+v", noisyID, tr.Sched.Preemptors)
	}
	t.Logf("vcpu: samples=%d avg=%.0fus p50<=%dus p99<=%dus max=%.0fus; preempted=%d; top preemptor %s x%d; overhead %.4f%% of a core",
		vcpu.Samples, vcpu.AvgMicros, vcpu.P50LeMicro, vcpu.P99LeMicro, vcpu.MaxMicros,
		tr.Sched.Preempted, found.Path, found.Count, tr.Overhead.CPUPercentOne)
}

func TestTraceSchedRequiresCgroups(t *testing.T) {
	o := Options{Events: []string{GroupSched}, Addresses: nil, Unfiltered: false}
	if err := o.Validate(); err == nil || !strings.Contains(err.Error(), "cgroup") {
		t.Errorf("explicit sched without cgroups: %v", err)
	}
	d := Options{Interfaces: []InterfaceFilter{{Index: 1, NetnsID: 1}}}
	if err := d.Validate(); err != nil || d.has(GroupSched) {
		t.Errorf("defaulted events without cgroups must drop sched: %v %v", err, d.Events)
	}
}
