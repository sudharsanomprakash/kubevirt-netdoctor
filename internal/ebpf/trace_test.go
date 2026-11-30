package ebpf

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestOptionsValidate(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.1")
	cases := []struct {
		name string
		opts Options
		err  string
	}{
		{"defaults with address filter", Options{Addresses: []netip.Addr{a}}, ""},
		{"no filter", Options{}, "a filter is required"},
		{"explicit unfiltered", Options{Unfiltered: true}, ""},
		{"too long", Options{Unfiltered: true, Duration: time.Hour}, "outside"},
		{"negative", Options{Unfiltered: true, Duration: -time.Second}, "outside"},
		{"bad group", Options{Unfiltered: true, Events: []string{"dns"}}, "unknown event group"},
		{"ring not power of two", Options{Unfiltered: true, RingBytes: 5000}, "power of two"},
		{"ring too small", Options{Unfiltered: true, RingBytes: 1024}, "power of two"},
		{"negative max events", Options{Unfiltered: true, MaxEvents: -1}, "positive"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.opts.Validate()
			if c.err == "" {
				if err != nil {
					t.Fatal(err)
				}
				if c.opts.Duration != DefaultDuration || c.opts.MaxEvents != DefaultMaxEvents || c.opts.RingBytes != DefaultRingBytes || len(c.opts.Events) != 3 {
					t.Errorf("defaults not applied: %+v", c.opts)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Fatalf("err = %v, want %q", err, c.err)
			}
		})
	}
}

func TestAddressConversion(t *testing.T) {
	v4 := netip.MustParseAddr("10.1.2.3")
	k := AddrKey(v4)
	if got := addrFrom(k, 2); got != "10.1.2.3" {
		t.Errorf("v4 round trip = %q", got)
	}
	v6 := netip.MustParseAddr("2001:db8::1")
	if got := addrFrom(AddrKey(v6), 10); got != "2001:db8::1" {
		t.Errorf("v6 round trip = %q", got)
	}
	if got := addrFrom(k, 0); got != "" {
		t.Errorf("unknown family gave %q", got)
	}
	if got := addrFrom([16]uint8{}, 10); got != "" {
		t.Errorf("unspecified gave %q", got)
	}
}

func TestNames(t *testing.T) {
	if TCPStateName(1) != "ESTABLISHED" || TCPStateName(99) != "STATE_99" {
		t.Error("TCP state names")
	}
	if ProtocolName(17) != "udp" || ProtocolName(0) != "" || ProtocolName(132) != "ip-proto-132" {
		t.Error("protocol names")
	}
}

func TestKallsyms(t *testing.T) {
	in := `ffffffff81000000 T _stext
ffffffff81200000 t udp_queue_rcv_one_skb
ffffffff81200400 T __udp4_lib_rcv
0000000000000000 T hidden
ffffffff81300000 D some_data
`
	k, err := parseKallsyms(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if got := k.resolve(0xffffffff81200510); got != "__udp4_lib_rcv+0x110" {
		t.Errorf("resolve = %q", got)
	}
	if got := k.resolve(0x10); got != "0x10" {
		t.Errorf("below first symbol = %q", got)
	}
	if _, err := parseKallsyms(strings.NewReader("0000000000000000 T x\n")); err == nil {
		t.Error("all-zero addresses (kptr_restrict) must be an error")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestRunqClassPercentiles(t *testing.T) {
	hist := make([]uint64, 32)
	hist[0] = 50 // [0,2) us
	hist[6] = 40 // [64,128) us
	hist[12] = 9 // [4096,8192) us
	hist[13] = 1 // [8192,16384) us
	rc := runqClass(ClassVCPU, hist, 100, 100*500_000, 9_000_000)
	if rc.P50LeMicro != 2 || rc.P90LeMicro != 128 || rc.P99LeMicro != 8192 {
		t.Errorf("percentiles p50=%d p90=%d p99=%d", rc.P50LeMicro, rc.P90LeMicro, rc.P99LeMicro)
	}
	if rc.AvgMicros != 500 || rc.MaxMicros != 9000 || len(rc.Histogram) != 4 || rc.Histogram[2].LeMicros != 8192 {
		t.Errorf("summary %+v", rc)
	}
	empty := runqClass(ClassVhost, make([]uint64, 32), 0, 0, 0)
	if empty.P99LeMicro != 0 || len(empty.Histogram) != 0 {
		t.Errorf("empty %+v", empty)
	}
}

func TestPodUIDFromCgroup(t *testing.T) {
	cases := map[string]string{
		"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1a6d1f0e_0000_4000_8000_000000000003.slice/cri-containerd-abc.scope": "1a6d1f0e-0000-4000-8000-000000000003",
		"/kubepods/besteffort/pod1a6d1f0e-0000-4000-8000-000000000003/abc":                                                                   "1a6d1f0e-0000-4000-8000-000000000003",
		"/system.slice/sshd.service": "",
		"/":                          "",
	}
	for in, want := range cases {
		if got := podUIDFromCgroup(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
