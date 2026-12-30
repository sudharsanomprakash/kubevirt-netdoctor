//go:build linux

package ebpf

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// maxCgroupWalk bounds how many cgroup directories a walk visits.
const maxCgroupWalk = 100000

var errWalkLimit = errors.New("cgroup walk limit reached")

// Cgroup2Root returns the mount point of the cgroup v2 hierarchy. Cgroup
// IDs used by the sched group are cgroup v2 IDs: on hosts that only use
// cgroup v1, tasks are not placed in meaningful v2 cgroups.
func Cgroup2Root() (string, error) {
	f, err := os.Open("/proc/self/mounts")
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 3 && fields[2] == "cgroup2" {
			return fields[1], nil
		}
	}
	return "", errors.New("no cgroup v2 hierarchy is mounted (CPU scheduling measurements need cgroup v2)")
}

func cgroupID(path string) (uint64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cannot stat %s", path)
	}
	return st.Ino, nil
}

// subtree returns the cgroup at dir and all its descendants.
func subtree(root, dir string) ([]CgroupFilter, error) {
	var out []CgroupFilter
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil //nolint:nilerr // cgroups can vanish while walking
		}
		if len(out) >= MaxCgroupFilters {
			return errWalkLimit
		}
		id, err := cgroupID(p)
		if err != nil {
			return nil //nolint:nilerr // vanished
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, CgroupFilter{ID: id, Path: "/" + rel})
		return nil
	})
	if errors.Is(err, errWalkLimit) {
		return out, fmt.Errorf("more than %d cgroups under %s", MaxCgroupFilters, dir)
	}
	return out, err
}

// FindPodCgroups returns the cgroup v2 cgroups of the pod with the given
// UID (its pod cgroup and every container cgroup below it). Kubelet names
// pod cgroups "pod<uid>" (cgroupfs) or "...-pod<uid_with_underscores>.slice"
// (systemd).
func FindPodCgroups(podUID string) ([]CgroupFilter, error) {
	root, err := Cgroup2Root()
	if err != nil {
		return nil, err
	}
	if podUID == "" {
		return nil, errors.New("empty pod UID")
	}
	u := strings.ToLower(podUID)
	names := []string{"pod" + u, "pod" + strings.ReplaceAll(u, "-", "_")}
	var podDir string
	seen := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil //nolint:nilerr // keep walking
		}
		if seen++; seen > maxCgroupWalk {
			return errWalkLimit
		}
		base := d.Name()
		for _, n := range names {
			if base == n || strings.HasSuffix(strings.TrimSuffix(base, ".slice"), "-"+n) {
				podDir = p
				return filepath.SkipAll
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, errWalkLimit) {
		return nil, err
	}
	if podDir == "" {
		return nil, fmt.Errorf("no cgroup v2 cgroup for pod %s under %s", podUID, root)
	}
	return subtree(root, podDir)
}

// ResolveCgroup returns the cgroup at path (absolute, or relative to the
// cgroup2 mount) and all its descendants.
func ResolveCgroup(path string) ([]CgroupFilter, error) {
	root, err := Cgroup2Root()
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(path) || !strings.HasPrefix(path, root) {
		path = filepath.Join(root, path)
	}
	if fi, err := os.Stat(path); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("cgroup %s not found", path)
	}
	return subtree(root, path)
}

// cgroupPaths maps cgroup IDs to paths relative to the cgroup2 mount, to
// name preempting cgroups. It is best effort: an empty map on error.
func cgroupPaths() map[uint64]string {
	out := map[uint64]string{}
	root, err := Cgroup2Root()
	if err != nil {
		return out
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil //nolint:nilerr // best effort
		}
		if len(out) >= maxCgroupWalk {
			return errWalkLimit
		}
		if id, err := cgroupID(p); err == nil {
			rel, _ := filepath.Rel(root, p)
			out[id] = "/" + strings.TrimPrefix(rel, ".")
		}
		return nil
	})
	return out
}
