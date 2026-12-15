# Using netdoctor as a Go library

The diagnostic engine lives under `pkg/` so other Go modules can import it:

```go
import (
    "github.com/sudharsanomprakash/kubevirt-netdoctor/pkg/diagnose"
    "github.com/sudharsanomprakash/kubevirt-netdoctor/pkg/ebpf"
    "github.com/sudharsanomprakash/kubevirt-netdoctor/pkg/topology"
)
```

| Package | Purpose |
| --- | --- |
| `pkg/kube`, `pkg/kubevirt`, `pkg/multus` | Read-only Kubernetes, KubeVirt and Multus discovery |
| `pkg/inspect`, `pkg/topology`, `pkg/graph` | Per-VM network correlation and the provenance graph |
| `pkg/host`, `pkg/hostpath`, `pkg/route` | Host snapshot model, collector and correlation; route analysis |
| `pkg/expect` | User expectations files |
| `pkg/diagnose` | Findings engine and rules |
| `pkg/ebpf`, `pkg/traceplan` | CO-RE kernel tracer and trace plans with VM attribution |
| `pkg/capability`, `pkg/bundle`, `pkg/output` | Capability discovery, report bundles, text/JSON/DOT/Mermaid output |

The CLI (`internal/cli`), version stamping, test helpers and architecture tests stay
under `internal/`.

## Stability

While the module is at v0, exported APIs in `pkg/` may change between minor releases.
Breaking changes are listed in the [changelog](../CHANGELOG.md). The read-only rule in
[architecture-agents.md](architecture-agents.md) applies to every engine package in
`pkg/` and is enforced by `internal/archtest`.
