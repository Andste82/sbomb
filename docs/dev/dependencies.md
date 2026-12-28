# Dependencies

Third-party Go modules are permitted (specification section 37). The binding
constraints are that every release binary builds with `CGO_ENABLED=0`, that no
module performs network I/O on the paths used, and that `vendor/` is committed
so a build needs no network at all.

Each direct dependency is listed with what it does and what removing it would
cost.

sbomb itself is under the MIT license. Every module below is under a permissive
license compatible with it, which is why `vendor/` can be committed and
redistributed with the source.

| Module | Purpose | Cost of removing it |
|---|---|---|
| `github.com/google/uuid` | Serial numbers and SPDX document namespaces: UUIDv4 in normal mode, UUIDv5 over the canonical document in reproducible mode (sections 28.9, 28.11.2). | Small. RFC 4122 v4 and v5 are a few dozen lines over `crypto/rand` and `crypto/sha1`. |
| `github.com/santhosh-tekuri/jsonschema/v6` | The first of the two validation layers section 32.5 requires: checking the generated document against the official CycloneDX JSON Schema, against the official SPDX 3.0.1 JSON schema (draft 2020-12), and against the official SPDX 2.3 JSON schema (draft-07). The SPDX schema's one lookahead pattern is matched by a hand-written function, because Go's regular expressions have no lookahead. | Large. Hand-writing a JSON Schema evaluator is exactly the kind of drift risk the second layer exists to avoid. |
| `golang.org/x/text` | Required by the schema validator to render its messages. Not used directly beyond supplying its message printer. | None on its own; it comes with the validator. |

Not used, though section 37 suggests them:

- `github.com/CycloneDX/cyclonedx-go` — the document model is hand-written
  because section 29 requires this implementation to impose its own
  serialization order anyway, and the model is small enough that a second
  representation to convert into would add work rather than remove it. Revisit
  when a second output format arrives.
- `github.com/package-url/packageurl-go` — no purl is emitted yet. It becomes
  worthwhile with the package-manager adapters, where percent-encoding is easy
  to get subtly wrong.

The SPDX writer adds no dependency, for either version. Its documents are
serialized with `encoding/json`, and the SPDX project's own validators run in
CI only, in Python at pinned versions: the SHACL model of 3.0.1
(`check-jsonschema`, `pyshacl`, `rdflib`) and the reference implementation for
2.3 (`check-jsonschema`, `pyspdxtools` from `spdx-tools`), because no Go
implementation of either exists and a Python one cannot ship in a static
executable (deviation D51).

Everything else -- depfile parsing, map parsing, Ninja parsing, DWARF, archive
reading, the path model -- stays on the standard library, and adding a
dependency for any of those requires a recorded deviation.

## Keeping them current

- **Go toolchain.** The `go` line in `go.mod` is the oldest Go that builds
  sbomb, and the dependencies set it. The `toolchain` line is what CI and the
  release build with. It matters for security: every binary carries the
  standard library of the toolchain that linked it. An older local Go, the
  devcontainer's included, downloads that toolchain on first use.
- **Renovate** (`renovate.json`) proposes updates for the Go modules, the
  toolchain, the GitHub Actions, the Python validators, govulncheck and
  actionlint.
  It leaves `testdata/`, `tools/fixtures/` and `.devcontainer/` alone: the
  fixture corpus is generated from the projects and with the versions pinned
  there, so those move only together with a regenerated corpus.
- **govulncheck** (`.github/workflows/govulncheck.yaml`) runs on every pull
  request, on main and once a week, for each operating system sbomb is released
  for. It fails only for a known vulnerability that sbomb's code reaches,
  the standard library included.

## Verifying

```sh
go build -mod=vendor ./...   # must succeed with no network
go mod verify
```

Every released binary carries the same list, derived from itself rather than
from this table: `sbomb self` reads the module record the linker embedded, so
the published SBOM cannot drift from what was actually linked. It is the one
place the module versions are not written down by hand.

The licences are detected, not curated. All three vendored files fill in their
copyright holder or renumber their clause list, so none matches a digest; the
SPDX template matcher recognizes all three (section 22.3 technique 4, deviation
D18) and each component records `sbomb:license:technique` so a reviewer can see
which technique answered.
