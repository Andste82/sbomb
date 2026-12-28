# CI

The composite action at `.github/actions/sbomb/action.yaml` downloads a pinned
release, verifies its SHA-256 checksum, and invokes the same CLI used locally.
It does not implement discovery itself.

`<sbomb-version>` is a release tag, as written on the
[releases page](https://github.com/Andste82/sbomb/releases) — `v` and all.
The documentation names no particular one on purpose: a version written out
here is a version that goes stale the next time one is cut.

```yaml
- uses: Andste82/sbomb/.github/actions/sbomb@<sbomb-version>
  with:
    version: <sbomb-version>
    build-dir: build
    config: sbomb.json
    policy: cra
    output: artifacts/sbomb.cdx.json
```

| Input | Default | Meaning |
|---|---|---|
| `version` | a placeholder | Release tag to download. Always set it |
| `build-dir` | the workspace | The CMake build directory |
| `source-dir` | — | The source tree, where it is now. Needed when the build directory was restored somewhere else than it was built — building in one job and describing the result in another (§7.9) |
| `config` | `sbomb.json` in the working directory, if present | Configuration file |
| `policy` | `default` | Policy profile |
| `format` | the configuration's, else `cyclonedx-json` | `cyclonedx-json` or `spdx-json` |
| `spec-version` | the format's default | `1.6` or `1.7` for CycloneDX, `3.0.1` or `2.3` for SPDX |
| `output` | `sbomb.cdx.json`, or `sbomb.spdx.json` for SPDX | Where the document goes. Empty names it after the format the run resolved, the configuration's included |
| `foss` | `false` | Also write the four attribution outputs of [foss.md](foss.md) and upload the directory |
| `foss-out` | `sbomb-foss` | Where those four files go |
| `reproducible` | `false` | Write the same bytes on every run. CycloneDX omits the timestamp; SPDX states `SOURCE_DATE_EPOCH`, which the workflow must then set, for example to the commit time from `git log -1 --format=%ct`, or the run is refused |
| `path-flavor` | the host's | Pin to `posix` when comparing across platforms |
| `artifact-suffix` | — | Appended to the uploaded artifact's name. A matrix that varies anything but the platform needs it: two legs uploading under one name make the second a 409 that is swallowed, and one leg's attribution disappears |
| `token` | `${{ github.token }}` | Needed while the repository is private; pass `""` to download anonymously |
| `repository` | the repository the action is loaded from | Where the release lives; set it only to download from a fork or mirror |

Build evidence must exist before the action runs, so call it after the project
build.

While this repository is private its release assets are not downloadable
without credentials, and an unauthenticated request answers 404 rather than
403 -- which reads like a missing tag. The action therefore takes a `token`,
defaulting to `${{ github.token }}`, and downloads with `gh` when it has one.
Pass `token: ""` to download anonymously, which is what a consumer of a public
release wants.

`foss: true` adds two steps: `sbomb foss`, and an upload of the output
directory as the build artifact `sbomb-foss-<os>-<arch>`. Both carry
`continue-on-error`, because attribution is informational -- `sbomb foss`
evaluates no policy gate and no exit code of it depends on licence content, and
a crash in the notices renderer must not turn a build that produced a valid
SBOM red. It reads the same `config` and `policy` as the document.

```yaml
- uses: Andste82/sbomb/.github/actions/sbomb@<sbomb-version>
  with:
    version: <sbomb-version>
    build-dir: build
    policy: cra
    foss: true
```

**Without `source-dir` a restored build resolves no licence.** The attribution
document is still written, and still exits 0, and every entry in it says the
text could not be established — because the sources are not where the build
recorded them. That is the ordinary CI split, and it is what the input is for.

**A restored build hashes no toolchain file.** The compiler's startup objects
and runtime libraries the build linked are named by absolute paths of the build
machine; the runner that generates the SBOM has its own files there, or none.
sbomb leaves them unread, reports `HOST_FILES_NOT_READ` once, and still exits
0 for it. Run the action in the job, or the image, that built to have them
hashed.

`path-flavor` is empty by default, which means the host's. Pin it to `posix`
when a document produced on a Windows runner has to be byte-identical to one
produced on Linux: the flavors differ in case sensitivity, so the same evidence
otherwise yields two different documents by design (section 7.3).

## Workflows

A job never repeats the name of its workflow, and says what it checks rather
than which command it runs.

Every workflow follows the same rules. CI runs for every
pull request and for `main` once it has moved, not for
every push to every branch, which used to start the same jobs twice for a pull
request. A newer push to a pull request cancels the run it supersedes; every
other run has a group of its own, so each commit on `main` gets its
verdict. A release that has started is never cancelled. Every job states a time
limit, a few times what it takes, so that a hang fails the job instead of
holding a runner for hours. Each action is pinned to one major version, the
same in every workflow.

`ci.yaml` only says when CI runs. What it checks is in three files, one per
question, so a check in a pull request reads *CI / SBOM / Valid SPDX*. A new
job goes into the file whose question it answers.

### CI / Code

`ci-code.yaml`: does sbomb build, pass its tests and stay fast?

| Job | Checks and purpose |
|---|---|
| Build and test | Builds without network, compares `vendor/` with the modules `go.mod` names, vets, tests and formats; proves ordinary source changes remain buildable and clean. |
| Tests on Windows | Runs the whole test suite on a Windows host; sbomb reads evidence written on one platform while it runs on another, and a path rule that holds on Linux can fail there. A test that cannot mean anything on Windows skips and says why. |
| Tests on macOS | The same on macOS, for which two binaries are released. Runs on `main` and for a release, not on pull requests: GitHub has few Macs, and waiting for one would hold up every pull request. |
| Workflows are valid | Runs `actionlint` over the workflow files; catches a mistake in `release.yaml` before the release that would run it. |
| Race conditions | Runs with cgo and the race detector; checks concurrent evidence collection for data races. |
| Speed and memory | Measures the 10,000-translation-unit case against its time and memory limits; catches scalability regressions. The same case is measured as SPDX 3.0.1 and as SPDX 2.3 too, and blocks as well. |
| Docs match the code | Checks generated catalogues and loads documented configs; prevents docs from describing unsupported behavior. |

### CI / SBOM

`ci-sbom.yaml`: is what sbomb writes correct, valid and the same everywhere?

| Job | Checks and purpose |
|---|---|
| Test data is intact | Checks complete, portable fixtures and verifies tests leave them unchanged; protects committed golden inputs. |
| Test data from MSVC | Regenerates MSVC/Ninja fixtures on Windows and parses them; proves native evidence coverage still works. |
| Real CMake build | Runs the real CMake integration with a toolchain; catches wiring errors package tests cannot exercise. |
| License notices | Compares the fixture's four attribution outputs against their goldens and runs the action's attribution command; the notices format has no schema, so nothing else would notice a drift. |
| Valid SPDX | Holds every SPDX golden document to the SPDX project's own validators: for 3.0.1 an independent JSON schema validator and the SHACL model, for 2.3 the same JSON schema validator against the 2.3 schema and the SPDX reference implementation (`pyspdxtools`), with every Python package pinned, the validation engines they depend on included (`scripts/spdx-conformance-requirements.txt`); known-bad probes must fail, each with one defect a named validator must refuse, so that no validator could pass by accepting everything. sbomb checks its documents itself, but those rules are a paraphrase of the model, and this catches a paraphrase wrong in the same way as the writer. |
| Repeatable on Linux, Linux ARM, Windows | Repeats the same build on Linux and Windows targets, as CycloneDX 1.6 and 1.7 and as SPDX 2.3 and 3.0.1 with a pinned `SOURCE_DATE_EPOCH`, and a Windows-flavor unity build six times in each of CycloneDX 1.6, SPDX 2.3 and SPDX 3.0.1; detects timestamps or ordering that change output. Keeps the documents it hashed, so a disagreement can be diffed. |
| Same on every platform | Compares hashes across platforms; proves equivalent evidence produces equivalent SBOM bytes. |

### CI / Installation

`ci-install.yaml`: does every documented way to get sbomb work?

| Job | Checks and purpose |
|---|---|
| Install script on Linux, macOS | Runs `install.sh` against the real published release on Linux and macOS, the way a new user does. |
| Install script on Windows | The same for `install.ps1` on Windows. |
| Download through CMake | Pulls the CMake bundle built from this tree through FetchContent and lets it fetch the published binary; checks that path before a release carries it. |

### The other workflows

| Workflow | File | Runs on | Job | Checks and purpose |
|---|---|---|---|---|
| Vulnerabilities | `govulncheck.yaml` | `main`, pull request, weekly | Scan | Looks for known vulnerabilities the code reaches, the Go standard library included, once per released operating system; weekly too, because they are published without a commit here. |
| Fuzzing | `fuzzing.yaml` | weekly; pull request, when it touches the fuzzing itself | Parsers survive bad input | Runs `scripts/fuzz-all.sh`, which feeds random and damaged input to every parser for a minute each; keeps an input that failed, to be committed as a regression test. |
| SPDX license list | `spdx-drift.yaml` | weekly; pull request, when it touches the license table | Up to date | Runs `spdxgen --check` against the latest SPDX license list release; the weekly run opens an issue when the embedded table is behind, or updates the open one, so known licenses do not become `NOASSERTION` unnoticed. |
| Website | `pages.yaml` | `main`, when the install scripts or `docs/site` change | Publish | Checks both install scripts parse, then publishes them with the configuration schema to GitHub Pages; keeps the install URL stable and the served copy equal to the tree. |
| Release | `release.yaml` | `v*` tag | CI | Runs all of CI for the tagged commit; nothing is published unless it is green. |
| | | | Publish | Rebuilds five targets, validates versions, checksums and self-SBOMs, then publishes; protects the release artifact set. |
| | | | Try it out | Calls the workflow below with the new release. |
| Try a release | `smoke-test.yaml` | called by Release | Run on Linux, Windows | Downloads and runs the published binaries on Linux and Windows; catches packaging or upload errors source CI cannot see. |
| | | | Same on both platforms | Compares the published platform SBOMs; confirms the release behaves consistently outside the build runner. |

Release calls Try a release once the release exists rather than letting a tag
or a `release: published` event start it. A tag push raced the workflow that
creates the release the smoke test downloads; `release: published` never fired
at all, because GitHub does not start workflows from events created with the
default `GITHUB_TOKEN`.

Cutting a release is written down in `.claude/skills/release`.

Release is the only workflow that can write to the repository's contents; Website can
deploy the site and nothing else, SPDX license list can write issues, and the others
are read-only. SPDX license list is not part of CI, because the SPDX list changes
upstream and says nothing about the pull request at hand.

A release carries five executables -- linux/amd64, linux/arm64, windows/amd64,
darwin/amd64 and darwin/arm64 -- a CycloneDX SBOM beside each one, and the
checksums covering all of it. The macOS builds are cross-compiled and neither
signed nor notarized, so a browser download arrives quarantined; `xattr -d
com.apple.quarantine` clears it, and a `curl` download is unaffected.

Verify a download before running it:

```
sha256sum --check --ignore-missing SHA256SUMS
```
