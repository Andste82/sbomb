# Changelog

## Unreleased

### Projects behind a symbolic link are read

A project reached through a symbolic link lost the hashes of its files and most
of its licences, and the run did not say so. On macOS that includes everything
below `/tmp` and `/var`. sbomb took each file for a link out of the project;
now it follows links within the project, the build directory and the other
known locations, as section 7.6 of the specification asks.

A link that leads out of all of them is still not read, and the run now reports
it as `MISSING_FILE_HASH`. A policy with `failOnMissingHash` can therefore fail
where it passed before.

## 0.20.0

### Built with a supported Go, and macOS 13 is the oldest macOS

Releases were built with Go 1.22, which no longer gets security fixes. A binary
built with it reaches five known vulnerabilities in Go's standard library
(GO-2026-6218, GO-2026-6088, GO-2026-4601, GO-2025-4010 and GO-2025-3956).
This release is built with Go 1.27.5, in which `govulncheck` finds none that
sbomb reaches, and CI now checks that on every change and every week.

Go 1.27 needs macOS 13 Ventura or later and, on Linux, kernel 3.2 or later, and
so do these binaries. Building sbomb from source needs Go 1.26.

### SPDX 2.3

`--format spdx-json --spec-version 2.3` (or `output.specVersion: "2.3"`)
writes SPDX 2.3, for tools that read nothing newer. It is a second version of
the SPDX writer, rendered from the same description of the run as SPDX 3.0.1,
with the same identities, and checked before it is written against the schema
released with SPDX 2.3, the rules of its specification and the invariants of
sbomb's own output. `validate` reads 2.3 documents written by any tool, and
`schema --format spdx-json --spec-version 2.3` prints the schema. `explain`
reads a 2.3 document and accepts its `SPDXRef-` identifiers. The defaults do
not change: CycloneDX 1.6 overall, and 3.0.1 when SPDX is asked for.

2.3 cannot say everything 3.0.1 says, and sbomb says it another way rather
than drop it (D57). Properties are `name=value` lines of an annotation of
their element; CVE exclusions of a bundled SBOM are annotations, as 2.3 has no
VEX; several licences of one package are one expression joined with `AND`;
every licence reference is defined in the document, with the retained text
where there is one and the observed name otherwise. SPDX 2.3 requires a SHA-1
of every file, so a 2.3 run computes one beside the SHA-256 from the same
read; the FOSS review record and the inventory dump leave it out and stay the
same whatever the format, and a CycloneDX or 3.0.1 run is unchanged. A file that has no SHA-1 because it could not be
read is stated as a package that stands for it, with a comment saying why,
rather than dropped.

### An unmapped prebuilt library fails the run

`prebuiltLibrariesRequireMapping` was read and resolved but decided nothing:
`PREBUILT_LIBRARY_UNMAPPED` never failed a run. As the specification says, it
now fails `default`, `cra` and `strict` with exit 3 and still passes under
`lenient`. The finding stays a warning.

The finding was also raised for every prebuilt library from outside the build
directory, including the ones a `components[]` entry or a package manager
already claimed. It is now raised only for a library no component claims --
one that would otherwise be folded into the project or land in an unknown
component. A library a `components[]` entry, a package manager, package
metadata beside it, or a package, SDK or external anchor accounts for is not
reported. Neither is a library the build produced itself, wherever it lies:
one the CMake File API names as the artifact of a static library target, one
`build.ninja`, an MSBuild project or a Makefiles archiving rule names as
archived from objects, or one whose extracted members trace back to objects of
this build. In an in-source build, where the build directory is the project
root, an archive under the project root counts as built only on that evidence
when the CMake File API reply has a codemodel: a prebuilt library checked in
beside the sources is reported, and so is an archive an `ExternalProject`, a
custom command or another step outside a static library target writes there
-- give it a `components[]` entry, or build out of source. Without a codemodel
nothing lists the archives the build writes, and every archive under the
project root counts as built there, as one in a separate build directory
always did.

A run that passed before can now fail; add a `components[]` entry for the
library, or set `prebuiltLibrariesRequireMapping: false`
(`--prebuilt-libraries-require-mapping=false`) or use `lenient` to keep the old
behaviour.

### `sbomb.json` in the working directory is read without `--config`

`generate`, `evidence` and `foss` read a configuration only when `--config`
named one, although the specification always gave `sbomb.json` as the default.
Without the flag they now read `sbomb.json` from the working directory when it
is there, and `generate -v` and `foss -v` say so. A run in a directory that
holds a stray `sbomb.json` therefore applies it, and stops if it is invalid;
an empty `--config=` runs without it. `--config` still names the one file
read. The CMake module passes the project's file explicitly as before, and
when it has none to pass it now passes `--config=`, so a `sbomb.json` it did
not choose -- with `SBOMB_DEFAULT_CONFIG` pointing elsewhere -- is not read
behind its back.

### `main-sbom` is refused, and the schema no longer requires `project`

`includeToolchainRuntime` and `systemLibraries` accepted `main-sbom`, in the
configuration file and from `--include-toolchain-runtime` and
`--system-libraries`, although the value was never built: it did exactly what
`separate-component` does, and toolchain and system files stayed under the
`build-environment` component rather than in the main SBOM. `sbomb schema
--config` never listed it. It is now a usage error (exit 1) that lists the
allowed values; use `separate-component`, which is what such a run produced
anyway (D56).

The schema printed by `sbomb schema --config` required a top-level `project`
key that sbomb never asked for: a configuration without one loads and runs,
with the project root taken from the configuration's directory or
`--source-dir` and the name from the build system. An editor validating
against the schema no longer flags such a file.

### An unknown policy profile is refused

A profile name sbomb does not know, from `--policy` or from `policy.profile`
in the configuration file, ran silently under the default gates, so a typo
such as `strcit` gave an ordinary verdict that looked like a strict one. It is
now a usage error (exit 1) that lists the profiles `default`, `lenient`, `cra`
and `strict`, as an unknown `--profile-overlay` already was. Names are still
matched regardless of case. This applies to `generate`, `foss` and `self`.

### The GitHub Action downloads sbomb from its own repository

The action's `repository` input defaulted to the repository whose workflow
ran it, so a project using the action from outside looked for sbomb in its own
releases and got a 404 unless it set `repository: Andste82/sbomb`. It now
downloads from the repository the action was loaded from by default, and the
download step logs the repository and tag it resolved. `repository` is needed
only to download from a fork or a mirror.

### A relocated run no longer hashes this host's toolchain

Where the build ran on another machine -- a CI job that only generates the
SBOM, a restored build directory, the fixture corpus -- sbomb read the
toolchain files the evidence names by absolute path, such as
`/usr/lib/gcc/.../crtbeginS.o`, from the machine it ran on. Their hashes went
into the document as the build's, although they were this host's files, and
the same build directory gave other hashes on another host and none on
Windows. Such a run now leaves these files unread, without a hash, and says so
once with `HOST_FILES_NOT_READ`. A run on the machine that built reads them as
before and notes it with `HOST_FILES_READ` (info). Package caches are read as
before.

### SPDX output within the performance budget

Writing an SPDX document of a large build took twice the time and two to
three times the memory section 31 allows. It now fits: 10 000 files take about
a third less time and 60 % less memory than before, 50 000 files take 1.3 GiB
instead of 3.6 GiB. Every document is still checked against the schema and
both tiers of rules before it is written, and the output is unchanged byte for
byte. CycloneDX runs use less memory as well. The SPDX row of the CI
performance job now blocks.

### `validate` accepts conformant CycloneDX from other tools

`sbomb validate` held every CycloneDX document to how sbomb writes, not only
to the specification, and so refused documents other tools commonly write. It
now asks only whether the document is correct CycloneDX 1.6 or 1.7:

- `metadata` and `metadata.tools` are optional, and `metadata.tools` is read in
  the object form `{components, services}` the schema prefers.
- A component needs no dependencies entry of its own.
- Properties outside sbomb's namespace are not judged.
- Nested components and services count as the bom-refs they declare, so a
  dependency may name them.

A document sbomb writes is still held to all of this before it is written.

### An image nothing delivers is a finding, not an internal error

A build whose manifest describes an image stopped with exit 70 and
`INTERNAL_INVARIANT_VIOLATION` when the configuration did not name that image
as a deliverable. The run now finishes, leaves the image's inputs out, and
reports `PACKAGING_OUTPUT_NOT_DELIVERED` with the image and how to declare it.

### The same build directory gives the same document on Windows as on Linux

sbomb running on a Windows host read the same evidence differently from
sbomb running on Linux, in several places, and published other documents:

- A path the evidence names was cleaned by the host's rules. On Windows
  `/usr/bin/cc` became `\usr\bin\cc`, a compilation database's
  `/build/main.c` became `\build\main.c`, and a POSIX compiler's search path
  did not split at all. A path absolute in the host's own spelling still keeps
  it; one in a foreign spelling is now read the same way everywhere.
- The build directory was compared in a spelling no Windows path has, so every
  object a Makefiles build names relative to it became an unanchored file.
- A file below a short-named directory such as `C:\Users\RUNNER~1` counted as a
  link out of its anchor and was refused a hash.
- Evidence read under the Windows flavor is case-insensitive, and MSBuild
  writes its tracking logs in capitals. Windows opened `DEBUG\CRYPTO.LIB` and
  read the archive's index; Linux did not find it. On a host that tells case
  apart the file is now found in its spelling on disk, so `msvc-vs17-p02`
  gains `archiveMembersUsed: 1/2`, and both hosts now write it byte for byte
  alike.
- `--source-dir .` lost its source root under the Windows flavor, and the
  review report named its configuration in the host's spelling.
- A UNC path such as `\\server\share\a.obj` in MSVC evidence was taken for
  a relative path on a non-Windows host and joined under the build directory.

The test suite now runs on Windows in CI as well (`windows-tests`).

### A project library linked by bare name is the project's

link.exe's map names a library by bare name whether it came from the build or
from the LIB search path. A library the build produced in a subdirectory and
handed over with `/LIBPATH` -- or spelled in another case -- was taken for a
system library, became an unanchored component, and its members lost the
objects they came from. The build graph now says which archives the build
produced, and such a name is that archive. `msvc-vs17-p02` loses its
`abs:crypto.lib` file and the unknown component built for it.

### Two runs read the same files

One file is often named several ways, and where its bytes are read is chosen
by what each spelling is. A reader that opened it before the readable spelling
arrived kept what it found, and the order spellings arrive in depended on how
Go ranged over a map. Every path the compile-side evidence names is now settled
before anything reads. No document changes.

### Every Windows build reads its files from the same place on every run

A file the evidence names in several spellings -- a Ninja graph's escaped
absolute path, a path relative to the build directory, the compilation
database's own -- was read from whichever spelling arrived first, and that order
was not fixed. Under `--path-flavor windows` on Linux one spelling cannot be
read, so the same build was hashed on one run and reported missing on the next
(`msvc-ninja/p06-unity`), and the reproducible serial number changed with it.
The location is now chosen by what it is: readable over refused, existing over
missing, then byte order. No golden changes.

### A relative Windows path is relative to the build directory

Under `--path-flavor windows` a relative path such as `imgapp.exe` or
`CMakeFiles\app.dir\main.c.obj` was turned into a rooted one while it was
normalized, so it was never resolved in the build directory and every such
file landed under the `abs` anchor. An MSVC build therefore listed each object
and archive twice, once under `build:` and once as an unknown component, a
header reached by `..\` came out as `abs:../...`, and an MSVC assembly whose
image the packaging manifest names by its full path stopped with
INTERNAL_INVARIANT_VIOLATION, because the configured deliverable and the
manifest's output were two different files. A relative path now resolves in
the build directory, as it always did under POSIX.

The one name that must not is a library `link.exe` found on its search path.
Its map names the C runtime archive and the imported DLLs by bare name exactly
as it names a library from the build directory; a bare name that is not a file
in the build directory came from a `LIB` directory, and it stays unanchored
instead of being reported as the project's own build output. The MSVC goldens
lose their duplicate entries and nothing else.

### SPDX 3.0.1 can be written

`--format spdx-json`, or `"output": {"format": "spdx-json"}`, writes the SBOM as
SPDX 3.0.1 JSON-LD instead of CycloneDX. BSI TR-03183-2 v2.1.0 maps its
required fields onto exactly two formats, CycloneDX 1.6 and SPDX 3.0.1, so a
recipient who asks for SPDX can now be given the version the TR names.
CycloneDX 1.6 stays the default.

The SPDX document is the same run described in the other format, and it says
everything the CycloneDX document says: packages and files under the same
identities as the bom-refs, typed relationships for each linkage form
(`hasStaticLink`, `hasDynamicLink`, `usesTool`, `contains`, `dependsOn`),
concluded and declared licences, the licence and copyright files as evidence,
patches, CVE exclusions as VEX statements, and every `sbomb:` property in an
SPDX extension. A test renders every golden fixture both ways and checks the
two against each other element by element. Licence names the SPDX list does not
know become `LicenseRef-sbomb-*` references that are defined in the document,
and exceptions it does not know `AdditionRef-sbomb-*` ones, so the listed
licence before `WITH` stays machine-readable. A listed identifier is matched
without case, as the SPDX grammar says it should be, and written as the list
spells it: `apache-2.0 OR mit` is `Apache-2.0 OR MIT`, not two custom licences
(D55). An element CycloneDX says depends
on nothing says so in SPDX too, because there an absent relationship means
"unknown", not "none". A retained licence text is attached to the file it was
read from, byte for byte, as a `license` reference -- SPDX rules complete
licence texts out of attribution text -- and the exact component type is kept
as `sbomb:component:type` where SPDX's purposes have no word for it.

Every SPDX document is checked against the official 3.0.1 schema and the rules
of the specification before it is written. The SPDX project's own SHACL
validator has no Go implementation, so CI runs it on every SPDX golden instead.
Deviations D48 to D55 record where the implementation departs from the plan or
the specification.

### generate and self take --format

`--format` was specified for `generate` and never existed; it does now, on
`self` too, and overrides `output.format` for one run. Without `--output` the
document is named after its format, `sbomb.cdx.json` or `sbomb.spdx.json`.
`schema --format spdx-json` prints the SPDX schema, and `--cyclonedx` remains as
the older spelling of `--format cyclonedx-json`.

Format and version are settled before discovery, and the writer is asked then
whether it can honour the request. A configured `specVersion` is not silently
dropped when `--format` switches formats: `1.7` with `--format spdx-json` is
refused and the versions SPDX has are named. A TLP marking is refused for SPDX,
which has no field that constrains distribution of the document: a document
marked AMBER that every tool reads as unmarked would be worse than no document.

### validate reads SPDX 3.0.1 documents

`sbomb validate` recognises an SPDX 3 document by its context URL and checks it
against the specification it declares, including one another tool wrote, and
says `valid SPDX 3.0.1 document`. It holds a foreign document only to what SPDX
requires, not to how sbomb writes: a reference to an element defined in another
document is conformant, and so is an expression with lower-case operators
(`MIT or Apache-2.0`), which the SPDX grammar allows. A package or file without
a name is refused: SPDX 3.0.1 requires one, although neither its schema nor its
SHACL model checks it. A name of white space is a name, which the specification
allows; sbomb only never writes one. The other rules the specification states
and its schema cannot express are held as well: `NoneElement` stands alone in
a relationship's targets, a document defines at most one `SpdxDocument`, a VEX
statement uses the relationship type its class is restricted to and comes from
a vulnerability, and a not-affected statement gives a justification or an
impact statement. A schema failure names the value that is wrong, not every
correct property of the same element besides it. Exit code 4 means a failed
validation in either format.

`explain --component --sbom` reads an SPDX document as well, and `--bom-ref`
accepts an SPDX element IRI.

### A reproducible SPDX document needs SOURCE_DATE_EPOCH

CycloneDX lets a reproducible document leave out its timestamp. SPDX makes the
creation time mandatory, so reproducible SPDX (`--reproducible` or
`output.reproducible`) states `SOURCE_DATE_EPOCH` as the creation time, and
without it the run stops before discovery with
`REPRODUCIBLE_CREATION_TIME_MISSING`. Writing the Unix epoch instead would put a
creation date that is never true into a compliance document. Set the variable to
the commit time, which is what reproducible builds use it for anyway. A value
outside the years 0000 to 9999, which no RFC 3339 time can state, is refused the
same way rather than found after discovery. Outside reproducible mode such a
value is ignored and the clock is used, by `generate` and `self` alike.
`sbomb foss --reproducible` does not need the variable under an SPDX
configuration: it writes no SBOM, and nothing it writes states a creation time.

The CMake module takes `FORMAT` (and `SBOMB_DEFAULT_FORMAT`), and the GitHub
action `format` and `spec-version`. Both name the document after its format by
default, the configuration's included, so an SPDX document is never written as
`*.cdx.json`. A relative `CONFIG` is read, for that name as well, from the
top-level source directory sbomb runs in, wherever cmake was started.

### Two components of the same name and version no longer share an identity

Two components with the same name and the same version used to get the same
bom-ref, which CycloneDX forbids and which made the second one unreachable by
reference. The second one now escalates to the root-digest form, as a component
of the same name and another version already did, and a counter makes it unique
if even that collides. The rule is shared by both formats, so a CycloneDX
bom-ref and an SPDX IRI still name the same thing. No document of a fixture
changes; the case did not occur there.

### The CMake module requires 3.27, and says so without changing your project

`sbomb_enable` files its File API query with `cmake_file_api()`, which lands in
the run that is happening only from CMake 3.27. Below that a first configure
left no reply at all, so the module used to write the query file by hand and
have the SBOM target re-configure once to collect it. That path is gone and
3.27 is the requirement.

How the requirement is stated matters, because `Sbomb.cmake` is `include()`d.
`cmake_minimum_required()` there applies to whoever included it: a project
declaring 3.20 had its own `CMAKE_MINIMUM_REQUIRED_VERSION` -- and with it the
policy defaults for the rest of its directory -- raised to 3.27 by the include
alone. The module checks the version and fails with a message instead, so a
consumer's policies are its own.

### The linker map and dependency-file checks test a flag the linker can accept

`check_linker_flag` was asked about `-Wl,-Map=<TARGET_FILE>.map`. That is not a
generator expression -- the real one, two lines further down, reads
`$<TARGET_FILE:...>` -- so the linker received those angle brackets literally.
On Unix it wrote a file with a strange name and the check passed anyway; on
Windows `<` and `>` cannot occur in a filename, the link failed, and the module
concluded the linker had no map flag. MinGW targets lost their map and
dependency-file evidence that way, with a status line blaming the linker.

The checks now name a plain file. The variables holding their results are
renamed with them, because `check_linker_flag` caches an answer under the name
it is given and skips the test when that name is already set: without the
rename, a build tree configured before this release would keep the failure the
broken flag produced.

## 0.19.0

### A component's own sbom.yml is read

An upstream that ships an `sbom.yml` at the root of its checkout is stating
what that component is, and sbomb now takes it: `version`, `supplier`,
`originator` and `description`, at rank `bundled-sbom`, beside the reader that
has long taken the same statement out of `*.cdx.json` and `*.spdx.json`. A
`cve-exclude-list` is carried through as `sbomb:component:cveExclusion`, which
records the upstream's claim and suppresses no finding of its own.

`sbom.yml` also supports `component-root` (or `root`) to specify a relative path
to the actual component sources and licence files within a wrapper repository
(for example `component-root: ./cJSON`, or `./vendor/cJSON` for a path of more
than one level). Absolute paths and paths navigating out of the component (`..`)
are strictly rejected.

The redirection is also what finds the file. A wrapper's upstream subdirectory
almost always brings the licence file the redirection exists to reach, and that
marker bounds the component before the walk ever reaches the wrapper root -- so
the `sbom.yml` that describes the component is left above it. It is therefore
looked for the other way round as well: upwards from the settled root, as far
as the anchor, and taken only when its `component-root` names that very root.
A bundled SBOM lying above a component it says nothing about stays out of it,
and `name` is not compared, because the path the file itself states is the
stronger statement of which component it describes.

The file also marks the directory as a component, which the JSON forms already
did. Without that a dependency whose only marker was the YAML was never bounded
at all: its files fell to the deepest common directory of the used files, and
the very document that would have described it was never opened.

Espressif's esp-idf-sbom is what writes this file today, and the shape comes
from there, but nothing about it is ESP-IDF's -- syft and SPDX-YAML use the
name as well. A document is taken up only once it carries a name and one field
about it; short of that it belongs to somebody else and is passed over in
silence, because a warning there would fail a strict run over a file this
reader has no business with.

### A cpe can be curated, and a curated one settles the question

`components[].cpe` joins the `purl`, `supplier` and `license` already there.
Section 20.4 used to say a cpe is emitted only when curated while nothing could
curate one, so the rule read as *never* and a cpe an upstream states about its
own product had nowhere to go.

What the rule guards against is a *derived* cpe. A purl follows mechanically
from a manager, a name and a version and can be checked against the package; a
cpe's vendor and product strings are NVD conventions that have to be looked up,
and a guessed one reports vulnerabilities a component does not have or hides
the ones it does. So the rule now names the two origins that state a cpe
outright -- curated configuration and a manifest the upstream shipped --
forbids deriving one, and ranks the configuration above the manifest. That
ordering is the point: it is how an operator corrects a cpe that is wrong.

A cpe may leave `{}` in place of the version, filled from the version the
component resolved to. A placeholder that cannot be filled takes the cpe with
it: `{}` is no version, and the string would match nothing in a vulnerability
feed while reading as though a version had been stated.

### The CMake module answers for what the call said

`sbomb_enable` takes `FOSS_OUT` and `FOSS_FORMAT`, passed on as `--foss-out`
and `--foss-format`, with `SBOMB_DEFAULT_FOSS_OUT` and
`SBOMB_DEFAULT_FOSS_FORMAT` standing in where a call names neither.

Three things it used to get wrong, all of them about an argument being read
from somewhere other than the call:

`cmake_parse_arguments` clears `SBOMB_<KEYWORD>` for every keyword a call
omits, and clearing a normal variable is what lets a cache variable of the same
name show through it. All eight keywords were open to it: `-DSBOMB_MAP=/x`
arrived as `--map` for targets whose `sbomb_enable` never named `MAP`. The
call's own arguments are now read out of `ARGN`, and each keyword it did not
pass is set empty.

A purl rebuilt after enrichment claimed the source `idf-sbom` for every
git-submodule package, whether or not any manifest had been read, and
`Claim.Source` is output rather than an internal label. It now carries the
source that really supplied the version, and is rebuilt only when an enricher
changed it.

An invalid `FOSS_FORMAT` was refused on an executable and swallowed without a
word on an ALIAS or an INTERFACE library, because the check sat behind the
returns that skip those. It is about the arguments and not the target, so it
runs before them.

### A failed download is not a file that is missing

Both installers answered every failure of the `SHA256SUMS` download with one
sentence: the release has none. A 5xx, a reset connection and a timed-out
request all read as a release with no checksums in it -- which is what happened
during the v0.18.2 release, where the message named a release that had carried
all twelve assets since it was published.

A 404 is an answer and will not change on a second ask; anything else says
nothing about the release. Both scripts draw that line now, retry the second
kind, and say which of the two happened.

## 0.18.2

### A CMake target can ask for the FOSS attribution documents

`sbomb_enable` takes `FOSS_OUT` and, beside it, `FOSS_FORMAT`, passed on as
`--foss-out` and `--foss-format`. A rendering named without an output is
refused while CMake configures, rather than at the build that would have run
the command: a rendering with no output to write has nothing to act on.

`SBOMB_DEFAULT_FOSS_OUT` and `SBOMB_DEFAULT_FOSS_FORMAT` set the default for
calls that name neither. The rendering default is taken only where there is an
output for it to act on, so setting it alone stays inert instead of refusing
every call.

### An sbomb_enable argument comes from the call and from nowhere else

`cmake_parse_arguments` clears `SBOMB_<KEYWORD>` for every keyword a call
omits, and clearing a normal variable is precisely what lets a cache variable
of the same name show through it. All eight keywords were open to this:
`-DSBOMB_MAP=/x` arrived as `--map` for targets whose `sbomb_enable` never
named `MAP`, and `-DSBOMB_CONFIG` likewise as `--config`.

The module had avoided the trap by never declaring such a name itself, which
leaves the names free for anyone else to set. They are guarded now: the call's
own arguments are read out of `ARGN`, and each keyword the call did not pass is
set empty, covering whatever stands behind it. `ARGN` is walked the way the
parser reads it -- a keyword counts as passed only once a value that is not
itself a keyword follows it -- so the guard clears exactly the keywords the
parser left without a value.

The first spelling of the FOSS defaults was `SBOMB_FOSS_OUT` and
`SBOMB_FOSS_FORMAT`, which collided with those same parsed names. Setting
`-DSBOMB_FOSS_FORMAT=markdown` then failed every `sbomb_enable` call while
CMake configured, on a keyword no call had named.

## 0.18.1

### An archive member resolves to the same object on every run

`memberObject` falls back to matching an archive by basename when the recorded
identity is not a key of `archiveInputs`, and it took the first match out of a
`range` over the map. Go offers a map's keys in an order it is free to vary
between runs, so when two recorded archives shared a basename, which one
answered was decided by the runtime.

A Ninja build graph states that twice for every library CMake's FetchContent
pulls in: the edge that archives the objects, and a phony alias for it whose
only input is the library itself. Both are recorded, and only the first names
an object. On the runs where the alias won, the member matched nothing, and the
translation unit behind it -- together with the header it included -- was left
out of the document. Measured on a FetchContent fixture, 4 of 20 runs
disagreed, differing by a whole file component and by the serial number derived
from the content; after the fix, 20 of 20 agree.

The keys are now ranged in sorted order, so the choice is a property of the
evidence rather than of the run, and an entry with no inputs is passed over
instead of accepted.

### The same document, with less work behind it

Sixteen changes to the hot paths of a large build, none of which alters what
is written. Each was taken from the profile and is reported there rather than
as an end-to-end figure: on this machine two runs of one unchanged binary
differ by more than most of them do individually. The two that carry most of it
are licence detection, which stopped asking 739 templates one at a time and
stopped building a 739-entry table for files that hold no licence, and path
identity, which is now computed once per distinct path and remembered -- over a
tree of two thousand translation units `identify` was called 20,012 times for
6,004 distinct paths.

The rest are of a kind: the Ninja build graph is parsed once and handed to the
link side rather than parsed again, its two expansion patterns are compiled
once rather than per path, the map parser stops copying the map and then every
line of it, the walk to a component's package root stops re-stat-ing every
ancestor, a licence scan decides on the first byte instead of upper-casing
twelve thousand directory entries, and the graph summary is assembled only when
somebody will read it.

Output is unchanged throughout: the six digests of
`scripts/determinism-check.sh` are what they were, and the committed fixtures
generate the same documents under the old and the new binary. No test was
modified for any of them.

## 0.18.0

### `explain --component` answers

Section 32.3 documents three subjects for `explain`, and one of them answered
nothing on every project. `--file` and `--bom-ref` reach a node of the evidence
dump; `--component` never could, because the dump carries source, header,
object, archive and artifact nodes and no component. Component mapping happens
a layer above the graph and its result was not written back into it.

The mapping is in the **document**: §28's dependency cascade gives every
grouping component a `dependsOn` list of its `file:` refs, and a file bom-ref
is its identity behind that prefix — the key the graph uses. So
`explain --component <name> --sbom <file>` expands the name there and explains
each file from the dump. No format change, no second discovery, and the
layering stays as §35 has it.

The document is named rather than guessed: a build directory holds any number
of them, and picking one would decide the answer by accident. Three refusals
say which of three things went wrong — no document named, no such component in
it, or none of its files in this dump. The last means the two describe
different builds, which is not the same answer as an absent chain: "no evidence
chain" is the wording for a subject that is in the graph and unreachable, and
for a component it would read as "this component is not in your product".

The assumption was checked before it was built rather than after: all nine
golden documents, every grouping component carrying its files, none missing.
Open question Q19 is closed and deviation D46 rewritten — what remains of it is
that one subcommand reads two files, which follows from where the two facts
are.

### The smoke test exercises the action's attribution step

The composite action's only content of its own is the shell that assembles
sbomb's arguments. Two tests covered everything around it -- one runs the
command the step runs, the other reads `action.yaml` for the input, the
condition and the upload -- and neither executed that line for the attribution
step. A typo in a flag there would have reached a release, and the first person
to find out would have been a user.

`.github/workflows/smoke-test.yaml` already called the action for real, on two
operating systems, against a published release; it asked for the SBOM step
alone. It now asks for `foss: "true"` as well and checks that the four
documents of §32.6 are there and not empty. The step cannot fail a workflow --
attribution is informational and the action marks it `continue-on-error` -- so
the files are what says it ran.

Open question Q18 had weighed a shared argument script against a production
input that skips the download. Both were answers to a premise that was wrong:
the action was being run all along, just without this step. The residual is
what a smoke test is -- it runs against a release rather than the working tree,
so a break is found when a release is made rather than in the pull request that
caused it.

### A waived finding says who accepted it

A waiver states four things -- which finding, for which subject, why, and by
whom until when. Only the reason reached the report: `policy.Evaluate` copied
it onto the finding and dropped `approvedBy` and `expires`, which have no
fields on `domain.Finding`. An audit asks for the approver before it asks for
the reason, because a reason is an assertion and the approver is the person
answering for it.

A waived finding now carries a `waiver` object with all three, in
`findings.json` and in both review records. One object rather than three fields
beside `waived`: `waiverReason` was already there, so three fields would have
carried the reason twice. The object replaces it, and the findings document is
at `schemaVersion` 2 -- removing a field is what the version is for.
`WAIVER_EXPIRED` names the same three values in its `detail`.

**`docs/configuration.md` showed a waiver file the loader cannot read.** The
example was a bare JSON array; `policy.LoadWaivers` reads an object with a
`waivers` key. Copying it produced `cannot unmarshal array into Go value` and
exit 1. The example is corrected, and `tools/docexamples` now runs waiver
examples through the real loader too -- it skipped them before, as "something
else", which is why nothing caught this. Re-run against the old example, it
fails as it should.

Also documented there, because it is the confusion the question came from: a
waiver silences a finding and states nothing about the component. Where you
know something sbomb could not find, the place for it is a `components[]`
entry, which changes the document. Open question Q16 is closed.

### `generate` can choose the FOSS rendering too

`sbomb foss --format text|markdown` could select the rendering; `generate
--foss-out` always wrote plain text, so a user who wanted the markdown one had
to run a second command. §32.6 requires both entry points to produce
byte-identical files for the same build, and a rendering only one of them could
reach was the closest thing to a contradiction of that.

`generate --foss-format text|markdown` is the other half. It is spelled
`--foss-format` because `--format` on `generate` already names the SBOM writer.
Nothing had to be built for it: both entry points fill the same struct and
`generate` was simply leaving the field empty. Passing it without `--foss-out`
is a usage error rather than a silent no-op, refused before anything is read.
Open question Q17 is closed.

### "Not modified" now requires somebody to have said what should be there

The modification status rested on a tag. A clean checkout standing exactly on
one was published as `modified: false` — and a tag is a name a repository gives
itself. Git cannot tell a release tag from any other: `v1.2.3`, `acme-1` and
`poc-dingsbums` are one kind of object to it. A maintainer who fixes a vendored
dependency, commits and tags their own result stands on a tag at distance zero,
and the document said the component was unmodified. That is the case a wrong
`false` matters most in, and it was the case the rule got wrong.

What makes the check positive is a second statement that does not come from the
checkout: the **revision a package manager declared** for the component — a
`GIT_TAG` in a `FetchContent` declaration, a `revision:` in a west manifest, the
revision a CPM lock recorded. It is now kept as it was written, beside the
commit the checkout reports and never collapsed into it, and the two are
compared. Equal means unmodified; different means this is not the revision that
was asked for, and the signal says exactly that rather than attributing the
difference to anyone.

A declared *version* is not a declared revision. `zlib/1.2.13` names a release,
not a point in a repository, and reading a tag name out of it would assume a
naming convention the project never promised — so Conan and vcpkg components
answer `unknown` unless their own patch records say otherwise. That channel is
unchanged, and so is the dirty tree, which needs nobody's corroboration.

The comparison is by object name rather than by history, which is what keeps the
positive answer reachable in the shallow clone most CI jobs check out:
`rev-parse HEAD` and the one new command, `git show-ref --tags`, both answer
without a history to walk. The declared name is tried as written and with a
leading `v`, and in no other form. `git describe`'s distance survives as a
refinement: it is reported only where the tag describe answered with is the
declared one, because a count against any other tag says nothing about the
declared revision.

`git show-ref --tags` is on the §9.2 allowlist in the same shape as every other
entry — fixed arguments, one path slot. The tag name is matched inside sbomb,
against the answer, rather than handed to git: a revision in an argument slot
would have been the first value on that list `checkPath` cannot validate. That
is what open question Q13 asked about, and it is now answered without touching
the boundary.

**What this costs:** `unknown` is a much more common answer. A vendored
directory no manager owns, a manager that declares versions, a shallow clone
without the tag — all three now say "nothing was compared" instead of
"unmodified". That is the point: the old answer was a claim resting on the
checkout corroborating itself. What is published whatever the answer is the
declared revision (`sbomb:component:declaredRevision`, new), the commit and the
dirty flag, so a consumer holding the upstream can finish the comparison sbomb
could not — and `FOSS_MODIFICATION_UNKNOWN` now carries the reason in its
message and a remediation that names which gap it was.

The commit needed a place to go for exactly that case. An `unknown` status may
fill no pedigree, or an absent pedigree would read as "unmodified", so a
component that is `unknown` and that no package manager owns used to publish
the commit nowhere at all. It is now written as `sbomb:component:vcsCommit` on
the component — the same property an external reference carries, in the place
§28 already puts it at 1.6. One remediation text changed with it: it used to
recommend a curated `components[]` entry for a component root that is not a
checkout, and no such field exists.

The FOSS fixture's goldens move accordingly, and `p10-fetchcontent` — which
declares `GIT_TAG v1.2.0` — is where a settled status is now asserted at
document level.

### A file that declares a licence its component does not is now reported

A dependency directory is not always one upstream. A file copied in from
another project keeps its own `SPDX-License-Identifier`, and §22.2 stops at the
first identifier it reads -- so the component resolves to whichever file came
first, its obligations are that licence's obligations, and nothing in the
document says the other licence is in the deliverable at all.

`FOSS_PER_FILE_LICENSE_DIVERGENCE` (info, §22.5) says it. The threshold is what
the component states about itself: an identifier the resolved expression
accounts for is not reported, so a dual-licensed dependency that resolved to
`MIT OR Apache-2.0` stays silent whether its files say `MIT`, `Apache-2.0` or
both. What is reported is the leftover -- the `GPL-2.0-only` inside a component
that resolved to `MIT`.

This is not `LICENSE_CONFLICT`, and §22.5 now says why: a conflict is two
sources disagreeing about one licence, and this is two upstreams in one
directory, where both readings are right. The remediation is accordingly
different -- map the two with `components[]` so each is described under its own
licence, rather than decide which of them is wrong.

The identifiers ride the hashing pass that already reads every used file for
copyright notices, so no file is opened a second time for this. `p14-foss`
gained `dep/vendored-mix` as the case: MIT by its `LICENSE` and by its own
source, with one vendored file still declaring `GPL-2.0-only`. This closes the
last open question of the FOSS attribution track, Q15.

### An assembly says which deliverable pulled in a component

§6.2 and §6.3 have always required it: in assembly mode each artifact is a
component and a direct dependency of the root, a file several artifacts use
appears once, and `sbomb:evidence:artifacts` lists the artifacts whose chains
reach it. None of the three was implemented. The property was in the catalogue
as emitted and nobody wrote it, the artifact list on the document was never
filled, and the `COMPONENTS PER ARTIFACT` section of the review record — which
decision Q10 of the FOSS plan describes as the question that actually gets
asked — could not render at all.

It matters for one reason in particular. A component two deliverables share
appears once, and what it owes can still differ between them: LGPL-2.1 §6
attaches the relinking obligation to the deliverable a library was statically
linked into, not to the product. `source-obligations.txt` names the
deliverables now, beside the linkage forms it already named.

The new fixture `p15-shared` carries exactly that case: one LGPL-2.1 component
whose archive member is linked into an application and whose data file is
packed into an image. It runs on the two GCC toolchains, like `p14-foss`, so
no Windows fixture had to be regenerated for it.

Single-artifact documents do not change: assembly mode decides, and a
toolchain component still hangs under the synthetic build-environment
component alone — §24.2 keeps it off the product's dependency path, and
hanging components under the deliverables that reached them would have put it
straight back.

### The corpus normalizer can no longer lose what it was asked to sort

`replynorm` sorts the dependency array of a CMake File API reply so the corpus
does not churn on every regeneration. Where it could not cut the array into
objects it returned zero elements and no error, and the caller wrote that back:
an eight-element dependency array became an empty one, the document was renamed
to the digest of the damaged content, every reference followed it, and the run
exited 0. The sort reorders the same elements with the same separators, so it
cannot change the length of the body — that is asserted now, and an array of
non-objects is refused rather than emptied.

Two smaller guards went with it. A document renamed onto another document's
name used to drop that other one from the map, and the writer then deleted its
file. And a refusal from the normalizer was stepped over by `regen.sh`: the
function that calls it runs with `errexit` off, because it is invoked in a `||`
list, so the harvest continued, the manifest was written, and the run reported
a regenerated corpus carrying a reply nobody had normalized.

### A licence checker's own files no longer make a component

`LICENSE-<id>` is a recognized file name of §22.3, and the eight characters it
begins with are also how a licence *checker* names what it ships.
`license-header.txt` — the standard template for header checkers —
`LICENSE-HEADER.txt`, `license-check.py` and `LICENSE-scanner.sh` were all read
as licence files. Since the boundary markers of §19.2 use the same list, any
directory holding one became a third-party component named after itself:
`tools/license-header.txt` turns `tools/` into a component, `src/license-header.txt`
re-parents the whole source tree, and §22.9 then publishes the template — or
the Python script — as that component's retained licence text.

Two questions decide it now. A final dot-segment of letters alone is an
extension rather than a version, and what follows the dash has to name a
licence: `MIT` is one, `APACHE` opens `Apache-2.0`, `HEADER` opens nothing. The
identifiers come from the two tables this repository already embeds.

### A root that cannot be listed keeps its licence

The directory listing that replaced nine `stat` calls returns nothing when
`os.ReadDir` fails, and a directory can be searchable without being listable —
mode 0711 is ordinary for a vendored tree unpacked under a restrictive umask,
and a `stat` of a child needs only the search bit. The component dissolved into
whatever enclosed it, which is the failure the listing was introduced to fix. A
failed listing now falls back to asking for the fixed names of §22.3.

A symbolic link is also judged by its target again. `os.Stat` followed one and
`DirEntry.Type` does not, so a `LICENSE` pointing at a directory, or one whose
target is gone — what a harvested or relocated tree leaves behind — marked a
component boundary and was then unreadable at the root it had created.

### The composite action can describe a restored build

It had no `source-dir` input, so the split the relocation of §7.9 exists for —
building in one job and describing the result in another — could not be
expressed through it. The attribution step wrote four files, exited 0 and
`continue-on-error` kept the run green while every entry said the licence text
could not be established. There is a `source-dir` input now, passed to both
commands.

`sbomb foss` accepts `--path-flavor` as well. It rejected the flag outright, so
a Windows runner with `path-flavor: posix` pinned compared paths one way for
the document and another for the notices — two component sets from one build,
which is the disagreement §32.6 exists to rule out.

And the uploaded artifact's name takes an `artifact-suffix`. A matrix that
varies anything but the platform uploaded every leg under one name, and
`upload-artifact` answers the second with a 409 that `continue-on-error`
swallows: one leg's attribution disappeared without a red run.

### `--source-dir .` relocates like any other path

§3 defaults `project.root` to `"."` when nothing configured it, and the
relocation of §7.9 told a configured root from an unconfigured one by that
string. So a user standing in a restored source tree and typing the shortest
thing that names it got no relocation at all — every licence NOASSERTION, and
`SOURCE_TREE_UNAVAILABLE` advising them to point `--source-dir` at the tree
they had just pointed it at. `--source-dir ./` and an absolute path worked, and
nothing said why. The flag is resolved to an absolute path now, so a path the
user typed is never mistaken for a default nobody set.

### A source root is compared in one spelling

Both roots are normalized the way the anchor registry beside them already
normalizes: separators *and* cleaning. A trailing slash on `--source-dir`
naming the very tree the build recorded counted as a relocation, and — the
quiet direction — an uncleaned logical root such as `/ci//proj` matched no
evidence path at all, so the physical translation handed the logical path back
as readable and a run on the machine that still had the original checkout read
the wrong tree, without a refusal and without a finding.

### Two findings about a package root are no longer dropped

The builder's findings were collected before the package adapters registered
their roots, and registering goes through the same path that raises
`UNANCHORED_FILE` and `MISSING_FILE_HASH`. A package root that was unanchored,
or whose relocated read was refused, was refused correctly and reported
nowhere. The builder now hands over what it has and forgets it, and the run
asks again after the adapters have run.

### A licence file a package manager placed no longer puts a host path in the document

`sbomb:license:source` carried the absolute path the file was read from —
`/home/ci/.conan2/p/…/licenses/LICENSE` — so two runs of one build on two
machines produced two documents. It names the file, as the retained-artifact
path beside it already does.

### One component's copyright no longer reaches another of the same name

The licence view of §32.6 was matched on the component name from end to end —
the narrowing counts, the read set, what each component already states, and the
delta the renderer asks for. Two components can carry one name: §29 sorts the
notices by name and breaks the tie on the bom-ref for exactly that reason, and
open question Q7 records two versions of one package in a single assembly. Both
of them took the first delta's statements, so the shippable notices document
attributed one component's copyright to another. The whole path is keyed on the
identity now; the name is what is printed, not what is matched.

### A limit on what the document carries no longer decides what the tool concludes

Retention of §22.9 bounds a licence file at 1 MiB. The bound also skipped the
file before anything read it, so step 5 of §22.2 and the observation path of
§22.4 never saw it: a vendored dependency whose `LICENSE` is a concatenation of
bundled texts resolved to its identifier before retention existed and resolved
to NOASSERTION afterwards — with `UNKNOWN_LICENSE` at warning severity,
`sbomb:license:review`, and a failed build under `failOn.unknownLicense`,
announced by an info finding about a size limit. Such a file is read for
identification now and its bytes are released again; only the retention is
bounded, and the finding still names what was not kept.

Licence reads also go through the run's own limits rather than around them. A
`LICENSE` that is a symbolic link out of the component root was followed even
under `--strict-symlinks`, and a FIFO reports size 0, so the bound never
applied to it.

### `acknowledgement` says who stated the licence

CycloneDX draws one line there: `declared` is what the authors of a component
state, `concluded` is what somebody worked out. Every retained text was
published as `declared`, including identifiers sbomb had concluded by matching
a digest or an SPDX template — analysis presented as the component's own word.
Only technique 1 of §22.3, the component writing `SPDX-License-Identifier` into
its own file, is a declaration now.

Two smaller cases went with it. A curated value that overrode a conflicting
licence file was published as `declared`, the opposite of the truth, because
the test for "was this curated" read a source field that §22.5 fills with the
file's name. And an entry that recognized nothing carried
`{"name": "NOASSERTION", "acknowledgement": "declared"}` — a statement about a
non-statement; the field is omitted there.

Three goldens change accordingly.

### `FOSS_LICENSE_TEXT_MISSING` is not raised where there was nowhere to look

A component the pkg-config metadata named has no component root — a `.pc` file
says where a package installed its libraries, not which directory the component
owns — and §22.1 forbids searching a sysroot for licence files. The finding
asked whether a root that could have carried the text did not, so on a
distribution build it stood against every system library, for a root the tool
was never allowed to read.

### A licence's own conditions are no longer published as attribution

A licence text wraps, and a wrap can put the word at the start of a line. The
canonical ISC text ends one with "provided that the above" and begins the next
with "copyright notice and this permission notice appear in all copies." —
which §22.10 stored as a copyright statement. Since §22.9 retains `LICENSE`
files and the extractor reads their bytes, every ISC dependency would have
published that sentence as its attribution, in the SBOM and in the shipped
notices. A notice is now distinguished from wrapped prose structurally: a
lowercase word that carries on the sentence above it is prose, and a notice
written with a capital is a notice wherever it stands.

`SPDX-FileCopyrightText: NONE` and `NOASSERTION` are no longer stored either.
They are the reserved values for "there is no copyright to state" and "it was
not established", so storing them published the absence of a notice as a notice
— and suppressed the `FOSS_COPYRIGHT_MISSING` that says the attribution is
incomplete.

### Copyright extraction is 35 to 46 times faster

It runs over the first 64 KiB of every file a run hashes, and it ran three
regular expressions per line to do it. Both forms it recognizes carry the word
— the REUSE tag spells it inside `SPDX-FileCopyrightText` — so a
case-insensitive scan now decides, once for the window and once per line,
whether anything else has to run: 7.4 ms to 0.16 ms for a 64 KiB file with no
notice, 7.2 ms to 0.21 ms for one with a notice. `BenchmarkExtractCopyright`
keeps the number honest. The window is also no longer copied to ask where its
last line break is.

### Two ways a generated file could lose its place in the document

Both are in the build-graph walk of §16, and both were found by reproducing
them rather than by reading the code.

**A generated source that a second rule reads was called a generator.** The
walk classifies an input by one question — did the build produce this file —
and the node it writes replaces whatever the graph already held. A file
generated by one rule, compiled into the artifact, and then read by a second
rule was therefore reclassified while the second rule was walked; §13.1 keeps a
build-anchored generator whose inputs resolved out of the document, so the file
left the SBOM with its licence while still being in the product. A node the
graph already holds now keeps what it is, as the source-mapping walk of §13.2
already does, and the edge that says the second rule read it is added either
way.

**Two generated files sharing one tool object attributed it to one of them.**
An object is not a node of this chain, so what reaches the document is the
recursion that attaches the object's own inputs to the parent. It was memoized
by the object alone, so the second of two generated files that share a tool
object got no edge at all: a spurious `MISSING_GENERATOR_INPUT_EVIDENCE`, and
the generator's licence attributed to one file instead of two. The guard is per
parent now, which is what the walk's own documentation promised: both edges,
one walk each.

### Three defects a code review found in the FOSS track

**The notices document said attribution was incomplete where it was not.** The
licence view of §32.6 reads the narrowed headers of a component to recover
copyright statements the component's own files do not carry. It was handed a
mapper for *logical paths* while the headers it reads are canonical identities,
so every read resolved to nothing and was skipped at Debug level. On the
fixture the toolchain runtime therefore shipped
`[no copyright statement found in component - attribution incomplete]` where
two statements were readable all along — the Free Software Foundation's and the
GNU Toolchain Authors'.

**A commit could be published as an unmodified tag.** `git describe --always`
answers with the abbreviated commit where no tag is reachable, and only
`git rev-parse HEAD` tells that from a tag. Where HEAD could not be read, the
modification status called the answer a tag and reported `false` — "stands on
its recorded tag a1b2c3d" — which is the one thing the tri-state exists to
prevent: a check that never ran, published as "not modified". It is `unknown`
now, and §19.4 says so.

**A patch finding named a directory.** `INPUT_LIMIT_EXCEEDED` and
`EVIDENCE_UNREADABLE` from the patch reader carried the component root's base
name as their subject, which resolves to no component in the document and, for
the project's own component, is the checkout directory — so a relocated run
stated it differently. The reader names no component now and the caller, which
has one, fills in the identity.

### A document shows what a modified component looks like

Every golden reported `sbomb:component:modified: unknown`, because the corpus
commits no `.git` for a run to read — the honest answer, and one that told a
reader nothing about the shape of the others. Nothing asserted the interaction
between the status and the source-tree relocation of §7.9 either, although the
check is handed the physical component root and relocation is what produces it.

Both are covered now without the corpus carrying a repository. The two trees
the history is made of are already committed — the project the harness builds
is what the tag names, the harvested tree is what was compiled — so a test
rebuilds the repositories from them with the same fixed identity and date
`tools/fixtures/regen.sh` uses, and runs `generate` over the corpus's own build
evidence with `--source-dir` pointing at the result. The new golden carries all
three states in one document: a dependency modified by its dirty tree, one
modified by standing a commit past its tag, and one unmodified on its tag, each
with its pedigree and commit.

Open question Q9 is settled by that, and the goldens of the ordinary run still
say `unknown`.

### A dependency somebody fixed and committed is reported as modified

A vendored dependency with a clean tree, its tag untouched and a few commits on
top is the commonest shape of a modified component. It was reported as
`unknown`, on the grounds that counting commits past a tag needs a command the
introspection allowlist of §9.2 does not permit.

It does not. `git describe --tags --always --dirty` — already permitted,
already called — answers `<tag>-<count>-g<hash>`, and the count was being
matched and thrown away. It is read now: the status is `true`, and the signal
names the tag and the distance. No command was added to the allowlist.

What the distance is measured from is the nearest reachable tag, not the
revision the component was pinned to, so a maintainer who tags their own fix
still gets `false`. Deviation D47 records that, and open question Q13 records
what closing it would cost.

### A version says which release a component derives from, and nothing else

A checkout four commits past `v1.2.0` published the version
`1.2.0-4-gdeadbee`. That is worse than imprecise: under semantic versioning a
pre-release sorts *below* the release, so an advisory fixed in 1.2.0 kept
matching a checkout that stands after it. The version is now the tag alone, at
medium confidence, and the deviation is stated where consumers read it — the
modification status, `pedigree`, and the commit in the purl's `vcs_url`
qualifier.

Where no tag is reachable at all, `git describe --always` answers with the
abbreviated commit. **No version is claimed from it** any more; it used to be
published as the version, at the confidence an exact tag gets. A commit
identifies content and does not order against a range, so `UNKNOWN_VERSION` is
emitted instead and the commit is published as a commit.

Four places derived those facts from that one string, each with its own copy of
the parsing: the version resolver of §20.2, and the FetchContent, submodule and
west adapters. They share one reading now (`version.DescribeCheckout`), which
`generate` uses as well, so the version and the modification status cannot
disagree about one answer.

No golden changes: the committed corpus carries no `.git`, so none of this runs
over it. That is open question Q9.

### A known licence identifier is written where CycloneDX puts identifiers

§28.7 has always said that a known SPDX identifier is
`licenses[].license.id` and that `licenses[].expression` is for an expression.
The writer tested the expression field first, so a component resolved to the
bare identifier `MIT` was published as `{"expression": "MIT"}` — valid
CycloneDX, and not what a consumer filtering on `license.id` looks for. A
compound expression such as `MIT OR Apache-2.0` stays an expression, and an
identifier the SPDX list does not carry stays one too, because `license.id` is
an enum in both schemas. The membership test is read from the same embedded
SPDX schema that validates the document, so the writer and the validator cannot
disagree.

Three goldens change: the resolved single identifiers move from `expression` to
`license.id`, and `MIT OR Apache-2.0` does not move.

### `explain` accepts the subjects the documentation shows

§32.3's examples name a file by a path relative to a root and by a `file:`
bom-ref. The graph is keyed by canonical identity, so neither reached a node:
both answered "no evidence chain". A bom-ref now has its `file:` prefix taken
off, and a relative path is offered to every anchor the dump registered — a
unique match is used, and two anchors carrying one relative path are named
rather than one of them picked.

`--component` still cannot be answered from a dump that carries no components.
It now says so and points at `--file`, `--bom-ref` and `sbomb foss`, instead of
printing "no evidence chain", which read as "that component is not in the
product". Deviation D46, open question Q19.

### The attribution outputs are documented, and CI keeps them from drifting

[docs/foss.md](foss.md) is new and is the whole story of the four files:
which one ships with the product and which three do not, who is in the notices
document and who is deliberately not, and -- as a table of its own -- the nine
things sbomb does **not** do. Licence compatibility verdicts, source bundles,
obligation fulfilment tracking, per-licence exemptions for binary
distribution, indicating whether a single embedded asset was changed, OFL
reserved font names, similarity matching, a licence database and VEX mapping
are each left out for a stated reason rather than for lack of time. A reader
who wants one of them can see why they will not find it, which is the only
honest way to ship a compliance-adjacent tool.

The sentence that draws the line is in the document and in two of the four
outputs: **sbomb produces data; the manufacturer performs the assessment.**
The CRA asks which components are in the artifact so that vulnerabilities can
be handled and says nothing about licence obligations; FOSS obligations come
from the licences and applied long before the CRA existed. They share one data
model because they need the same facts, and nothing more than that.

`sbomb foss` is now in [getting-started.md](getting-started.md), and
`licenseTextInSBOM` appears in a configuration example rather than only in
prose, so `tools/docexamples` -- which now reads `docs/foss.md` too -- would
fail CI on a documented setting the loader rejects.

`explain` gains no attribution mode. "Is this library really in our product?"
is answered by `foss-review.txt`, which states the distribution role and the
linkage form per component, and *why* is answered by `sbomb explain --file
<id>` for any of the component's files; a third answer would mean writing the
attribution attributes into `evidence.json`, which other tools read. The
documentation points at both instead.

Writing that sentence turned up a defect, and it is recorded rather than
fixed. §32.3 specifies `sbomb explain --component <name>`, and the flag exists,
but it is only another spelling of the subject argument: the evidence dump
carries file, object, archive and artifact nodes and no component nodes at all,
so every component name answers "no evidence chain". Making it work means
putting components into `evidence.json` — the change decision Q20 declined for
the attribution attributes, for the same reason. Open question Q19 states the
options; the documentation names `--file`, which works.

**In CI.** The composite action takes `foss: true` and uploads the output
directory as `sbomb-foss-<os>-<arch>`. Both of its steps carry
`continue-on-error`: `sbomb foss` evaluates no policy gate and no exit code of
it depends on licence content, so a crash in the notices renderer must not turn
a build that produced a valid SBOM red. A new `foss-outputs` job compares the
fixture's four files against their goldens -- the notices format is house style
with no schema, so nothing else would notice a drift -- and runs the attribution
command the action runs, under the `strict` profile whose gates would fail this
fixture in `generate`, asserting four files, exit 0, and that nothing
resembling corresponding source was written.

**Two fixes users will notice**, both further up this release and worth
naming as fixes because licences will appear that did not resolve before: a
source tree that moved can now be read at all (below, *A source tree that moved
can be read*), and a library that carries `LICENSE-MIT` and `LICENSE-APACHE`
instead of a plain `LICENSE` is now a component with its own licence rather
than sources dissolved into the enclosing project (*A library is recognized by
the licence file it really carries*). Both changed what a document says about
licences, in the direction of saying something true.

### One discovery, two renderings: `--foss-out` and `sbomb foss`

The attribution material F3 to F6 collected is now written out. Four files, one
of which ships with the product:

```
<out>/THIRD-PARTY-NOTICES.txt    the shippable attribution document
<out>/foss-review.txt            the internal record, human-readable
<out>/foss-review.json           the same facts, machine-readable
<out>/source-obligations.txt     which components owe source material, and why
```

The primary entry point is a flag on `generate`, because the FOSS documents are
a further rendering of one discovery -- the row `--review-report`,
`--findings-json`, `--evidence-dump` and `--inventory-dump` are already in.
`sbomb foss --out <dir>` is a thin front end over the same code path, for the
case "I want the notices, not an SBOM on disk". Neither workflow runs discovery
twice, and that is not a performance note: two invocations mean two graphs built
from a tree that may have changed in between, and the SBOM and the notices
document could then disagree while each is internally correct. The two entry
points are asserted to produce byte-identical files, and the run's own counters
-- graph builds and hashed files -- are asserted to be the same with the FOSS
view on and off.

**`--foss-out` never changes the document.** The retained licence text always
reaches the notices document and reaches the CycloneDX document only when
`licenseTextInSBOM` says so, so an SBOM never depends on which side outputs
somebody asked for. A test compares the two documents byte for byte.

**Who is in the notices document** is decided by the component type and not by
the anchor scope: every distributed component whose type is not `application`.
A library copied into the source tree carries `scope=project` and would be
dropped by the scope, which is exactly backwards. Embedded assets -- fonts,
icon sets, images -- are components like any other and are in it.

The distribution role is tested for `distributed` and not for "not
build-time-only", which is a difference you can see under the default profile:
sbomb's own synthetic `build-environment` grouping has no files of its own, no
chain from an artifact reaches it, and nothing derives a role for it -- so the
shippable document must not present it to a customer as a third-party component
under an unknown licence. A component in that position is named in a section of
`foss-review.txt` instead, because a component in none of the record's lists
would otherwise leave the FOSS outputs without a word. The toolchain runtime,
which *is* inside the artifact, is a distributed component and is in the notices
document like any other.

The rendering flag lives on `foss` alone: `sbomb foss --format text|markdown`.
`generate --foss-out` writes the text rendering (open question Q17).

**Each unique licence text appears once**, keyed by the SHA-256 of the retained
bytes, with the components sharing it named beside it; a later carrier points at
it. No holder is lost by that, because two MIT texts naming two holders have two
digests -- which is the whole reason the component's own file is retained rather
than a canonical one. A component with no retained text appears with
`[licence text not found in component - attribution incomplete]` and never with
a substituted SPDX text, and a waiver never changes that marker: the document
reports what sbomb saw, not what somebody decided about it.

**The licence view is the union view.** DWARF narrowing is right for a bill of
materials and wrong for a licence question -- whether a header emitted code is
not the question, whether its interface was used is -- so the FOSS view reads
the narrowed headers of the components it reports for their copyright
statements and states the delta per component and in total. It reads only those
components' headers: section 31 forbids reading a file that is not needed for
the output, and the narrowed header of a component no document mentions is not.

**Source obligations are named and never produced.** `source-obligations.txt`
lists every distributed component whose licence carries one, with the
obligation, its trigger and the sentence that sbomb does not and cannot produce
the material. The classification is a flat, committed list in
`internal/foss/copyleft.go` -- thirty-odd copyleft identifiers plus the common
permissive ones, so that "on no list" means something -- and an identifier on
neither list reports `FOSS_LICENSE_UNCLASSIFIED` and is never assumed
permissive. A free test asserts every entry is an identifier the SPDX table
embedded for section 22.3 already knows. Importing a two-thousand-entry licence
database would put classifications nobody has read into a document that carries
the manufacturer's name.

New in the document: `sbomb:component:sourceObligation`, repeated and sorted.
New findings: `FOSS_SOURCE_OBLIGATION` and `FOSS_LICENSE_UNCLASSIFIED`, both
info, neither gating. **No exit code depends on licence content**: policy gates
are evaluated by `generate` as before and never by `foss`, and everything the
FOSS view finds is informational.

**The output is not a source offer**, and that is machine-checked rather than
promised: no file matching `*.c`, `*.h`, `*.cpp`, `*.hpp`, `*.S`, `*.tar*`,
`*.zip` or `*.patch` is ever written into the output directory, the one function
that creates a file there refuses any other name, and
`scripts/determinism-check.sh` checks it on every platform it runs on. Complete
Corresponding Source is the source of the whole work plus the scripts that
control its compilation and installation; an evidence-derived subset would look
like a source offer while being materially incomplete, which would turn the
tool's precision into a compliance defect.

`--out` writes its four names and overwrites them, the way `--output`
overwrites an SBOM: nothing else in the directory is read, moved or deleted, and
a directory that already holds them is not refused -- a CI job whose output
directory exists is the normal case.

### What is distributed, how it got there, and whether it was changed

Three attributes, all derived from the evidence graph that was already being
built. They are what no repository scanner can produce, because a scanner sees
a directory and sbomb sees a link.

**The distribution role.** Every file and every component is `distributed` or
`build-time-only`, and the definition runs in that direction on purpose:
`build-time-only` means reachable from an artifact *exclusively* through
`generator-input`, `generator-output` or `toolchain` edges. Section 8.3 defines
fourteen evidence types and six are emitted today; an allowlist of
"distributing" types would make `build-time-only` the default for anything
unlisted, so adding an evidence type later could drop a component out of an
attribution document in silence. An evidence type the derivation has never seen
therefore leaves the node distributed -- omission fails towards inclusion, and a
regression test says so. A file that is a generator input *and* is compiled is
distributed: the generator read it, and it is also in the artifact.

The document says it twice, once in CycloneDX's own vocabulary and once in
sbomb's. `component.scope` becomes `excluded` for a build-time-only component
and `required` otherwise, so a consumer that never heard of sbomb reads the
common case straight out of the specified field; `sbomb:component:distribution
Role` stays beside it, because scope is runtime reachability and the role is
presence in the artifact, and the two agree on the two common cases and diverge
on the dynamically linked system library.

**The linkage form.** How a component's files actually got in:
`static-archive-member`, `static-object`, `dynamic`, `header-only`,
`embedded-asset`, `generated-source`, `build-tool`. A component may carry
several, sorted. Where the linker took members out of a static archive,
`sbomb:component:archiveMembersUsed` is `<used>/<total>` read from the archive
index -- the fixture's MIT library compiles three sources and ships one, so it
says `1/3`, which is the number that makes section 12 visible in a document.
Where no archive could be read the property is absent rather than a ratio
against a guessed denominator.

**The modification status**, tri-state, and the third state is the point. `true`
from a dirty checkout at the component root or from package metadata recording
an applied patch; `false` only after a positive check -- a git root, clean,
standing exactly on its recorded tag; `unknown` for everything else, including
introspection being off. Reporting a check that never ran as "not modified"
turns a gap into a claim, and it is the one error an auditor will find. It
reaches `component.pedigree`, which is the field CycloneDX specifies for it, and
that node is written **only** after a positive check: an absent pedigree does
not mean unmodified, so `sbomb:component:modified` carries the three states
beside it because pedigree cannot say `unknown`. Patch records are read from a
Conan recipe's `conandata.yml` and a vcpkg `portfile.cmake` in the component
root; the patch itself is never read, and `pedigree.patches[].diff` stays empty,
because sbomb records that a patch was applied and not what it contained.

The git root has to be the component root itself. Asking git from inside a
directory answers for the nearest enclosing repository, so a library copied into
a project's tree would inherit the project's dirty state -- and an edit to the
manufacturer's own code would be published as a modification of a third-party
component.

Two findings are narrower as a result: `FOSS_LICENSE_TEXT_MISSING` and
`FOSS_COPYRIGHT_MISSING` now ask only about a distributed component. A
build-time-only code generator with a licence identifier and no retained text is
not an attribution gap. `FOSS_MODIFICATION_UNKNOWN` (info) is new and says that
the question was asked and could not be answered.

### The build graph says what generated a file, so a GPL-2.0 generator is no longer invisible

The attributes above answer the question the whole export turns on -- is this
GPL-2.0 code generator part of what we ship? -- and on the fixture there was
nothing to answer it about. Section 16 lists three sources of generator-input
evidence and **none of them was implemented**: the only `generator-input` edges
any run produced came from a packaging manifest. So `p14-foss`, which compiles
`dep/gpl-gen/table_gen.c` into a `table_gen` executable, runs it during the
build and links the `generated/table.c` it wrote, had no edge from the
generated file to the generator. The generator was not in the evidence graph,
not a component of any document, and not reported as missing either.

Source 2 is now read: the **explicit** inputs of the Ninja build edge that
produced the file, and an input the build itself produced is followed -- eight
edges deep at most -- so the generator's own source enters the graph through the
object mapping section 13.2 already does. `p14-foss` now carries
`component:gpl-gen`: `GPL-2.0-only`, `build-time-only`, linkage form
`build-tool`, `scope: excluded`, with its licence file and its copyright
statements read like any other component's. That is the sentence the export
exists to make: *this GPL-2.0 code is in the build and not in the product, and
here is the evidence chain*.

Two narrower decisions came with it, both in deviation D45:

* **Order-only inputs are not read**, although section 16's earlier wording
  asked for them with strength `weak`. A CMake build graph puts its target
  ordering set after the `||`, so every static library of the project would
  become an input of every generated file -- and since everything below a
  `generator-input` edge is build-time-only, the two archive members the linker
  *never extracted* then appeared in the document through the generator.
  Measured on the fixture before the rule was narrowed. Explicit inputs are
  where CMake records a custom command's `DEPENDS`, which is the list the
  section wants.
* **An object is never a node on the chain.** It is a transient build artifact
  and section 13.2 has already said what it was compiled from, so the chain is
  recorded to that source directly.

`MISSING_GENERATOR_INPUT_EVIDENCE` (warning), which section 16 has always
required for a generated file with no known input, is emitted for the first
time -- per generated file the document represents. The absence is not a detail:
a generated source whose inputs are unknown means a generator, and a licence,
that the document does not describe, and silence there cannot be told apart
from a build that generated nothing. It is what names the one remaining gap:
section 16 lists no source that answers for the Makefiles generator, which
records the same dependency in `build.make`, so the same project built with
Make yields a used-file set without the generator and says so (open question
Q14).

One parsing defect came out with it. The Ninja parser ended a rule's explicit
input list at the token `|` and not at `||`, so for an edge whose only
separator was the order-only one, every order-only input had always been
reported as an explicit input. No caller had noticed, because the two existing
ones filter by suffix for a source or an object.

### Smaller corrections in the same area

* A patch record larger than the section 30 bound, or a component with more
  recorded patches than the bound, now reports `INPUT_LIMIT_EXCEEDED`. A
  refused record used to read as "no patch record", which published `unknown`
  for a component whose own metadata says it was patched. Both bounds are now
  named in section 30 and in section 19.4.
* What a patch record *says* about a patch reaches the document. `conandata.yml`
  `patch_description` was read into `domain.Patch` and then dropped; it is now
  in `pedigree.notes` beside the patch file name, which is where a name already
  went, because the schema lets `pedigree.patches[]` carry nothing but its type,
  diff and resolves.
* "Standing exactly on a tag" is decided by the absence of the whole
  `-<count>-g<hash>` suffix `git describe` appends, not by the absence of the
  two characters `-g`. A tag named `v1.0-gamma` or `release-gcc13` used to read
  as a distance from a tag, so a component standing exactly on it reported
  `unknown` instead of `false`.

### The copyright statements a component states are kept, verbatim

The other half of attribution. For MIT, ISC and the BSD family the copyright
line is not decoration: the licence says the notice **shall be reproduced**, and
the holder is named in the notice rather than in the identifier. sbomb had
never read one -- `internal/license` even *stripped* copyright lines, because
technique 3 of section 22.3 has to remove them before a text can be compared
with a canonical one.

Every mapped component now carries the statements of its own used files and of
the licence and notice files section 22.9 retained, and nothing else: no
directory is walked, no holder is derived from a repository URL, a directory
name or a package owner, and no year range is reformatted. The fixture's BSD
dependency is the case that shows why the retained artifacts are a source --
its header states an identifier and no holder, and the notice is inside the
licence text.

Two forms are recognized and no more: `SPDX-FileCopyrightText:` and a
conventional `Copyright` line, both as RE2 expressions, in the first 64 KiB of a
file -- the window section 22.2 already uses for SPDX identifiers. The
conventional form has to *begin* its line, after a comment leader, because a
licence text is the densest source of the word `copyright` in any tree and none
of that prose is a notice; a holder that is nothing but `[name of copyright
owner]` is not a holder either, which is what keeps the Apache-2.0 "how to
apply this license" appendix out of every Apache-2.0 component's attribution.
Deviation D43 records both narrowings and what they cost.

Statements that say the same thing collapse on a normalized key -- collapsed
whitespace, unified `(c)`, merged year ranges -- and the key is never stored and
never displayed: among duplicates the entry kept is the first in canonical file
order, with the years and the punctuation of the file it came from. So the REUSE
tag and the conventional line naming one holder produce one entry, and the entry
is still something a file actually says.

Where it goes:

* the document gains `evidence.copyright[].text` per component, ordered by
  text. It is not gated by `licenseTextInSBOM`: a licence text is kilobytes of
  base64 and a notice is a line of prose;
* `component.copyright` is written from the new curated
  `components[].copyright` **only**. One string is one statement, so that field
  is a conclusion, and nothing sbomb read is ever promoted into it -- the same
  separation section 22.4 already draws for licences;
* a component with neither an observed statement nor a curated one reports
  `FOSS_COPYRIGHT_MISSING`, and above 200 distinct statements
  `FOSS_COPYRIGHT_LIMIT` says how many were dropped.

**It costs no I/O.** `HashOptions` gained an `Observe` callback and extraction
rides on the hashing pass of section 23: the bytes are already in memory when
the digest is computed, so a run opens exactly the files it opened before. That
is asserted rather than claimed -- the hashing pass records which paths it
opens, and the same run with and without the observer opens the same set.
`internal/inventory` learns nothing about licences; the layer above it does the
work (section 35).

Three goldens change. Both `p14-foss` documents gain `evidence.copyright`, and
the `p02` review report gains two `FOSS_COPYRIGHT_MISSING` lines for the
components that state no notice -- the same two that already report
`UNKNOWN_LICENSE`. Every other golden is byte-identical.


### The licence text a component actually carries is kept

An SPDX identifier is an index into a catalogue, not a deliverable. MIT and the
BSD family name the rights holder *inside* the licence text, and the canonical
text SPDX publishes for `MIT` carries a placeholder where that holder belongs --
so shipping the canonical text discharges nothing, it ships a template where a
notice was required. sbomb read those files and threw the bytes away.

Every recognized licence file a mapped component root carries is now retained
verbatim, with its canonical path and its SHA-256, and **all** of them are --
not the first that resolves. The fixture's dual-licensed dependency ships both
of its texts; before this, one of the two was never opened. Nothing is ever
substituted for a text a component does not carry: a component with a resolved
identifier and no text reports `FOSS_LICENSE_TEXT_MISSING`, which is precisely
the case where the obligation cannot be satisfied from what sbomb saw.

`NOTICE` and `COPYRIGHT` have left the licence identification chain
(deviation D42). They are retained as kinds of their own, for reproduction,
because a NOTICE that quotes a licence is strong evidence of *what must be
reproduced* and poor evidence of *which licence applies* -- and a NOTICE
deciding a component's licence is a wrong answer stated with high confidence.

Where the bytes go:

* the inventory dump gains `licenseArtifacts[]` per component -- kind,
  canonical path, SHA-256, size, and the identifier and technique for a grant.
  The digest pins the bytes exactly and stays readable in a diff, which a line
  of embedded base64 would not;
* the document gains `sbomb:component:licenseFile` and
  `sbomb:component:noticeFile`, repeated and sorted, each
  `<canonicalPath>@sha256:<hex>`;
* the texts themselves go to `evidence.licenses[].license.text` as
  `text/plain` + base64, with `license.acknowledgement` beside them, when the
  new policy setting `licenseTextInSBOM` is `evidence`. Its default is `off`,
  so `generate` keeps the output size it had: base64 inflates a licence by a
  third.

Retention costs no second read. Step 5 of section 22.2 and the observation of
section 22.4 consume the retained bytes instead of opening the same file again,
which they did twice before, the answer per component root is memoized so two
components sharing a root read it once between them, and every read retention
causes goes through one counter -- so "one read per licence file per root" is
asserted by a test rather than claimed in a comment. What retention does add is the read of a licence file
that identification never reached because a file-level `SPDX-License-Identifier`
answered first; section 23 admits exactly that read, and a component whose
header says `MIT` still owes its recipients the file.

The limits are 8 artifacts per component and 1 MiB each. Exceeding either
bounds the *list* and reports `FOSS_LICENSE_ARTIFACT_LIMIT`: a retained file is
never truncated, because a truncated licence is not a licence.

Both `p14-foss` goldens change -- the document gains the two properties, the
inventory gains the artifacts -- and a second document golden records the
`licenseTextInSBOM: "evidence"` run beside it. Every other golden is
byte-identical.

### A library is recognized by the licence file it really carries

A component that holds `LICENSE-MIT` and `LICENSE-APACHE` side by side holds no
file called `LICENSE` at all, and the boundary markers of section 19.2 were a
list of exact names to `stat`. Such a library was therefore invisible: its
sources dissolved into the enclosing project, the project's own licence was
decided by a file that belongs to the dependency, and the attribution export
would have named the manufacturer as the holder of both texts.

The boundary marker is now matched the way section 22.3 matches a licence file
-- case-insensitively, with an optional `.txt` or `.md`, and including the
`LICENSE-<id>` form -- rather than compared against nine fixed names. `NOTICE`
and `COPYRIGHT` still mark nothing: they are attribution material and not a
licence grant, which section 19.2 now states as the rule the match applies
rather than as a gap in a list.

Matching a name needs the directory listed rather than a name `stat`-ed, which
section 31 would otherwise pay for once per used file per ancestor directory.
The answer per directory is memoized for the run instead, which is fewer reads
than the nine `stat`s it replaces, and the specification now requires the memo.

In the corpus this adds `multi-license` to `p14-foss` as a component of its own,
rooted at `dep/multi-license` and carrying `MIT OR Apache-2.0`, and the
project's own licence changes from that dependency's dual expression to the
`MIT` its own `src/main.c` declares. Both `p14-foss` goldens change; every
other golden is byte-identical.

Everything else section 19.2 requires of a component root was already
implemented and is now verified against that fixture on both toolchains: every
root is a resolved fact with a named source, `mit-lib` begins at
`dep/mit-lib` although the linker extracted one of its three members,
`bsd-hdr` begins at `dep/bsd-hdr` with no build file anywhere in it, and
`COMPONENT_ROOT_UNRESOLVED` fires for none of them.

### A source tree that moved can be read

A build directory and the sources it was made from need not be in the same
place when the SBOM is written. The ordinary case is a CI split -- one job
builds, a second restores the build directory and runs sbomb -- and until now
it silently cost every licence and every source hash: the recorded paths were
opened literally, found nothing, and the document said `NOASSERTION` with no
finding saying why.

The source root now has the two forms the build root has always had. The
**logical** root is what the build evidence recorded and is the only thing
identity is computed against; the **physical** root is where the bytes are now,
and `--source-dir` sets it. Relocating a tree therefore changes not one
`bom-ref` and not one canonical path -- two runs over the same evidence with the
tree in two different directories produce byte-identical documents, serial
number included, and a test asserts exactly that. That holds for the anchors a
package manager contributes too: a git submodule, a west project, a Meson
subproject or an ESP-IDF managed component is discovered by reading the tree
where it is, and registered under the root the build recorded, so its files keep
the identities the build machine gave them.

`--source-dir` changed meaning to make this possible: it no longer re-anchors
the project. Re-anchoring was never coherent -- the evidence still named the old
root, so only files lying under both roots kept an identity -- and where the
build evidence names no source root at all the flag still supplies the identity
root as before. `deviations.md` D41 records the change and what was observed.

A source tree that cannot be read is now a finding: `SOURCE_TREE_UNAVAILABLE`,
warning, once per run rather than once per file, and it fails no build by
itself. It names the anchor rather than the directory, because a finding is one
of the surfaces `--redact-unanchored-paths` covers.

A relocated read that would leave the physical source root is refused outright
and reports `MISSING_FILE_HASH`, which is what the specification already says
about a read it refuses. No flag lifts that.

The effect on the corpus is the point of the exercise: `p14-foss`, whose
sources are committed at `testdata/fixtures/p14-foss-src`, resolves MIT,
Apache-2.0, BSD-3-Clause, LGPL-2.1-only and 0BSD, hashes every source file, and
keeps the GPL code generator out -- nothing links it. Its two goldens change
accordingly.

### A fixture whose licences can actually be read

Every golden SBOM in this repository said `NOASSERTION` for every licence, and
not because detection failed: the corpus commits build evidence and no sources,
so there was nothing on disk to detect. Nothing about attribution could be
observed, let alone tested.

`p14-foss` closes that. It is a CMake project of nine components, each one a
case an attribution export has to handle: an MIT library with three sources of
which the linker keeps one, an Apache-2.0 library with a `LICENSE` and a
`NOTICE`, a header-only BSD-3-Clause component with nothing but a licence file
and an `include/` directory, a statically linked LGPL-2.1 archive, a GPL-2.0
code generator that runs during the build and is linked into nothing, a
component holding `LICENSE-MIT` and `LICENSE-APACHE` side by side, one with no
licence at all, and one with a licence and no copyright holder. Its source
tree is committed beside the build evidence -- once, not per toolchain --
because a licence text cannot be read out of a linker map.
`testdata/fixtures/POLICY.md` records the exception and `PROVENANCE.md` the
origin of every text.

The assertion the whole attribution track leans on is a test now: exactly one
member of the MIT archive reaches the artifact, both members of the Apache and
LGPL archives do, and nothing of the GPL generator does.

### `--inventory-dump` writes the inventory the specification promised

Section 40 has always specified it and section 32.1 has always listed it; the
CLI refused it. It writes the used-file set and the components in sbomb's own
format -- sorted by canonical path, independent of the CycloneDX writer -- from
the same discovery that wrote the SBOM. It is a further rendering of one run,
like `--review-report`, and changes neither the document nor the exit code.

### The fixture corpus stopped churning on a CMake pointer comparison

CMake serializes a target's transitive dependency list in the iteration order
of a `std::set` whose comparator ends in a comparison of target pointers, so
the array comes out in whatever order the targets happened to be allocated in.
Every File API document is named for the digest of its own bytes, so the name
moves with the array, and the codemodel and index that reference the name move
too. Regenerating an unchanged corpus rewrote files for no reason, which is
what makes a corpus diff unreviewable.

`tools/fixtures/replynorm` sorts the array by target identifier -- a set has no
order, so nothing is lost -- and renames each document to the digest of what it
wrote, leaving a reply the File API could itself have produced. Every byte of
jsoncpp's layout around the elements is copied through rather than
re-serialized. `regen.sh` runs it for `p14-foss`, which therefore is not on
`check-reproducible.sh`'s list of projects that churn. `p03-dupnames` has the
same defect and still is, because it is also harvested on a Windows host and
switching it over means regenerating the whole corpus.

### A file that is not there no longer names a component

Evidence from a build made elsewhere names files this machine does not have —
a build directory restored in a second CI job, an archive somebody handed you,
a source tree deleted after the build. sbomb reports each one with
`MISSING_FILE_HASH` and carries it in the document, which is right: the file
was part of the build.

What was wrong is what happened next. Two steps derive a *directory* from a
file's path: the upward search for a component boundary (§19.2 strategy 6) and
the fallback component root, the deepest directory holding every file of a
component. Both ran on paths that resolve to nothing. The parents of such a
path do exist here, by coincidence — a scratch directory, a CI runner's
workspace holding other checkouts — and a `vcpkg.json` or a `LICENSE` in one of
them decided a component of your firmware. Observed in this repository's own
test run: a component named `tmp`, detected by a stray `west.yml` in `/tmp`.

Both steps now skip a file that could not be read. A file that is there is
resolved exactly as before. Where a component has nothing but absent files, it
keeps its `unknown:` name, carries no root, and says so through
`UNKNOWN_COMPONENT` and `COMPONENT_ROOT_UNRESOLVED`.

The three MSVC goldens change accordingly: eighteen `sbomb:component:root`
properties disappear, among them `abs:` and `abs:../__fixture_src__`. Those
were roots pointing at directories that do not exist — exactly the invented
answers this removes. No component name, licence or hash moved.

### A licence file is found whatever its name is spelled like

Section 22.3 has always recognized its file names case-insensitively, with an
optional `.txt` or `.md` extension, and it recognizes `LICENSE-<id>` — the form
a component uses when it holds more than one licence and keeps `LICENSE-MIT`
and `LICENSE-APACHE` side by side. The code carried a hand-written list of
eleven exact names instead, so a component whose licence sat in `license.txt`
or in `LICENSE-MIT` resolved to NOASSERTION with nothing saying why.

A settled component root is now listed once and its entries are matched, in a
fixed order — licence, then `LICENSE-<id>`, then `COPYING`, `NOTICE`,
`COPYRIGHT` — so the answer does not depend on the order a directory was read
in. The boundary markers of section 19.2 are unchanged: those are stat-ed per
used file per ancestor directory, where a directory listing would be paid tens
of thousands of times over.

### A licence is never taken from a directory above the component

An early per-file licence resolver walked from a file's directory up to the
filesystem root and took the first `LICENSE`, `COPYING` or `NOTICE` it found —
exactly what section 22.1 forbids, because an unrelated ancestor then decides
what a component is licensed under. Component mapping replaced it before the
first published release, and the walk was left standing: unreachable from any
run, and asserted by a test. Both are gone.

### A copied-in library can now get its version from the manifest lying beside it

A library somebody vendored into your tree — no package manager, no lock file,
just a directory with a licence file in it — has always arrived in the document
under its directory name and nothing else. sbomb already knew how to describe
such a directory once something had settled it as a component; what it could
read there was a bundled SBOM or a CMSIS pack descriptor, and most vendored
libraries ship neither.

It reads four more declarations now, each one directly in a directory that is
already a component root:

- `<Pkg>ConfigVersion.cmake` or `<pkg>-config-version.cmake` — the
  `PACKAGE_VERSION` a CMake package-version file assigns.
- a build2 `manifest` — its `version:`, and its `license:` where that is an
  SPDX expression.
- `xmake.lua` — the `set_version` line.
- `MODULE.bazel` — the `version` of its `module()` call.

The component carries `cmake-config-version`, `build2`, `xmake` or `bazel`
beside its version, so the document says where the answer came from.

**No build system is executed and no language is interpreted.** CMake, Lua and
Starlark are programming languages, and evaluating one to learn a version would
mean running code out of your dependency. Each reader recognises exactly one
assignment in exactly one shape. A file that states the version twice with
different values, one that assigns a variable instead of a literal, an
unfinished `module()` call, or a root holding two package-version files is
reported as `EVIDENCE_UNREADABLE` and contributes nothing at all — never half a
file. A version somebody commented out is not read either, including one inside
a Lua long comment (`--[[ ... ]]`), whose lines carry no comment marker of their
own.

**A name is never taken from these files, and neither is a boundary.** The
component keeps the name it already had, and a directory that carries only an
`xmake.lua` still gets no component of its own: these are not boundary markers,
and a licence file, a package manifest or a package manager is still what draws
a component's edge. Nothing about your used-file set changes.

**Two limits worth knowing.** An installed package usually keeps its
`<Pkg>ConfigVersion.cmake` under `lib/cmake/<Pkg>/` rather than in the
component root, and these readers do not go looking — so that one answers less
often than its name suggests. And a build2 manifest that uses the format's
multi-line value syntax (a `description:` block, typically) is refused whole
with `EVIDENCE_UNREADABLE` rather than read in part, because a value taken out
of a file this tool cannot follow to the end would be one nobody stated.

### Meson subprojects are read from their wrap files

A Meson project declares each of its dependencies in
`subprojects/<name>.wrap`, and Meson unpacks it into `subprojects/<directory>/`
next to it. Until now such a subproject was just a directory in your source
tree: its files were folded into the component your project anchor stands for,
with no name, version or repository telling the dependency apart from the code
that used it.

sbomb reads those wrap files now, at that one location and nowhere else. The
wrap's own file name is the subproject's name, `directory` says where it was
unpacked, and a `[wrap-git]` says which revision was asked for and where it came
from — so the component carries `meson` beside its version and a `pkg:generic`
purl with the repository and, where the wrap pins one, the commit. A Meson
subproject that is also a git submodule is described by the wrap, because a wrap
says more than a `.gitmodules` line.

**A `[wrap-file]` gets no version, deliberately.** It names a tarball and its
hash; a version read out of an archive's file name would be a guess, so such a
subproject keeps `UNKNOWN_VERSION` and `UNKNOWN_PURL`. A wrap pinned to a commit
gets none either — the commit goes into the purl and into `vcsCommit`, as it
does for a Zephyr project.

**The report can grow.** A project with many subprojects that links only a few
of them now produces one `PACKAGE_NOT_LINKED` (info) per subproject nothing
linked — the same thing vcpkg and west have always said, and correct: a
dependency that was unpacked but never linked is not part of your product, so
it is not in the document. A wrap whose directory is not on disk at all says
nothing: Meson had no reason to fetch it, and there is nothing to report.

### A Zephyr workspace is read from the manifest west wrote

Until now a Zephyr build hid its modules inside the application. A driver out of
`modules/hal/nordic` got no component of its own at all: its files were counted
as part of the component the application anchor stands for, so there was no
name, no version, no repository and no purl telling that module apart from the
code that linked it. The `west.yml` marker sbomb already knew could not help,
because a workspace keeps its manifest at `<topdir>/zephyr/west.yml`, which lies
above no module a build links — the marker fired only for a file inside the
manifest repository itself, and such a file arrived under that repository's
directory name and nothing more.

sbomb reads the manifest now. It finds the workspace by its `.west` directory,
walking up from your sources and looking nowhere else, reads the manifest that
workspace names, and takes from it what west itself was told: the project's
name, the directory it was cloned into, the revision that was asked for and the
repository it came from. A project that ships a `zephyr/module.yml` is named the
way the module names itself. The component carries `west` beside its version, so
the document says where the answer came from, and a `pkg:generic` purl with the
repository and, where there is one, the commit.

**A project pinned to a commit gets no version, deliberately.** Zephyr manifests
pin most projects to a full SHA, and a commit is not a version: it goes into the
purl and into `vcsCommit`, and the component keeps `UNKNOWN_VERSION`. Where you
allow git introspection the checkout answers instead of the manifest — but only
for a project inside the trees sbomb is reading, which in the usual Zephyr
layout, with the workspace above your application, is none of them.

**Two honest limits.** A manifest that `import`s another repository's manifest
is followed only as far as it states projects itself: west resolves an import in
memory and writes nothing down, so a workspace built that way lists fewer
projects than you may expect. And a real manifest declares dozens of projects
while a build links a handful, so the report grows one `PACKAGE_NOT_LINKED`
(info) for each project nothing linked — the same thing vcpkg has always said,
and correct: a project that was cloned but never linked is not part of your
product, so it is not in the document.

### An MCU vendor pack carries a version and a supplier at last

A CMSIS pack is the way ARM silicon vendors ship their code, and until now a
pack your build linked arrived in the document with its directory name and
nothing else: no version, no supplier, no licence anybody could state. The
answer was in the box the whole time. Every pack carries a `.pdsc` descriptor
naming the vendor, the pack and its release history.

sbomb reads it now. A pack whose directory is already a component — because a
licence file, a manifest or a package manager settled it — gets the version of
its newest release and the vendor as its supplier, with `cmsis-pack` beside the
version so the document names where the answer came from. Where the pack sits in
the layout a pack installer writes, `ARM/CMSIS/5.9.0/ARM.CMSIS.pdsc`, the
version on disk is used and the one the release history declares is kept as the
origin that lost. Nothing is executed and no file is fetched: the descriptor is
read, and that is all.

**No purl comes with it, and that is deliberate.** There is no registered
package-URL type for CMSIS packs, so anything sbomb wrote there would be an
identifier no tool can resolve. These components keep `UNKNOWN_PURL`. The
descriptor's `<license>` names a *file* inside the pack rather than an SPDX
expression, so no licence is taken from it either — the licence keeps coming
from the licence file at the pack root, as before.

**Nothing is discovered by this, and the coverage is honestly partial.** A pack
your build never linked is still absent from the document, and it is not
reported either: nothing here installs or enumerates a pack, and no pack cache
is searched for. The descriptor is read only in a directory something else has
already settled as a component — a pack directory holding nothing but its
`.pdsc` is still read by nobody, because the file's name is the vendor's and
there is no fixed name to look for.

### A distribution library is named after its package, not after the sysroot

A host build links `libfoo.so.3` out of `/usr/lib`, and until now every system
file of the run arrived in one component named after the sysroot, with no
version anybody could state for it. The distribution had written the answer down
right beside the library: `<libdir>/pkgconfig/libfoo.pc`, naming the module and
its version.

sbomb reads it now. A system library your build actually linked gets a component
of its own, named after the pkg-config module, carrying the version the file
states and saying `pkg-config` beside it so the document names where the answer
came from. It stays under `build-environment` and it stays system scope: naming
a distribution library does not turn it into one of your product's dependencies.
No process is started for this and no permission is needed — the file is read,
nothing is executed.

**This only matters where distribution libraries are in the document at all.**
The default is `systemLibraries: exclude`, and there they are filtered out before
components are formed, so not one .pc file is opened and your document is byte
for byte the one you had. Run `--profile-overlay host-linux`, set
`systemLibraries` yourself, or turn on `includeSystemHeaders`, and the new
naming appears — which is a visible change to those documents: what was one
component per sysroot becomes one per named package.

**Nothing is guessed, and the coverage is honestly small.** The .pc file is
addressed by a name derived from the used file — `libfoo.so.3` asks for `foo.pc`
and `libfoo.pc`, a header asks for the .pc file named after the directory it sits
in — and no `pkgconfig` directory is ever listed. So `libz.so` does not find
`zlib.pc` and `libssl.so` does not find `openssl.pc`; those stay where they were.
A file that is found must also *verify*: it has to say the library lies in the
directory it really lies in and name it in its `Libs:` line, or the mapping does
not happen. Two .pc files that both verify and disagree map nothing and report
`COMPONENT_MAPPING_CONFLICT` — two statements are no statement. Two *packages*
of one module name in one sysroot — a distribution `libfoo` in `/usr/lib` and a
hand-built one in `/opt/lib` — are that same rule one level up: both libraries
belong in the component, and it carries the version of neither, with the
disagreement reported against it. A .pc file names
no licence, so `UNKNOWN_LICENSE` stays with these components, and it names no
distribution package, so no purl is invented for them. And a .pc file for a
library your build never linked adds nothing at all: no component, no file, not
one finding.

### Yocto and Buildroot describe the components your image build already knows

An embedded-Linux image build writes down what it built: Yocto a
`license.manifest` in the deploy directory, Buildroot a
`legal-info/manifest.csv`. Name, version and licence for every package, from the
build itself — and sbomb walked past both, so a library that arrived through the
distribution reached the document with its directory name and nothing else.

Name one with `distroManifests` in the configuration or `--distro-manifest` on
the command line, and every component your build actually used that the manifest
names arrives with that version and that licence, saying `yocto` or `buildroot`
beside it so the document names the file the answer came from. Relative paths
are resolved against the project root, which is what lets one configuration name
a deploy directory that sits outside the build tree.

**The manifest describes your image; it does not decide what is in your
document.** An 800-package manifest against a build that links three libraries
produces exactly the components, files and relations it produced before —
three of them are described, the other 797 entries add no component, no file, no
relation and not one `PACKAGE_NOT_LINKED`. Being installed in an image is no
evidence that anything linked it, which is the rule this whole tool is built on.
The one thing a manifest reports on its own is a contradiction it states itself:
one package name given two versions describes nothing and says so once. A Yocto
recipe whose packages carry different licences — what `LICENSE:${PN}` does — is
no contradiction, so the recipe name simply describes nothing there and stays
silent. Matching is by name only, against the package name and, for Yocto,
the recipe name; nothing is matched by path or by resemblance, because a wrong
match publishes a wrong version with high confidence.

What the manifest says loses to your configuration, to an SBOM a dependency
ships with itself, to the checkout, and — at equal standing — to the package
manager that installed the package, because that one put it there. It ranks as
installed state, which means it outranks a manifest that only declares what was
asked for: a project that configures both an image manifest and, say, an
ESP-IDF component manifest will see the image build's answer win. Every claim
that loses is kept rather than dropped.

Both formats are read strictly. The CSV is parsed as CSV and not split on
commas, so a licence expression like `GPL-2.0+, LGPL-2.1+ with exceptions`
arrives whole, and a row with a field too few refuses the whole file instead of
quietly shifting every column after it. A manifest that breaches a parser bound
is refused whole with `INPUT_LIMIT_EXCEEDED`, one that is neither format with
`EVIDENCE_UNREADABLE`, and a configured path that is not there with
`MISSING_PACKAGE_EVIDENCE` — a typo has to be visible. Two entries that state
different versions for one name describe nothing at all and say so. Configure no
manifest and nothing at all happens: no file is opened and the document is the
one you had.

### CPM.cmake dependencies carry the version CPM recorded

CPM.cmake writes a lock file into your build directory while it configures —
`cpm-package-lock.cmake`, with the name, version and repository of every package
it fetched. sbomb walked past it. CPM drives FetchContent, so the dependencies
were found either way, but their version came from the git tag in the script
CMake generated: a package asked for by tag published that tag, and a package
pinned to a commit published a forty-character hash as its version.

The lock is read now. A CPM dependency whose files your build actually used
arrives with the version the lock recorded, says `cpm` beside it so the document
names the file the answer came from, and takes the repository from the lock where
the populate script named none. `sbomb:component:detectedBy` now says `cpm` for
these packages instead of `fetchcontent`, which is the manager your project
actually uses. Where git introspection is enabled the checkout still outranks
both — it says what is there, the lock says what was asked for — and every
claim that loses is kept rather than dropped.

Nothing about the rules changed. CPM gets no adapter of its own, so a CPM project
produces exactly the components it did before and not one
`COMPONENT_MAPPING_CONFLICT` more; no file joins the used set because the lock
mentions it, no component boundary moves, and a lock entry with no directory
under `_deps` produces no component. A dependency CPM fetched that nothing links
is still absent and still reported as `PACKAGE_NOT_LINKED`, naming `cpm` now.

CMake is not interpreted for this. One file is opened, in the build directory,
and a deliberately narrow reader takes seven keys out of it and ignores every
other line; the copy of the lock committed to a source tree is not read, because
its path is free and its content may be older than the build. A lock that
breaches a parser bound of §30 is refused whole with `INPUT_LIMIT_EXCEEDED`, and
one whose structure is broken with `EVIDENCE_UNREADABLE` — in both cases nothing
at all is taken from it. A missing lock, an empty one, and a package CPM wrote
into it as a comment are all silent, because none of them is a fault.

### ESP-IDF components you pulled in are now components in the document

The ESP-IDF component manager writes down exactly what your project depends on —
`dependencies.lock` names every component it resolved with its version, and each
component it unpacked into `managed_components/` carries its own manifest with
its licence. sbomb walked past both. A project built on the component manager
therefore had its components mapped by whatever generic rule happened to catch
them, or not at all.

They are read now. A managed component whose files your build actually used
arrives with the version the lock recorded, the licence the component declares
about itself, the repository it names, and a purl of the form
`pkg:idf/espressif/led_strip@2.5.3`. The version says `idf` beside it, so the
document names the file the answer came from. Where the lock and the component's
own manifest disagree, the lock wins — it says what was installed, the manifest
says what the component claims to be — and the losing claim is kept rather than
dropped.

Nothing about the rules changed. No file joins the used set because a lock file
mentioned it, no component boundary moves, and a component that was downloaded
but never linked is absent from the document and reported as
`PACKAGE_NOT_LINKED`, as before. The IDF's own `components/` tree is not touched:
those are part of the framework, not packages the manager installed. Two known
paths are opened and no directory is searched.

A component that a `.gitmodules` line and the component manager both claim now
belongs to the component manager, and the submodule's claim is reported as
`COMPONENT_MAPPING_CONFLICT` instead of winning. A component the manager
resolved whose directory is not there is `MISSING_PACKAGE_EVIDENCE` naming the
directory that was looked for. Without a lock file the unpacked directories still
answer, one rank weaker and saying so; without either, sbomb stays silent.

No YAML library was added for this. The two files are read by a deliberately
small reader with a written list of what it refuses, and a file it does not fully
understand supplies nothing at all rather than something partial —
`EVIDENCE_UNREADABLE` naming it, or `INPUT_LIMIT_EXCEEDED` when it breaches a
parser bound. This is the component manager only; the ESP-IDF SDK adapter,
with `project_description.json` and `sdkconfig`, is still parked.

### A dependency that ships its own SBOM is now read from it

A `sbom.cdx.json` or `sbom.spdx.json` at the root of a dependency is the best
evidence about that dependency there is. Everything the CRA asks for is in it
already — version, licence, supplier, purl — put there by the people who ship
the package and checked by their tooling, instead of by our reading of somebody's
manifest format. Until now sbomb walked past it.

It is read now, and it ranks accordingly: above every manifest and above what the
package manager that installed the dependency recorded, below what your
configuration says and below the checkout itself — a document states what was
shipped, a checkout shows what is there. The claim it displaces is kept rather
than dropped, and the version it supplies is published with `bundled-sbom` beside
it, so the document says which file the answer came from.

Only the one component the document is about is read: `metadata.component` in
CycloneDX, the package `documentDescribes` names in SPDX. The dependencies such a
document lists are ignored, and that is the point — a dependency list is no
evidence that anything was linked, and nothing enters your SBOM because a file
mentioned it. No file joins the used set, no component boundary moves, and a
dependency that was installed but never linked is still absent and still reported
as `PACKAGE_NOT_LINKED`.

A document that cannot be trusted end to end supplies nothing at all rather than
something partial: over the size limit of §30 it is `INPUT_LIMIT_EXCEEDED`, and
unparseable, of an unknown format, SPDX 3.0, or describing more than one package,
it is the new `EVIDENCE_UNREADABLE`. Both name the file. A root with no document
is silence: a dependency that shipped no SBOM has nothing missing about it.

vcpkg is deliberately untouched. Its `vcpkg.spdx.json` looks like a bundled SBOM
and is not one — vcpkg wrote it itself, so it is that manager's record of what it
installed — and the reader skips it by name. Reading it again would have let a
generic reader outrank the adapter that installed the package and quietly
relabelled the origin of every vcpkg component.

A directory that carries such a document is also a component boundary now, like
one carrying a licence file, and under the same exception: not at your own
project root, where your own SBOM describes your project rather than a dependency
inside it. Deviation D34 records the six questions §21.1 left open and how each
was answered.

### A copied-in library can now be described by what lies beside it

`internal/adapters/pkgmanager` had one kind of reader: an adapter, asked for
the packages it can prove, which searches wherever its manager is known to keep
things. That leaves a gap the mapping rules make visible. A library somebody
copied into the source tree is found by §19.2 strategy 6, which walks up from a
used file until it meets a marker — and for such a library the marker is its
`LICENSE` and nothing else. The component is found and its boundary is right,
and then it is named after its directory and left blank: no version, no
supplier, no purl, three findings saying so. What states them is usually lying
in the very directory that was just resolved.

Readers therefore come in two kinds now. An adapter enumerates and searches; an
**enricher** is handed a directory that already stands as a component root and
describes what the files directly in it say. It does not search, does not
descend and does not walk up. It hands back claims and findings — no paths, no
roots — so it cannot add a file to the used set and cannot move a component
boundary; there is nowhere in the signature to say either. Both call sites
exist: on the identity root of every discovered package, and on the root of a
component that only the marker walk found.

The first reader to use this is the bundled-SBOM reader above. The order it
applies in was fixed here — curated configuration above everything, a
`versionFrom` rule the user wrote above any manifest that would answer in its
place, and inside a package a manager owns the rank table of §21.1. One limit
is deliberate: a component keeps its directory name even where a manifest
beside it states another, because the name settles before the files are grouped
and changing it there would move a boundary rather than describe one.

Deviation D33 records the split and the two orderings, which §21 does not
provide for.

### Contradictions are now reported instead of being settled in silence

The architecture promises that when two strategies disagree, the higher-priority
one wins and the disagreement is reported rather than hidden. Four places kept
only the first half of that promise:

* Two mapping strategies naming different sources for one object computed the
  string `"cmake-file-api vs ninja-buildgraph"`, hung it on the evidence edge and
  told nobody. `OBJECT_SOURCE_MAPPING_CONFLICT` had been reserved for exactly
  this since the first draft of the specification and was never emitted.
* A source two CMake targets both compile — a library and its test binary, the
  most ordinary case there is — was deleted from the target map without a word,
  not even a debug line. The file then loses target ownership and falls through
  to the marker search or the anchor root, so it can end up in a third component
  altogether.
* A directory two package managers both claim stayed with the first adapter
  asked, silently.
* A file two packages both list was given to neither, and said so only to a
  debug log that is off in a normal run.

All four now build the same report: what was disputed, what each side said,
where each value came from, which side was used and why. Where nothing wins —
two targets, two packages — the finding says that outright and names the
strategy the file falls through to, because inventing a winner would be the
guess this tool refuses to make. The first case reports under
`OBJECT_SOURCE_MAPPING_CONFLICT`, the other three under the new
`COMPONENT_MAPPING_CONFLICT`; all four are informational.

Informational deliberately. A lock file and a manifest that differ are normal,
and confidence is not lowered because a second answer existed: §8.7 lists the
reasons a confidence may be downgraded and a disagreement is not among them. The
finding exists so that somebody can look, not to devalue an answer that is right.

Nothing about the resolution changed. The same file lands in the same component
as before, every fixture document is byte-identical, and no test that checks a
mapping had to be touched. What changed is that a run now says where it had to
choose.

### Package metadata now says where each value came from

A package manager's version, licence, supplier and purl were bare strings, and
only the version recorded a source. That worked because, in practice, exactly
one file supplied each value — except for FetchContent, which has two origins
for a version and settled them by which line of code ran last. Nothing said
which origin should win, so nothing could say which one had.

Each of the four values now carries its origin and that origin's rank, the
strongest origin wins, and equally strong origins keep whichever was found
first. The ranking is separate from the confidence the document already
publishes: a manifest can state a version exactly and still describe a revision
that is no longer checked out, so the checkout itself outranks every
declaration. Values that lost are kept rather than dropped, so that a later
release can report the disagreement instead of silently picking a side.

Nothing in the output moves. Every fixture document and findings file is
byte-identical to what the code produced before this change; this is the data
structure the next step needs, put in place on its own so that it can be
reviewed on its own.
`docs/dev/spec.md` §21.1 states the ranking, and deviation D32 says why it was
needed and why the checkout sits above the declarations.

## 0.17.0

### MSVC and Visual Studio builds are supported

MSVC builds using Ninja or Ninja Multi-Config are supported through compiler,
Ninja dependency and linker-map evidence. Visual Studio 17 2022 builds are
supported through MSBuild `.tlog` evidence, including object/source mappings,
headers and link inputs. Use `--config-name` for a multi-config build and
`--path-flavor windows` when analyzing Windows evidence from Linux.

PDB parsing remains out of scope. MSVC header evidence therefore comes from
`/showIncludes`, Ninja dependencies or MSBuild TLogs, and a build may report
`DEBUG_INFO_UNAVAILABLE` where a DWARF-based build would provide debug evidence.

### The introspection allowlist now describes what sbomb can actually do

The allowlist held fifteen command shapes. Three of them were reachable: the
`git` forms a package-manager adapter uses. Everything else was a permission
granted for nothing, the compiler probes included — nothing called those, and
the path rule below had to be loosened before anything could. And
`sbomb generate -v --allow-introspection` printed the whole table, so the log
named commands the run could never start.

Three fallbacks are now wired, each strictly behind the file it replaces. With
the file in place nothing is executed, whatever group is enabled:

* no `compile_commands.json` → `ninja -t commands <deliverable>` for the compile
  lines. A line that does not state its translation unit with an explicit
  `-c <path>` is skipped rather than searched for something source-shaped. The
  object→source mappings it yields are recorded as strategy 2 of §13.2, the
  Ninja build graph, which is where the specification puts that command — the
  evidence dump and the review report would otherwise name a compile database
  that this build directory does not have.
* `build.ninja` silent about an archive → `ninja -t inputs <archive>` for the
  objects it was built from. That answer is transitive, so a nested archive can
  report a member name twice; two candidates are no answer, and such a member
  keeps `ARCHIVE_MEMBERS_UNRESOLVED` instead of being given the wrong object.
* no `toolchains-v1` in the File API reply → the compiler probes for its
  installation directory and its implicit link directories. Not for the implicit
  *include* directories: `-print-search-dirs` reports none, so
  `TOOLCHAIN_LAYOUT_UNKNOWN` still fires and now says what each way can answer.

With the file missing and the group off, the run says which evidence it did not
get, under the identifiers it already had, each with a remediation naming the
group that could have supplied the answer.

A fourth gap is now named that used to be swallowed whole: a Ninja deps log
that cannot be read produced no log line, no finding and no error.
`NINJA_DEPS_UNAVAILABLE` is emitted for the first time — it was specified and
reserved — but with no group behind it, and this is the finding of this pass:
`ninja -t deps` reads the same file sbomb reads, and when it cannot read it, it
*rewrites* it. Measured against ninja 1.11, a log whose header it does not
accept is deleted and a damaged one is truncated. A tool pointed at somebody's
build directory reads it; it does not repair it. The command is gone from the
allowlist with the rest. The finding is only raised for a Ninja build; a
Makefiles tree has no deps log to miss.

Seven shapes are removed rather than left idle: `cmake --version`,
`cmake -E capabilities`, `ninja --version`, `ninja -t deps`,
`git status --porcelain`, `dpkg -S <path>` and `rpm -qf <path>`, and with them
two whole groups — `build.introspection.cmake` and
`build.introspection.osPackages` are now unknown configuration keys, and
`--allow-introspection=cmake` and `=osPackages` end the run instead of enabling
anything. A File API reply is written while CMake configures, and configuring is
a build command, so there was never a permitted fallback for the cmake group to
be. The dirty state already comes from the `-dirty` suffix of `git describe`,
which runs anyway.

The `osPackages` group promised the distribution package behind a system
library, and nothing was behind it: no system-library adapter, and no way to
build one from those two shapes. Measured on Ubuntu 24.04, `dpkg -S` names a
package and an architecture — no version, no supplier — so the component it
could have produced would still carry `UNKNOWN_VERSION` and `MISSING_SUPPLIER`;
and the system path it would be asked about lies outside every anchor a runner
is given, so the call would be refused before it started. Nothing a run reports
changes: a distribution library already came out with `UNKNOWN_VERSION`,
`MISSING_SUPPLIER` and `UNKNOWN_PURL`, and still does. The gap was never silent
and is no quieter now. `policy.systemLibraries` is untouched; it decides
inclusion, not origin.

Deviations D29 and D30 have the reasoning and the conditions for their
return.

One rule was loosened to make the compiler group reachable at all: a compiler
probe no longer requires an absolute compiler path to lie inside a registered
anchor, only to exist. The old rule refused `/usr/bin/cc` while permitting the
bare name `cc`, which PATH resolves to the same binary — it turned down the
exact statement and accepted the vague one. Path *arguments* are unchanged.

The review report gained an `introspection` line per executed command under
`== Run ==`, listing the argv and nothing else — a duration would break the
byte-for-byte guarantee. A run that started no process says so.

Two consequences worth expecting. A run with `--allow-introspection` can now
find evidence a run without it does not, so two runs over one build directory
with different groups produce different SBOMs; that is the point, and it was
already true of the `git` group. And a build with no File API reply, run with
`--allow-introspection=compiler`, gains a `toolchain:` anchor it did not have,
which changes the canonical identity of the files beneath it and therefore which
of them reach the document.

### `versionFrom` now reads what it promised to read

`components[].versionFrom` accepted `"git"` and `"commit"`, and neither ever
asked git. The first checked whether a `.git` directory existed and then
returned the *directory path* as the version; the second returned the constant
`0.0.0-git.000000000000`. Both reported success, so both would have suppressed
the `UNKNOWN_VERSION` finding that exists to say a version could not be
established — a placeholder published as a fact is the one thing this tool must
not do.

Worse, the rule list never arrived. It was read from a field of the component
that nothing outside the tests ever filled, so `versionFrom` had no effect at
all, `header:` included. The list is now passed in from the configuration where
it is written.

`"git"` runs `git describe --tags --always --dirty` at the component root and
`"commit"` runs `git rev-parse HEAD`, both through the introspection gateway
and only with `--allow-introspection=git`. Without that group neither rule is
attempted and no value appears; `UNKNOWN_VERSION` then names the missing
permission instead of leaving the reader to wonder. A tag from a modified
working tree is published with `VCS_DIRTY` beside it, because such a version
does not identify the content it names. The check that a component is a
checkout is now git's answer rather than a `.git` *directory*, so submodules and
linked worktrees — which carry a `.git` file — resolve like anything else.

Two runs over the same build can now disagree when the checkouts differ. That
is the point: the answer describes the tree that was built from.

### `build.dir` is optional

The configuration file no longer has to name the build directory. `--build-dir`
already says which directory to read, and a configuration shared across
`build/debug`, `build/release` and the rest should not have to repeat whichever
one is current.

What `build.dir` does is easy to misread, so the documentation now says it:
`--build-dir` is where sbomb reads, `build.dir` is what the build root is
*called* — the name every file identity under it is anchored against. Left out,
that name comes from the CMake File API, which is the build system's own answer
and the portable one. Set to something the evidence does not record, it
re-anchors files and changes which of them reach the document.

The `policy` section of the documentation also gained what it was missing: a
table of what actually differs between the four profiles, and one line per gate
saying when it fails.

### A package now knows every directory it lives in, and vcpkg proves its files

A package used to know exactly one directory, and everything that did not lie
under it belonged to somebody else. For FetchContent that directory is
`_deps/<name>-src`, while every file CMake generated for the package — a header
written by `configure_file`, the libraries built from the checkout — is in
`_deps/<name>-build`. Such a file matched no package at all and came out as the
manufacturer's own code. A package now carries a list of directories, and both
of those are on it. The first one remains the identity: the anchor, the
component root, the licence file and every `git` question still refer to the
checkout, so a version is never read out of a build tree. Only that first root
becomes an anchor, because a package has one key and a second one would name a
package that does not exist.

vcpkg had the worst version of the same problem and the best evidence to fix it
with. It merges every port into one triplet tree — all headers in `include/`,
all libraries in `lib/` — so the `share/<name>` directory that is the package
by layout contains none of the files anybody uses. In practice the prefix never
matched: a used vcpkg header fell through to the licence heuristic or to the
build anchor, and `vcpkg.spdx.json`, which states the name, the version, the
purl, the licence and the supplier outright, never reached the file it was
about. vcpkg also writes down every file it installed, one list per package
under `installed/vcpkg/info/`, and that list is now read. A header is no longer
matched against a directory it was never in; it is looked up in the record of
what was installed. Where there is no such list the document is exactly what it
was — the list improves an attribution that works without it. The findings do
change there: a vcpkg package whose files the `share/<name>` prefix never
matches now says so, as the `PACKAGE_NOT_LINKED` below. A list that is there
but breaches a parser bound of §30 is refused whole, with
`INPUT_LIMIT_EXCEEDED` naming it, rather than attributing half a package.

A file two packages both claim goes to neither, the same rule two CMake targets
sharing a source already met: two statements are no statement.

### A dependency that was installed but never linked is now said out loud

`PACKAGE_NOT_LINKED` (info) is new. A package no used file belongs to is
correctly missing from the document — installed is not linked, and only what
the deliverable contains is in the SBOM — but until now it went missing without
a word, and "why is the library I installed not in my SBOM" had no answer
except reading the source. It fails nothing and gates nothing; it says what was
left out and which manager installed it.

## 0.16.0

### `sbomb_enable` takes MAP, DEPFILE and OUTPUT — and they now do something

`MAP` and `DEPFILE` exist for projects whose toolchain file already sets
`-Wl,-Map=` and the link dependency file. They mean *the build already produces
this, here it is*.

Two things were missing for that to work. The module still added its own linker
flag beside the project's, so `-Wl,-Map=` stood on the link line twice and the
command-line order decided which file won. And the path was never passed on:
sbomb looks beside the artifact and nowhere else unless told, so the map was
written and never read — the SBOM lost its archive-member evidence silently,
which is the part that separates it from a repository scan.

Now a named path means the module adds no flag and hands the path to sbomb.

### A named evidence file that is not there is an error

`--map`, `--link-depfile`, `artifacts[].map` and `artifacts[].linkDepfile` used
to fall back to the locations beside the artifact when the path they named did
not exist — silently, exit 0. A path somebody wrote down is a statement, not a
hint, and reading a different file than the one it names puts evidence in the
document that nobody asked for.

It is `CONFIGURED_EVIDENCE_MISSING` and exit code 2 now, the same treatment a
configured artifact that does not exist has always had.

Whether such a path is right cannot be established while CMake is configuring:
a flag can reach the link line through a wrapper, a response file, or an
overridden link rule, and none of that is visible to a module scanning the
flags. So it is checked where the answer is certain — the file exists when the
SBOM is built, or it does not.

## 0.15.0

### A vendored library is a component again

A library copied into the source tree has no `conanfile.txt` and no
`vcpkg.json`, and its `CMakeLists.txt` cannot be read without interpreting
CMake. Nothing marked it, so nothing found it: it fell through to the anchor
root and became part of the manufacturer's own application component. It did
not appear in the SBOM as a component at all, and no finding said so.

A recognized licence file now marks a component boundary. It is an existence
check and not a parse, and a directory carrying its own licence is a distinct
work by convention. The search still stops at the anchor root, so a project's
own top-level licence can never be claimed by a dependency, and the nearest
marker wins, so a library vendored inside another library is split out rather
than hidden in it.

`NOTICE` and `COPYRIGHT` mark nothing. They are attribution material, not a
licence grant.

### The component root no longer depends on what the linker kept

Where a component begins decided where its licence file and its version header
were read from, and it was worked out separately from everything else: the
deepest common directory of the files that were *used*. A library with three
sources in `src/` of which the linker kept one had the root `src/`, so the
`LICENSE` one level up was never opened, and the answer moved when
`--gc-sections` moved it.

The root is a resolved fact now, settled by the same strategy that named the
component: the configured `path`, the package-manager root, the directory the
marker file was found in, or the anchor root. It is published as
`sbomb:component:root`. The common directory of the used files is the last
resort, and taking it emits `COMPONENT_ROOT_UNRESOLVED`, because a guessed root
should not look like a resolved one.

Licences that were NOASSERTION only because the root was too deep now resolve,
which is a change in output for anyone whose dependencies keep their sources in
a subdirectory.

### Components can be mapped by CMake target

`components[].targets` names CMake targets whose sources belong to a component.
The File API states which sources a target owns, so this is the build system's
own answer rather than a path prefix somebody has to keep in step with the
directory layout — useful where a dependency's files are spread over several
directories.

A source two targets both compile stays unmapped and falls through to the next
strategy. The build system said two things; picking one would be a guess.

### `CMakeLists.txt` is not a component marker, and will not be

Section 19.2 listed it. Detecting `project()` means interpreting CMake —
variables, `include()`, macros, `if()`, generated files — and the failure mode
is the wrong one: a false positive invents a component, with an invented
boundary, licence and name. Recorded as deviation D27, with the two signals
that cover the same ground without interpreting anything.

## 0.14.0

### A cached binary is checked again before it is used

`sbomb_fetch_binary` skipped everything once the binary was in the build tree.
The download verified what arrived, but that was some earlier configure: from
the second one on nothing looked at the file at all, so "the download is
checked against SHA256SUMS, and there is no option to skip that" was true of
the first run and of no other.

It is re-hashed now, against the pin where there is one and otherwise against
the `SHA256SUMS` fetched beside it the first time. No network is involved. A
file that no longer matches is discarded and fetched again rather than refused,
because making the caller clean the build tree is a worse answer than fixing
it. So is a file with nothing left to check it against — an unverifiable binary
is not a usable one.

Reading the digest for one asset out of `SHA256SUMS` is one function now,
called by the download path and the cache check alike. The same question asked
by two slightly different regexes is a bug waiting for the day they drift.

### The TLS check can be steered for sbomb alone

`CMAKE_TLS_VERIFY` covers every download a project makes. `SBOMB_FETCH_TLS_VERIFY`
covers ours, and is consulted first, so the two can differ: a project that has
to fetch something else unverified does not have to fetch sbomb unverified as
well. Unset, both, the answer is `ON` — the default does not move.

It is the same shape the CA already had, where `SBOMB_FETCH_TLS_CAINFO` comes
before `CMAKE_TLS_CAINFO`. Until now the pair was lopsided: you could say whom
to trust for sbomb alone, but not whether to check.

The value is read as a boolean and refused when it is not one, naming the
variable and what was expected. `if(${value})` would have been the short way
and the wrong one: a bare string in `if()` is taken as a variable name and
expanded, so a typo would quietly have become "off". An empty
`CMAKE_TLS_VERIFY` is now treated as "not set" rather than passed on, where it
reached `file(DOWNLOAD)` as `missing bool value for TLS_VERIFY` — an error
pointing into this file, for a value the caller left empty.

**Switching it off is never silent.** With nothing pinned it warns, because
`SHA256SUMS` then arrives over the same unverified connection as the binary it
vouches for: the checksum still runs, but it can only show that the two agree,
not who sent them. With `SBOMB_FETCH_SHA256` or `SBOMB_FETCH_SHA256SUMS` set it
says so quietly instead — a pinned digest is the one thing an untrusted
transport cannot supply, and it is what the download is held to.

The documentation said "there is no switch to turn the verification off, and
none is planned". There is one, so that sentence is gone and the section says
what it costs and what to pin instead.

Seven cases run in CI against a self-signed HTTPS server, which is an
intercepting proxy in miniature: verified by default, accepted with the
certificate named, accepted and warned about when off, accepted quietly when
off and pinned, ours winning over CMake's, an empty value not disabling
anything, and a non-boolean refused.

## 0.13.0

### The fetched binary can be verified against something the network did not say

The download has always been checked against the release's `SHA256SUMS`, and
that stays the default. It catches a truncated transfer and a swapped asset,
but it is trust on first use: the list travels beside the file it vouches for,
so whoever could substitute one could substitute the other.

`SBOMB_FETCH_SHA256SUMS` pins the list, which covers every platform with one
value, and `SBOMB_FETCH_SHA256` pins this host's binary — and when the binary
is pinned, `SHA256SUMS` is not fetched at all, because a list downloaded beside
the file can only confirm what the same connection already supplied and cannot
outrank a value that came from elsewhere. Both are the digests the release
already publishes.

A mistyped digest is refused as a mistyped digest, naming the variable and what
was expected. It would otherwise arrive as a checksum mismatch, which reads as
though the download had been tampered with — the one message that must not be
spent on a typo. A mismatch now also says which of the two it was checked
against.

The same applies one level up, to the bundle `FetchContent` pulls, and there
the answer is CMake's rather than ours: `FetchContent` verifies nothing by
default — `TLS_VERIFY` is off unless asked and no digest is checked unless
given — so the documented example now carries `URL_HASH` and `TLS_VERIFY ON`.

### A CA bundle can be named, for networks that intercept TLS

A proxy that re-signs TLS presents its own certificate, and `file(DOWNLOAD)`
with `TLS_VERIFY ON` rejects it: the verification working, not breaking.
`SBOMB_FETCH_TLS_CAINFO` names the CA it re-signs with, and `CMAKE_TLS_CAINFO`,
`SSL_CERT_FILE` and `CURL_CA_BUNDLE` are consulted after it, so a machine
already set up for curl or OpenSSL needs nothing. Which bundle is in use, and
which of the four named it, is printed before the download.

`CMAKE_TLS_CAINFO` is read by both downloads — CMake's own for the bundle, and
sbomb's for the binary — so one setting covers the pair, and the documentation
leads with that rather than with the two separate knobs. It has to be joined by
`CMAKE_TLS_VERIFY=ON`, which is the half that is easy to leave out and silent
when left out: `FetchContent` checks no certificate unless asked, and the CA is
then simply unused.

Naming a CA adds trust rather than replacing it — the system store is still
consulted — so this makes an intercepted connection work without narrowing the
download to one authority. Turning the verification off remains impossible, and
a CA file that does not exist is refused up front rather than as a download
failure per file.

### A failed download says what failed

`sbomb: the release has no SHA256SUMS, so the download cannot be verified` was
printed for *any* failure fetching that file — a claim about the release, made
on the evidence of a refused request, which sent whoever read it to look in the
wrong place. It happened for real: three CI jobs pulled one release at the same
moment, one was throttled, and the build reported a missing file that was there
all along.

libcurl's own message is reported now, as the download of the binary beside it
already did, and a certificate failure with no CA named suggests naming one.
Each download is attempted three times with a growing pause, because a single
refused request is not an answer about anything.

## 0.12.0

### One command installs sbomb

```bash
curl -fsSL https://andste82.github.io/sbomb/install.sh | sh
```

```powershell
irm https://andste82.github.io/sbomb/install.ps1 | iex
```

It takes the latest release for the platform it is running on, verifies it, and
puts it where the shell will find it. `--version` pins a release, `--bin-dir`
chooses where it lands, and `--with-sbom` fetches the release's own CycloneDX
document beside the binary, so the thing you just installed can be audited with
the thing you just installed.

**The checksum check has no off switch.** Not a flag that defaults to on: there
is no flag. A tool whose whole argument is that you should be able to verify
what you were given cannot hand you a binary it did not verify itself. The
digest is compared against the line for *that asset* in `SHA256SUMS`, so a
matching line for some other file proves nothing, and a release carrying no
`SHA256SUMS` is refused rather than installed unchecked.

`latest` is resolved from where `/releases/latest` redirects to, not from the
API. The API is rate limited per IP for unauthenticated callers, which a shared
CI runner or an office behind one address will hit through no fault of its own
— and an installer that fails because somebody else installed too often is not
an installer. The redirect has no such limit and needs no token.

Two smaller refusals. The script never runs `sudo` on your behalf: it takes
`/usr/local/bin` where that is writable and `~/.local/bin` where it is not,
because a script fetched from the network does not get to decide it is root.
And a platform the release does not carry is told so by name, rather than
through a 404 on a URL that could never have existed.

Both scripts are served from GitHub Pages, assembled from the tree by the
`pages` workflow and never edited in place, so the install URL survives a
branch rename and the served copy cannot drift from the repository. Both are
checked before either is published — `sh -n` and `shellcheck` for one, the
PowerShell parser for the other — because a broken install script is worse than
a broken feature: it is the first thing a new user runs.

### CMake fetches sbomb itself

A release now carries a twelfth asset, `sbomb-cmake.tar.gz`, and it is the
whole integration:

```cmake
include(FetchContent)
FetchContent_Declare(sbomb
  URL https://github.com/Andste82/sbomb/releases/download/v0.12.0/sbomb-cmake.tar.gz)
FetchContent_MakeAvailable(sbomb)

add_executable(app src/main.c)
sbomb_enable(TARGET app POLICY lenient)
```

One declaration gives both halves at once: `sbomb_enable`, since CMake
functions are global once defined, and a binary that matches it. Until now the
module was a file to vendor and the binary a thing to install separately, which
is two versions to keep in step and no way to notice when they drift.

The bundle fetches the binary for the **host**, not for the target. sbomb reads
a build tree and runs wherever cmake runs: a firmware project cross-compiling
to bare-metal ARM still needs the binary for the developer's laptop, and
`CMAKE_SYSTEM_PROCESSOR` there names the microcontroller. The download is
checked against the release's `SHA256SUMS`, with no option to skip it for the
same reason the install scripts have none, and lands under `_sbomb/<version>`
in the build tree — renamed into place only once verified, so an interrupted
configure cannot leave a half-written binary that the next run treats as
cached. A path the caller has already put in `SBOMB_EXECUTABLE` wins, and then
nothing is fetched at all.

Fetching happens at `MakeAvailable` rather than inside `sbomb_enable`, so a
configure either has the tool or has failed, and no target is defined that
would fail later for a reason the configure already knew.

The version lives in the asset. The release script substitutes it into the
fetcher while building the bundle and stops if the placeholder survives; a copy
taken from the source tree still carries the placeholder and says so, instead
of guessing which version to download. The archive is deterministic — sorted
members, fixed ownership and mtime — and `SHA256SUMS` covers it like everything
else in the release.

### The CMake module configures once, and says when it was included too late

`sbomb_enable` used to switch on `CMAKE_EXPORT_COMPILE_COMMANDS` itself, and
that is the whole reason the `sbomb-<target>` target had to re-run cmake before
it could generate anything. The generator decides whether to record a compile
command when it processes a target, so setting the variable afterwards — which
is when `sbomb_enable` runs, since a target must exist before it can be named —
reaches the cache and misses the run, and the compile database turns up only on
the *next* configure. It is set at `include(Sbomb)` time now, before any target
is defined, and one configure is enough.

It follows that `include(Sbomb)` belongs above the targets it will be asked
about, and being below them is otherwise silent: the build succeeds, the
document is written, and it is quietly worse because no object could be traced
back to a source. The module warns about it at the moment the include can still
be moved.

On CMake 3.27 and above the File API query is filed with `cmake_file_api()`,
which takes effect in the run that is happening, so the SBOM target has nothing
to prepare and the re-configure is gone. Below 3.27 a query is read only at the
*start* of a run, so it takes effect on the next one — there the target still
re-configures, because a reply that never arrives is not a degraded answer but
no answer: sbomb would know no targets, no anchors and no toolchain.

**A default configuration file, without a cache variable that leaks into
projects that have none.** `sbomb_enable` with no `CONFIG` now uses
`${CMAKE_SOURCE_DIR}/sbomb.json` when that file is really there, and passes
nothing when it is not, because naming a file that does not exist turns a run
which would have worked on defaults into a failure. The cache variable is
called `SBOMB_DEFAULT_CONFIG` and not `SBOMB_CONFIG` on purpose:
`cmake_parse_arguments` leaves `SBOMB_CONFIG` undefined when the caller passed
no `CONFIG`, and an undefined normal variable lets a cache variable of the same
name show through — so a cache `SBOMB_CONFIG` would have been passed as
`--config` exactly as though somebody had asked for it, and every project
without that file would fail at build time on a configuration it never named.

**Linker evidence only where a linker runs.** A static or object library is
archived rather than linked, and an imported target is somebody else's build;
`target_link_options` on either is at best ignored. Those targets are skipped
with a line that says so, rather than appearing to have been given evidence
flags that never took.

### The project's name and version are not written twice

A CMake project already declares both — `project(device VERSION 1.4.2)` — and
sbomb made you say them again in `sbomb.json`. Two places for one fact is a
chance for the two to disagree, and the loader *insisted* on `project.name`, so
there was no way to avoid it.

Both now come from the CMake File API when the configuration gives none. This
is read rather than passed: the values are in the cache reply sbomb already
parses, two lines from where `CMAKE_GENERATOR` and `CMAKE_BUILD_TYPE` are read,
so the manual route gets them as readily as the bundled module and no new
command-line surface exists to keep in step. A flag would also have been a
claim by the caller, and the point of reading it is that it is evidence.

`project.name` is no longer a required field. What a document describes is
still always answered — configuration, then build system, then the deliverable
— just not by insisting the answer be typed out.

**The name only in assembly mode.** §6.1 says the root component of a
single-artifact document is the deliverable, and the deliverable is not the
project: a build of `firmware.elf` describes `firmware.elf` whatever the
enclosing `project()` is called. Taking `CMAKE_PROJECT_NAME` there would have
renamed the root component, and its `bom-ref` with it, in every document whose
configuration named nothing. §6.2 is where `project.name` is the root's, and
that is where it is read.

The version is recorded with its source, so a read version and a curated one
are not the same claim: `CMAKE_PROJECT_VERSION` appears in
`evidence.identity` as `manifest-analysis` with `cmake` as the method's value,
beside conan, vcpkg and fetchcontent. The product's version had carried no
source at all until now.

### The getting-started page works when followed

Checked by building a project against the module rather than by reading it. The
CMake example said `POLICY cra`, which is the release-gating profile: it fails
on `MISSING_SUPPLIER`, `UNKNOWN_LICENSE` and `UNKNOWN_VERSION`, which every
component of an uncurated project trips, and the custom target turns that exit
code into a build error. A reader following the page from the top reached a red
build with no explanation, while two sections further down the same page told
them to start with `lenient`. The example says `lenient` now, and says why the
target fails when the policy does: a policy that cannot stop anything is
decoration.

Three things a reader meets and the page did not mention are in it now — that
the compile database is switched on for them, what the `sbomb-<target>` target
does before generating, and that `sbomb_enable` per target gives one document
per target, where a product made of several deliverables is an assembly
document instead, which is `mode` and `artifacts[]` in the configuration and
not the CMake module. The install section leads with the install script and
keeps the manual route below it, being the same four steps written out.

## 0.11.0

### A version now says where it came from

sbomb has always worked out which source supplied a component's version and how
much that source is worth — a conan manifest, a `git describe`, a macro in a
header, a line somebody typed into the configuration — and then published
neither. `sbomb:version:source` and `sbomb:version:confidence` were in the
catalogue and marked `reserved`: listed, and never written. The only place the
answer surfaced was the human review report, so a consumer reading the document
saw a bare version string with no way to weigh it.

It is now `component.evidence.identity` with `field: "version"`: the value in
`concludedValue`, the confidence as a number, and the source as one method. The
`technique` vocabulary is closed and coarse — three of sbomb's sources are all
`manifest-analysis` — so the exact source stays in the method's `value`, which
is the field that survives the mapping. A source nobody has mapped becomes
`other` rather than the nearest-looking technique, and a version with no
recorded source produces no evidence at all: a claim about how a value was
established is worth less than nothing when it is invented.

`evidence.identity` predates 1.6, so this is written at both specification
versions and the two reserved property names are removed from appendix B.

**Two bugs came out with it.** The `IdentityEvidence` and `Method` types were
already declared, and `canonicalizeBOM` already sorted them; nothing had ever
filled them in, so nothing had ever checked them. `IdentityEvidence.Value`
serialised as `"value"`, which the schema does not have and, with
`additionalProperties: false`, does not allow — the field is `concludedValue`.
And `Method.Confidence` carried `omitempty` although `confidence` is required
on a method, so a method of confidence 0 would have dropped it. Dead structure
is bad enough; dead structure that is wrong hands the bug to whoever uses it
first.

### CycloneDX 1.7 is available, and 1.6 stays the default

`--spec-version 1.7`, or `output.specVersion` in the configuration file, writes
CycloneDX 1.7. Nothing changes for anyone who does not ask: 1.6 remains what
`generate` and `self` write, because BSI TR-03183-2 names it as the minimum and
nothing in 1.7 changes that. Every consumer that reads 1.6 today keeps working;
nobody is moved.

1.7 is additive over 1.6 — 108 definitions against 91, nothing removed, the
same required top-level fields, still JSON Schema draft-07, so deviation D6 is
untouched. The goldens say it plainly: the same build written at both versions
differs in three lines, being `specVersion`, the `sbomb:run:specVersion`
property that records it, and the serial number, which is a digest of the
canonical document and so moves once anything in it does. A document must not
change shape with the version beyond what the version requires, and that pair
of goldens is what enforces it.

One 1.7-only difference exists, behind the version and documented rather than
discovered. `component.evidence.licenses` may mix SPDX expressions with licence
identifiers at 1.7; at 1.6 `licenseChoice` is a choice between a list of
licence objects and a tuple of exactly one expression, which is why
[D19](dev/deviations.md) has to render an observation as identifiers as soon as
there are two of them. Where an observation carries a relation between licences
rather than naming one, 1.7 can now say so beside observations that do not.
Observation yields bare identifiers today, and those are written identically at
both versions, so this lifts the ceiling rather than changing current output.

`sbomb validate` no longer assumes what it is reading. It detects the format
from the document itself and checks it against the schema of the version the
document declares, so a 1.7 file another tool wrote validates as 1.7 — and a
1.7-only field in a document labelled 1.6 now fails, which is the proof the
choice is real. A version this build has no schema for is refused rather than
checked against the wrong one. `sbomb schema --cyclonedx --spec-version 1.7`
prints the schema that check uses.

Both schemas are embedded, which is what lets `validate` check either; half a
megabyte of JSON is the price, and a validator that can only check what this
build happens to emit is not a validator.

Two gaps in the writer seam are closed on the way, because this is the first
release where a writer offers more than one version. `Writer.DefaultVersion()`
states which version is written when the caller has no opinion, rather than
leaving it to a convention about slice order that breaks the first time
somebody reorders one; `sbomwriter.Resolve` is the single place where "no
version given" becomes a version. `sbomwriter.DetectFormat` and the `Detector`
interface are what `validate` uses, and are the seam a second format will
arrive through.

### A standard field beats a property in the sbomb namespace

Where CycloneDX specifies a field for something sbomb records, the specified
field now carries it. Three of the structures 1.7 adds are emitted on that
basis, and one change reaches 1.6 as well.

**The repository URL is an external reference, at both versions.** The code
already said so — "the repository URL belongs in externalReferences", in
`components.go` — and then wrote `sbomb:component:vcsUrl`, because sbomb
emitted no external references at all. It does now, as a reference of type
`vcs`; that type predates 1.6, so the change is not gated on a version and the
1.6 output moved deliberately. `sbomb:component:vcsUrl` is removed from
appendix B rather than left as a name nothing writes.

**`sbomb:component:vcsCommit` and `vcsDirty` qualify that URL**, and 1.7 gives
external references a property bag to put them in, beside the thing they
describe. At 1.6 they stay on the component, which is the only place there is.

**`component.isExternal`** marks a component the target expects to find rather
than to carry. System scope alone is not enough to claim that: a system archive
linked statically ends up inside the artifact, so the mark needs a shared
library among the component's files as evidence that the environment really
does provide it. No `versionRange` goes with it — `DT_NEEDED` records a soname,
and deriving a range from whatever the build host has installed would describe
that host rather than the product.

**`metadata.distributionConstraints.tlp`** is written when `output.tlp` is set,
and never otherwise. Nothing infers it from `--redact-unanchored-paths`: a TLP
marking states what the recipient may do, which redaction does not. There is no
default, because the schema annotates one — an absent constraint has to mean
sbomb was not told, not that the document may travel. Setting it at 1.6, which
cannot carry it, is a usage error rather than a silent omission.

`citations` is still not emitted, and the reason is now a finding rather than
an appetite. `evidence.identity` cannot carry a licence technique: its `field`
enum admits identity fields only, and its `methods[].technique` vocabulary does
not contain the SPDX techniques of §22.3. So `sbomb:license:technique` has no
standard field at either version and stays a property — correctly, since it
records something the standard does not model.

### A prebuilt library's sources are named, not left opaque

Strategy 6 of section 13.2 -- the compilation-unit name in an object's own
debug information -- was specified, the resolver already had a slot for it, and
nothing ever filled it. Every other strategy asks the build system, so an
object the build system does not know about could not be resolved at all: a
static library a vendor ships appeared in the SBOM as an opaque
`libvendor.a(vendor_blob.o)` with `LINKED_OBJECT_SOURCE_UNRESOLVED` beside it.

It reads a member of a static archive as readily as a standalone object, and
only objects no earlier strategy claimed -- opening every object file of a
fifty-thousand-unit build to parse DWARF would cost more than the whole run.
`binfmt.InspectBytes` and the member content the archive parser already had in
hand are what makes the archive case work without unpacking anything to disk.

The corpus gains `p13-prebuilt`, which compiles and archives a source at
configure time so that nothing in `build.ninja`, `compile_commands.json` or any
depfile records how it was made. It is the first fixture where strategies 1 to
5 all fail.


### The property catalogue is checked too

Appendix B lists the `sbomb:` properties a document may carry, and nothing
checked it. Eleven were written into documents with no catalogue entry, so a
consumer meeting `sbomb:go:moduleSum` had nowhere to look it up; thirty-nine
were catalogued and never written.

`tools/propertydoc` does for properties what `tools/findingsdoc` does for
findings: emitting one the appendix does not define fails the build, and
`docs/properties.md` is generated from the appendix and marks each entry
`emitted` or `reserved`. Deviation D26; two catalogue entries are renamed to
the names documents actually carry.

`docs/properties.md` is new user documentation: what the properties are for,
how to read a licence answer from the four that describe it, and the three BSI
TR-03183-2 properties every component gets.


### `sbomb schema` describes the configuration the tool actually reads

The published schema was written by hand and had drifted: it named five of the
eleven sections the loader accepts and set `additionalProperties: false`, so it
rejected `schemaVersion`, `output`, `anchors`, `discovery`, `components` and
`manifests` — every documented example failed against the document the tool
hands out, and `docs/configuration.md` pointed readers at it. A wrong schema is
worse than none, because it is machine readable and therefore believed.

It is derived from the Go types now (deviation D24), so it and the loader
cannot disagree about what a valid file is. A test validates every committed
configuration against it and checks that it refuses what the loader refuses.

`tools/docexamples` runs every documented configuration through the loader
(D25). It found one on its first run: the documentation described an artifact
role `firmware`, which the loader has never accepted — `firmware` is the
CycloneDX type that the `bootloader`, `image` and `filesystem` roles produce.
Both checks are in the gate and in CI.


### The specified command line and the real one are the same list again

The specification described 43 flags and 20 existed. Nothing was silently
wrong — an absent flag is refused — but a normative table twice the size of the
tool is not a reference anybody can use.

Seven are built, each mirroring a setting the configuration file already had, so
that a one-off run against somebody else's build tree needs no file written
first: `--source-dir`, `--mode`, `--config-name`, `--map`, `--link-depfile`,
`--image-manifest`, `--evidence-dump`.

Nine are removed from the specification rather than built (deviation D22):
`--hash-alg`, `--jobs`, `--log-level`, `--log-format`, `--absolute-paths`,
`--keep-raw-evidence`, `--compile-commands`, `--buildgraph`, `--depfile-mode`.
Seven stay specified and absent, each named with the feature it waits on.

`sbomb generate` also stops writing into a directory it does not own without
being asked: the evidence dump still defaults to `<build-dir>/evidence.json`,
because that is where `explain` looks, but `--evidence-dump` moves it and
`--evidence-dump=off` suppresses it (deviation D23).


### A typo in a policy gate is no longer ignored

The specification promises that a typo cannot silently disable a policy gate,
and the documentation repeats it. It held only for top-level keys:
`{"policy": {"failOnMisingHash": true}}` loaded without complaint and the gate
stayed off — the one failure a configuration file must not have. Loading now
refuses an unknown field at every level of the document (deviation D21). This
is stricter than before and can reject a file that used to load; a file it
rejects was one whose author believed something that was not happening.

### Configuration keys that did nothing are gone, and one is wired

`output.reproducible` was parsed and never read, so a project asking for
reproducible output got a timestamp and a random serial number. It works now.
It belongs in the file as well as on the command line because reproducibility
is a property of a project, not of an invocation.

`output.hashAlgorithms`, `generators[]`, `components[].cdxType` and
`components[].upstream` are removed rather than implemented — deviation D20
gives the reason for each, and the specification is amended. `output.format`
and `output.specVersion` stay and are now checked against the one value each
admits, instead of being accepted and ignored.


### The user documentation describes the tool that exists

The README documented a dozen flags that were never implemented --
`--source-dir`, `--mode`, `--spec-version`, `--jobs`, `--log-level`, `--map`
and more -- and omitted most of the ones that are. All three user documents
were rewritten against the actual command line, configuration and behaviour,
and every example in them was run.

`docs/architecture.md` is new: how the evidence chain works, what backs each
step, and where sbomb refuses to guess, with diagrams. The README says in three
sentences how sbomb relates to Syft and its kin, because anyone who finds it
will ask.

Several configuration keys turned out to be accepted and then ignored --
`output.*`, `generators[]`, `components[].cdxType` and `.upstream`. They are
listed as such in `docs/configuration.md` rather than described as if they
worked.


### smoke-test runs again

`release: published` never fired it: GitHub does not start workflows from
events created with the default `GITHUB_TOKEN`, which is what
`gh release create` uses. So the check that downloads a published binary and
runs it has not run on any release yet. `release.yaml` calls it now, after
publishing, which leaves no gap for either failure mode this has had.

### A skill for cutting a release

`.claude/skills/release` records the whole sequence: how the version is decided
from the changes, the gate, the local five-target build, the tag, and what to
verify afterwards -- together with the five things that have gone wrong before,
each of which cost a release.

## 0.10.0

### A file with two licences in it says so

- The commonest reason a licence file resolved to nothing was that it holds
  *two* licences: "dual licensed under MIT or Apache-2.0" is two complete texts
  one after the other. Compared as a whole the file is neither, so every
  technique returned nothing — while both licences were plainly there. Of 142
  real licence files, 18 were of this shape and 15 more held one licence with
  other material around it.
- sbomb now records which licence texts a file contains as
  `component.evidence.licenses`, and leaves `component.licenses` at NOASSERTION
  with the new reason `license-composition-unresolved`. Whether both apply or
  the recipient may choose is written in the prose between them; reading that
  would be the keyword heuristic the specification forbids. The finding names
  the licences, so a reviewer knows what to decide, and curating
  `components[].license` fills in the conclusion beside the evidence that
  supports it. Deviation D19; section 22.7 gains the reason code.
- Of the 51 files no whole-file technique resolved, 23 now carry licence
  evidence.

### Licences with a filled-in copyright holder are recognized

- The digest table of section 22.3 technique 2 only ever matched a verbatim
  text, and a real licence file is rarely verbatim: `github.com/google/uuid`
  writes "Neither the name of **Google Inc.**" where SPDX writes "the copyright
  holder", and bullets its clauses instead of numbering them. Unmistakable to a
  person, invisible to a hash. **All three of this tool's own dependencies
  failed**, which is why the release script asserted their licences by hand.
- sbomb now matches against the SPDX `standardLicenseTemplate`, which declares
  in the licence list itself which spans may vary and, as a regular expression,
  what into. Measured over 142 distinct real licence files: 32 matched by
  digest before, 55 more match now. The release script no longer curates
  anything -- every dependency's licence is derived from the vendored text.
- It is not the similarity matching section 22.7 forbids: no score, no
  threshold, exact outside the declared spans. It is a fourth technique where
  the specification said three, so it is recorded as deviation D18 and section
  22.3 is amended. The binary grows from 5.17 MB to 6.21 MB; the templates are
  decompressed only after a digest lookup has missed.
- Each component now carries `sbomb:license:technique`, so a reviewer can tell
  a declared identifier from a digest match from a template match.
- Optional blocks in a template nest, and closing an outer one on an inner
  one's marker truncated it silently: GPL-2.0 and LGPL-3.0 matched nothing at
  all. They are reported now as an ambiguity naming both `-only` and
  `-or-later`, which the licence text genuinely does not distinguish.
- A deprecated identifier is used only when nothing current matched, so
  `GPL-2.0` no longer contradicts `GPL-2.0-only`.
- **An `SPDX-License-Identifier:` tag could swallow the following line.** The
  expression's character class admitted `\s`, so a tag above a copyright
  statement yielded `MIT\nCopyright (c) 2009` as the licence. Found by a test
  written for the template work.

### macOS builds

A release now carries darwin/amd64 and darwin/arm64 as well, each with its own
SBOM, and the composite action resolves them on a macOS runner. They cost
nothing to produce: the tool is `CGO_ENABLED=0` and only reads files, so it
cross-compiles without an SDK or a macOS host. They are not signed or
notarized, which the release notes say.

### smoke-test could never have passed on a tag

It triggered on the same tag push as `release`, so it downloaded a release the
other workflow had not created yet. v0.9.0 is the first release there has ever
been, and it failed with a 404 while `release` was still building. It runs on
`release: published` now, which fires when `gh release create` returns.

And once it got that far it failed again, for the second reason nothing had
ever exercised: this repository is private, so an unauthenticated download of a
release asset answers 404 -- indistinguishable from a missing tag. The
composite action takes a `token`, defaulting to `${{ github.token }}`, and
downloads with `gh` when it has one.

Past that, the two platforms produced different documents -- correctly. The
path flavor defaults to the host's and the flavors differ in case sensitivity,
so comparing bytes across platforms only means something with it pinned, which
is what `scripts/determinism-check.sh` has always done and the smoke test did
not. The action takes a `path-flavor` now.

## 0.9.0

### Regenerating the fixture corpus is a no-op again

- Two runs of `tools/fixtures/regen.sh` over unchanged sources rewrote around
  150 files, which makes a real corpus change impossible to review. Five causes
  were ours and are fixed: the File API index filename carried the configure
  wall clock, `.ninja_deps` carried each output's modification time, parallel
  builds reordered that log, the GNU PE linker stamped a link time into every
  `.exe`, and GCC drew a fresh random seed for the LTO sections.
- Three projects still move and the toolchain is why in each case: CMake orders
  a target's dependency list unstably, the LTO map names GCC's temporary
  objects, and Conan gives a locally built package a random cache folder.
  Deviation D17 records what was measured.
- `tools/fixtures/check-reproducible.sh` regenerates twice and fails on any
  difference outside those three, which it names rather than pattern-matches.
- `tools/fixtures/regen.sh --only <toolchain>[/<project>]` regenerates one
  toolchain or one pair, because verifying that a regeneration is a no-op means
  running one and a full corpus takes minutes.
- `--redact-unanchored-paths` is now tested against all three outputs at once.
  Section 30.7 requires it of the SBOM, the findings JSON and the review report
  equally; that it held was assumed rather than checked.

### A release describes itself, from evidence

- `sbomb self <binary>` writes a CycloneDX document for a Go executable from
  the module record its linker embedded: every module linked in, at the version
  and with the `go.sum` hash that reached the artifact. It reads the binary and
  nothing else -- no subprocess, no network, no source-tree scan -- so it works
  on a cross-compiled binary for a platform the host cannot run.
- Every released binary now ships that document beside it, and the release
  workflow re-validates each one from the published file. This closes deviation
  D16: the previous self-SBOM was generated from a compile database the release
  script wrote on the spot naming one Go file, which is the guessing this tool
  exists to refuse.
- Licence evidence comes from a vendor directory, but only for modules whose
  vendored version matches what the binary records -- a vendor tree from
  another commit would otherwise hand the wrong licence to the right component
  and look exactly as confident as a correct answer. `--license
  <module>=<SPDX>` curates what exact text matching cannot recognize, is marked
  as curated rather than detected, and is reported as a conflict if the licence
  text contradicts it.
- **The tool did not build for Windows.** `internal/limits` used
  `syscall.O_NOFOLLOW`, which does not exist there, so every cross-compile to
  windows/amd64 failed -- including the one in the release script. The
  no-follow open is platform-split now: the kernel enforces it where it can,
  and where it cannot the check precedes the open and the remaining race is
  documented rather than hidden.

### Bounded parsers, and fuzzing for the newest ones

- `internal/limits` holds the four bounds of section 30 in one place. Eighteen
  files each had their own before, which is how they came to disagree about
  what "the maximum line length" is.
- `--max-input-size` and `--strict-symlinks` exist. The first refuses a file
  before allocating for it; the second refuses a path whose final component is
  a symbolic link, with `O_NOFOLLOW` so the kernel decides rather than a check
  that something can race.
- Six new fuzz targets, fourteen in total, covering everything phases 6 and 7
  added. Two defects on the first run: the response-file tokenizers replaced
  every non-UTF-8 byte with U+FFFD, so a Latin-1 or code-page path would have
  entered the SBOM under a name matching no file; and `#include ""` produced an
  empty path that was then identified as a file.

### The smoke test checks the release, not itself

`action-smoke` fed the released binary a `compile_commands.json` naming
`README.md` as a compiler input and a linker map whose contents were the word
`map`, then asserted that the output file was not empty. An SBOM with no
components would have passed. A step before it ran the whole end-to-end suite
whose output nothing used.

It is `smoke-test` now and uses the evidence this repository already commits.
The released binary runs against `gcc-ninja/p02-static` and has to produce
exactly `main.c`, `crypto.c` and `crypto.h` -- and not `unused.c`, which is
compiled into an archive the linker never extracts. Both platforms run
`--reproducible` and a third job checks they produced the same bytes, so the
published Linux and Windows binaries are held to the same answer.

The composite action gained `build-dir` and `reproducible` inputs. It could
only ever read the workspace root, which is rarely where a build directory is.

### A release workflow, and a release build that works

Nothing published a release. `scripts/release.sh` produced the artifacts
locally and no workflow ever called it, so no release existed, and the
composite action -- which downloads a release asset and verifies its checksum
-- could only ever answer 404. That is what `action-smoke` has been reporting.

`release.yaml` runs on a `v*` tag: it checks that the build is reproducible,
builds the three targets, verifies that the binary reports the tag it was built
from, checks the checksums cover every artifact, and publishes the release. It
is the only workflow with write access; the other three now say `contents: read`
explicitly.

Two defects surfaced while making it work. `scripts/release.sh build` failed
every time: the self-SBOM it generated tripped the default policy, `sbomb`
returned exit 3, and `set -e` aborted before the checksums were written. And
the release binary reported `sbomb v0.8.0` where every development build
reported `sbomb 0.8.0`, so the tag prefix reached `metadata.tools` in the SBOM.

The fabricated self-SBOM is gone rather than fixed in place; see deviation D16.

Workflow files are `.yaml` now, including the composite action.

## 0.8.0 - 2026-09-06

Roadmap phase 7 is complete: sbomb reads what package managers recorded, so a
dependency Conan, vcpkg, FetchContent or CPM installed becomes its own
component with the manager's name, version, purl and licence -- without a line
of curated configuration. Git submodules are component boundaries, and package
and image manifests make what a firmware image contains part of the SBOM.

Two corrections in this release matter more than the new adapters. Licence
detection matched 1 of 160 real licence files and now matches 93. And section
garbage collection and the LTO confidence downgrade, shipped in 0.7.0 with unit
tests only, are exercised against real linker output -- which is how three
defects in them came out.

What 1.0.0 still needs is the hardening of phase 8: the performance budget of
section 31 measured rather than assumed, the parser limits of section 30 as one
policy, and a self-SBOM produced from evidence rather than fabricated.

### A findings catalogue that cannot drift

`docs/findings.md` explained how findings work and named none of them. It now
carries the whole catalogue, generated by `tools/findingsdoc` from appendix A of
the specification and annotated with which identifiers this build actually
emits -- 40 of 52 -- so a reserved one cannot be mistaken for something a run
might report.

The generator cross-checks three sets that have to agree: what the
specification defines, what the code emits, and what the documentation lists.
On its first run it found four identifiers the code emits and appendix A never
defined, including `WEAK_EVIDENCE`, whose gate `failOnWeakEvidence` appears in
three profile tables. They were added to the specification; see deviation D15.
`go run ./tools/findingsdoc --check` runs in CI.

### Documentation split by audience

`docs/` now holds what someone running sbomb on their own build needs: getting
started, the configuration format, what findings mean and how to waive them,
the GitHub action, Windows, and this changelog. Everything that is only
relevant to working on sbomb moved to `docs/dev/`: the specification, the
milestone plan and phase plans, the recorded deviations, the open questions and
the dependency rationale. Both directories gained an index.

`docs/dev/sbomb-spec-v3.1.md` is now `docs/dev/spec.md`: the version belongs in
the document, not in a filename that every reference has to be updated for.

The universal gate was stated in two places that had already drifted apart --
the milestone index listed four commands, the one actually run has nine. It is
stated once now, in `docs/dev/README.md`, which is what CI points at.

### Package managers, introspection and response files (roadmap phase 7)

- `internal/adapters/pkgmanager` implements strategy 2 of section 19.2: a
  dependency a package manager installed becomes its own component, named and
  versioned by the manager rather than by a directory layout. The FetchContent
  adapter is the first, and it works with introspection off -- the tag and the
  repository come from the populate script CMake generates -- and improves with
  it, where the checkout's own git metadata reports the exact describe output
  and a dirty tree. Version confidence follows section 20.3, the purl is the
  generic form of section 20.4 carrying repository and commit, and the licence
  comes from the dependency's own file. No supplier is invented: section 20.5
  forbids deriving one from a repository host.
- Adapters never add a file to the used set. Discovery stays evidence-based, so
  a dependency that was populated but never linked does not appear.
- Conan and vcpkg adapters. Conan is read from the CMakeDeps files: the
  version from `<name>-config-version.cmake`, the package root from the
  per-configuration data file, and the licence Conan copied into the package.
  vcpkg is read from the SPDX document it writes per package, which states the
  name, the version, the licence and the purl outright.
- Package managers now register anchors of their own (section 21), which is
  what makes a `bom-ref` portable: a Conan cache path contains a random
  component, so without an anchor the identity of every file in an installed
  dependency would differ from machine to machine.
- Package and image manifests are evidence (section 18). What a manifest names
  as an input to an image or a package reaches the SBOM; what merely sits in the
  same directory does not, which is the distinction section 18 exists to draw.
  A `generatedFrom` entry links a generated asset to what produced it, and a
  generated asset that names nothing reports
  `MISSING_GENERATOR_INPUT_EVIDENCE` instead of having an input guessed for it.
  The CMake install manifest is read as a manifest kind of its own.
- `includeAssets` decides something. It was settable from three places and read
  from none.
- Git submodules are component boundaries (strategy 3 of section 19.2), read
  from `.gitmodules` because that is where the project declares them. Without
  introspection the boundary and the repository URL are known and the version
  is reported missing, since `.gitmodules` records neither a tag nor a commit
  and section 20.1 forbids guessing one; with `--allow-introspection=git` the
  checkout answers for itself. A submodule that nothing links does not become a
  component: section 19.4 lets git metadata describe a component but never
  expand the used-file set.
- Licence resolution follows section 22.2 in order: an SPDX identifier in a
  used file, then what the manager declared or placed in the package, then a
  licence file found by walking the component root.


- `internal/exec` is the only place sbomb can start a process. It carries the
  fixed allowlist of section 9.2, exact argument shapes with named slots, no
  shell, an environment reduced to `PATH`, a 30 second timeout, a 64 MiB output
  bound, path arguments validated against the registered anchors, and a log
  record per invocation. Off by default; enabled by `--allow-introspection`,
  `--allow-introspection=<groups>` or the `build.introspection` block.
- `internal/respfile` implements section 9.3: recursive `@file` expansion with
  a depth limit of 8 and a 64 MiB budget, and the two quoting rule sets --
  GNU, where a backslash escapes, and MSVC, where it does not unless it
  precedes a quote. The choice follows the toolchain the build evidence named,
  not the host, so a Windows path in a response file keeps its separators. The
  compile-database and Makefiles adapters had each grown their own expander;
  both now use this one, which is how they gained the MSVC rules and the size
  bound.

### Section garbage collection and LTO, verified against real toolchain output

Both were implemented in 0.7.0 but covered by unit tests only: no fixture
project built with `--gc-sections` or `-flto`, so `SECTION_GC_EXCLUDED` never
fired across the whole corpus. Two new corpus projects close that, and doing so
uncovered three defects in the implementation.

- Retention was decided from `LOAD` lines, and GNU ld writes one for every
  input it opens, including the ones it discards entirely. The memory map's
  placement lines are what say a section was kept; the map parser now reads
  them.
- Retention counted every section, including `.debug_*`, `.comment` and a
  zero-length `.eh_frame`. None of those reach the image, so no object in a
  build with debug information was ever fully discarded. Decided over
  image-contributing sections now; see deviation D12.
- `sectionGarbageCollection=exclude` removed the object but left the source it
  was the only chain to, because reachability was computed before the
  exclusion. The exclusion now breaks the chain, which is what discarding an
  object means.

`SECTION_GC_INFO_UNAVAILABLE` was also testing for evidence edges that are
never created, so it fired whenever the mode was on. It now reports what it
claims to: that the link evidence enumerates only one of the two halves.

### License detection worked on 1 file in 160

Normalization dropped every line beginning with `copyright`, which is not a
normalization at all: it depends on where the source wrapped its lines. The
Apache-2.0 text wraps "copyright notice that is included in or attached to the
work" onto its own line, so the clause was deleted and no digest could ever
match. The official SPDX text wraps the same words differently, so the two
sides disagreed even though both used the same function.

Only actual copyright *statements* are ignored now, recognized by what follows
the keyword -- a year, a `(c)` or `©`, or an unfilled SPDX placeholder -- so
the result no longer depends on line wrapping. Measured against 160 real
licence files found on the build host, detection goes from 1 match to 93.
Regenerating the digest table changed 86 of its 698 entries, which is how many
official texts contained a wrapped `copyright` line of their own.

## 0.7.0 - 2026-09-06

First numbered version. Seven of the nine roadmap phases are complete: the tool
produces an evidence-based, schema-validated, CRA-field-complete CycloneDX 1.6
document and gates on it, with header evidence taken from DWARF and dependency
files. What 1.0.0 still needs is adapter breadth -- package managers, packaging
and images, an SDK adapter -- and the performance budget of section 31.

sbomb is released under the MIT license.

### Header evidence in full

- DWARF line tables are the primary header source and dependency files the
  fallback, selected by `--header-evidence` / `policy.headerEvidence` in the
  three modes of section 4.4. Headers that DWARF narrowing removes are counted
  per component in the review report and listed by `--report-chains all`, so
  the narrowing is auditable instead of silent.
- Headers are classified into the seven classes of section 14.4 using the
  implicit include directories the toolchain reports through `toolchains-v1`,
  not a hardcoded path list. An unclassifiable header is included and flagged.
- Unity builds are detected and their constituent sources recovered by parsing
  the generated aggregation file's `#include` directives, which section 17.1
  permits explicitly, with the dependency file as fallback
  (`UNITY_SOURCE_UNRESOLVED` when neither works).
- Precompiled headers are handled per section 14.5: the aggregation header and
  its source are transient build artifacts, headers the build forces in are
  annotated `sbomb:evidence:header:viaPch` and carry medium confidence, and
  `--pch-headers=exclude` removes those that no compilation unit shows using,
  reporting `PCH_HEADERS_EXCLUDED` with a count.
- Link-time optimization downgrades object-to-source confidence by one level
  with reason `lto` (section 17.3), recorded in `attributes.confidenceDowngrades`
  as section 8.7 requires. `LTO_ATTRIBUTION_DEGRADED` is emitted when no debug
  information is available to attribute the result.
- `--section-garbage-collection` acts: `annotate` marks a fully discarded
  object `sbomb:evidence:link:fullyDiscarded` and downgrades its confidence,
  `exclude` removes it and reports `SECTION_GC_EXCLUDED`. An object counts as
  fully discarded only when the evidence enumerates both retained and discarded
  sections, so partial information can never remove a file.

#### Defects this uncovered

- The DWARF adapter had never produced a single header. It walked line
  *entries* and recorded their file, but a header that contributes only
  declarations produces no line entry; section 11.4 asks for the line-table
  *file table*, which does name it. The adapter was also not reachable from the
  binary at all.
- `ScopeOfPath` was being handed canonical identities instead of paths in the
  node-materialization path, which re-anchored `project:crypto.c` against the
  build root and recorded its scope as `build`. Visible in the Makefiles golden,
  where two project sources carried `sbomb:component:scope: build`.
- The fixture corpus never harvested the generated unity and precompiled-header
  files, so neither construct could be tested against real generator output.

### The policy model does its job

- All 27 options of section 33.1 exist and can be set from the configuration
  file or from a CLI flag, with the precedence of section 32.2: CLI flag over
  policy profile over configuration file over built-in default. One table maps
  a flag, a configuration key and the field it sets, so the three cannot drift
  apart. An invalid value is an error, not a silently ignored setting.
- The `host-linux` overlay and `--profile-overlay` exist. An overlay changes
  scope only, never a gate.
- Scope options are applied before output, as section 33.3 requires, and every
  exclusion is counted and reported. Toolchain and system components hang under
  a synthetic `build-environment` component rather than appearing as product
  dependencies (section 24.2).
- New findings give the remaining gates something to act on: `WEAK_EVIDENCE`,
  `MISSING_HEADER_DEPENDENCY_EVIDENCE`, `UNKNOWN_HEADER_CLASS`,
  `PREBUILT_LIBRARY_UNMAPPED`, `SECTION_GC_INFO_UNAVAILABLE`, and staleness
  detection from section 27.3.
- The review report has the nine sections of section 34: run metadata,
  deliverables, counts by kind and strength, components with their version and
  license provenance, unresolved items, staleness, findings by severity with
  waived ones separated, the policy verdict, and evidence chains selected by
  `--report-chains`.

### Fixed

- The `policy` block of the configuration file was read and then ignored
  entirely. Its fields are now pointers, so that a configuration can turn a
  profile gate off rather than only on.
- The review report embedded the directory the run read from, which put a
  temporary path into the golden file on every run.

### The CRA fields

- Files are mapped to components by the priority chain of section 19.2:
  curated `components[]` entries, then the nearest ancestor directory carrying
  a package manifest, then the anchor root, then an explicit `unknown:`
  component that is flagged for review. Which strategy decided a mapping is
  recorded in `sbomb:component:detectedBy`.
- Components carry a version, supplier, purl and license when an authorized
  source supplies one, and a finding when none does: `UNKNOWN_VERSION`,
  `MISSING_SUPPLIER`, `UNKNOWN_PURL`, `UNKNOWN_LICENSE`,
  `MISSING_COMPONENT_HASH`, `UNKNOWN_COMPONENT`. Nothing is inferred from a
  directory name, and a supplier is never derived from a repository host.
- License resolution follows section 22.2 and stays inside the component root,
  as section 22.1 requires. A disagreement between configuration and the
  component's own files keeps the curated value, records the other in
  `sbomb:license:conflictingValue` and reports `LICENSE_CONFLICT` rather than
  resolving it silently.
- `tools/spdxgen` generates the embedded license table from the official SPDX
  list: 698 digests of normalized license texts, with current identifiers
  preferred over deprecated ones. `--check` detects drift, and CI reports it
  without blocking.

### Fixed

- `componentmap.MapFile` always reported a match, answering "unknown" when no
  rule applied. That made curated configuration the only mapping strategy that
  could ever run, because no later strategy was ever reached.
- Hashing resolved a file identity as if it were a filesystem path, so
  `project:main.c` was looked up relative to the working directory and nothing
  was ever hashed. The caller now supplies the identity-to-path mapping.
- Hashing runs on a bounded worker pool with order-independent results, as
  section 23 requires; it was sequential.
- The findings JSON used Go field names instead of the normative keys of
  section 26.1, so a consumer looking for `id` or `severity` found neither.
- `UNANCHORED_FILE` was reported once per mention of a path rather than once
  per file.

### A document a consumer can use

- The SBOM now has a root component in `metadata.component` describing the
  deliverable, grouping components the files belong to, and a dependency
  cascade in which every `bom-ref` appears exactly once, even when it depends
  on nothing (section 28.5). `bom-ref` values follow the scheme of section
  28.4, with the normative `slug()` normalization.
- Every component carries the three properties BSI TR-03183-2 requires:
  `sbomb:cdx:archiveProperty`, `sbomb:cdx:executableProperty` and
  `sbomb:cdx:structuredProperty`, derived from the file class (section 1.5(3)).
- Documents are validated in two layers before the temporary file is renamed
  into place (section 32.5): the official CycloneDX 1.6 JSON Schema, embedded
  with `go:embed`, and the semantic checks a schema cannot express. Either
  layer failing is exit code 4.
- Discovery hands a format-neutral `sbomwriter.Document` to a registered
  writer (section 36.1). It carries no `bom-ref` strings and no CycloneDX
  property names; the writer derives both.
- Added `sbomb validate --input <file>` and `sbomb evidence --build-dir <dir>`,
  and `sbomb schema --cyclonedx` prints the embedded schema.
- `vendor/` is committed and `go build -mod=vendor` is verified in CI, so a
  build needs no network (section 37.3). `docs/dev/dependencies.md` records what
  each direct dependency does and what removing it would cost.

### Fixed

- The dependency-closure check compared the component references against
  themselves and therefore proved nothing. It now checks that every reference
  has an entry in `dependencies[]`, as section 28.5 requires.
- Hashes were recorded under the algorithm name `sha256`, which CycloneDX does
  not accept; the schema layer caught it on its first run. The spelling is now
  `SHA-256` in both the inventory dump and the SBOM.
- `pathmodel.Slug` did not implement the normalization of section 28.4: it
  neither lowercased nor replaced characters outside `[a-z0-9._-]`.
- Internal annotations that discovery leaves on a file no longer reach the
  document; only the property catalogue of appendix B does.

### The output is derived from the evidence graph

- Final deliverables are resolved per section 5: configured artifacts win, and
  automatic discovery is limited to installed executable targets reported by
  the CMake File API, never to the newest or only binary in the build tree.
  Debug byproducts such as `app.pdb` are not deliverables.
- Link evidence is read per section 11.2 with deviation D1: the linker
  dependency file names what the link consumed, the map names which archive
  members were extracted, and a Makefiles `link.txt` reconstructs the link
  command when neither exists.
- Extracted archive members are traced to the build-tree object they were
  archived from, so a member the linker never extracted has no path to the
  artifact and does not appear (section 12).
- Objects are resolved to sources through the strategies of section 13.2, and
  headers are attached from the Ninja deps log and Makefiles dependency output.
- The used-file set is now what is reachable from a deliverable. The same
  project built with `gcc-ninja`, `gcc-make`, `clang-ninja`, `arm-none-eabi`
  and `mingw-w64` yields the same three files, and `unused.c` -- compiled into
  the archive but never extracted -- appears in none of them.
- Graph invariants are checked before anything is written; a violation is an
  internal error with exit code 70.

### Fixed

- The linker map parsers were unusable against real map files. They scanned
  every line for anything containing a file extension, so GNU ld linker-script
  wildcards such as `*crtbegin.o(.ctors)` and lld section placements such as
  `foo.o:(.text)` were reported as archive members, and a single member was
  reported once per section it contributed. The parsers are now section-aware:
  the archive-member block, the as-needed block, the discarded-section block
  and the memory map are each read for what they actually contain, and lld's
  input column is parsed as a column. Sniffing now distinguishes GNU ld from
  gold by the memory map, which recent binutils is the only way to tell apart.
  `LOAD linker stubs`, which GNU ld writes for ARM veneers, is no longer
  recorded as a file.
- The Ninja deps log parser never stripped the NUL padding from path records:
  its trim condition was already false on entry. Every path whose length was
  not a multiple of four carried a trailing NUL, so header evidence never
  matched anything.
- Findings about the build no longer carry the directory the run happened to
  read from, which put a temporary path into every golden file.
- `LINKED_OBJECT_SOURCE_UNRESOLVED` is no longer reported for the C runtime
  startup objects, which section 24.1 excludes from the SBOM anyway.
- Paths that an adapter resolved against the directory being read are mapped
  back to the logical build root before being identified, so evidence from the
  Makefiles adapter anchors the same way as evidence from a map.
- `evidence.json`, which is sbomb's own output, was committed into the fixture
  corpus; the determinism script now works on a copy.

### Anchors and scope

- Added the section 7 anchor model: a registry with the registration order of
  section 7.4, longest-prefix matching at path-segment boundaries,
  case-sensitive matching under the POSIX flavor and case-insensitive under
  Windows, and the `abs` fallback with an `UNANCHORED_FILE` finding.
  `--redact-unanchored-paths` replaces unanchored identities with a digest.
- `toolchain:` anchors are registered from `toolchains-v1`, `sysroot:` from the
  cache or a `--sysroot` compile flag, and `extern:`/`sdk:`/`pkg:` from the
  configuration's `anchors[]`.
- Files are classified by origin scope and carry `sbomb:component:scope`.
  Toolchain and system files are excluded from the SBOM by default per section
  24.1, using the compiler-reported implicit include and link directories
  rather than a hardcoded path list. The dynamic loader in `/lib64` is covered
  by a conventional-root fallback, because no compiler reports that directory.
- Relative paths are now resolved against the directory they were recorded
  against -- a compile database entry against its `directory` field -- instead
  of being left unanchored.
- Identity uses the logical build path from the evidence (section 7.6) rather
  than the directory the evidence happens to be read from.

### Fixed

- `cmakeapi.ParseReplyDir` could not read a real reply directory. It expected
  the filenames `codemodel-v2.json`, `cache-v2.json` and `toolchains-v1.json`,
  while CMake writes content-addressed names listed in `index-*.json`, and it
  read `targets[]` from the codemodel although target detail lives in one file
  per target. It now follows the index, loads each target file, and exposes the
  source and build roots, install rules, link fragments and the implicit
  include and link directories. Reply filenames are rejected unless they are
  plain names, so a crafted index cannot read outside the reply directory.

### Fixture corpus

- The golden corpus is now generated from real toolchain output.
  `tools/fixtures/regen.sh` configures and builds five CMake projects for
  `gcc-ninja`, `gcc-make`, `clang-ninja`, `arm-none-eabi` and `mingw-w64`,
  then harvests only build evidence. Builds run under the sentinel roots
  `/__fixture_src__` and `/__fixture_build__`, so binary evidence
  (`.ninja_deps`, DWARF) carries portable paths natively.
- The previous corpus contained placeholder text such as
  `link trace for gcc-13/p02-static` in place of linker output.
- Toolchain directories were renamed to describe the build configuration
  rather than a compiler version: `gcc-13`/`gcc-12` to `gcc-ninja`,
  `gcc-12-make` to `gcc-make`, `clang-17` to `clang-ninja`. The hand-written
  `portable` fixture was replaced by real `gcc-ninja/p02-static` evidence plus
  `testdata/config/portable.json`.

### Fixed

- The Makefiles adapter resolved every object to `compiler_depend.ts` instead
  of its source. `looksLikeSource` was a blocklist that accepted any
  prerequisite that was not an object, and repeated `build.make` rules for one
  object overwrote an already resolved source. Source classification is now an
  allowlist of the compiler inputs in section 14.6, and the first resolved
  source per object wins.
- The tool version was hard-coded in three places with three different values
  while `scripts/release.sh` injected a fourth. All of them now read
  `internal/buildinfo.Version`, which release builds override via `-ldflags`.
- A global `-v` before a subcommand was appended to the subcommand's arguments
  and rejected as unknown, so `sbomb -v explain ...` failed. Verbosity is now
  parsed once and passed down.
- Tests wrote `evidence.json` into the committed corpus. They now operate on a
  copy via `testutil.CorpusBuildDir`.

### Added

- `.github/workflows/ci.yml` runs the universal gate (build, vet, test,
  gofmt), the race detector, the corpus checks and the end-to-end CMake test
  on every push and pull request. Previously only the determinism script ran.
- Golden files can be regenerated with `go test ./cmd/sbomb -update`, and test
  binaries pin the reported tool version so releases do not rewrite them.

### Removed

- `internal/findings`, an unused duplicate of `domain.Finding` whose
  `IsWaived` always returned false.
- `internal/adapters/linkers/{gnuld,gold,lld,msvc}`, four eleven-line packages
  that called `mapparser.Parse` with a fixed format string. The `msvc` one also
  contradicted milestone 18 being parked.
- Two `init()` functions that existed only to silence unused imports, and the
  unused `cyclonedx.versionString`.
