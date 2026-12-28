#!/bin/sh
set -eu

duration=${1:-60s}
failed=
script=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
cd "$(dirname "$script")/.."

# The list below is written by hand, and four targets were once missing from
# it. A target that is not listed stops the script before anything runs.
defined=$(find cmd internal tools test -name '*_test.go' -exec grep -h '^func Fuzz' {} + | wc -l)
listed=$(grep -c '^run \./' "$script")
if [ "$defined" -ne "$listed" ]; then
	echo "fuzz-all.sh lists $listed fuzz targets, the code defines $defined" >&2
	exit 1
fi

run() {
	package=$1
	name=$2
	echo "== $package $name"
	# One failure must not keep the targets after it from running.
	go test "$package" -run '^$' -fuzz="^${name}$" -fuzztime="$duration" || failed="$failed $package:$name"
}

run ./internal/adapters/depfiles FuzzParse
run ./internal/adapters/linkers/mapparser FuzzParse
run ./internal/adapters/ninja FuzzParseFile
run ./internal/adapters/ninja FuzzParseDeps
run ./internal/adapters/compiledb FuzzParse
run ./internal/adapters/cmakeapi FuzzParseReplyDir
run ./internal/adapters/binfmt FuzzInspect
run ./internal/config FuzzLoad
run ./internal/policy FuzzLoadWaivers

# Added with the parsers of roadmap phases 6 and 7. All of them read a file
# from somebody else's build tree, which section 30 calls untrusted input.
run ./internal/respfile FuzzTokenize
run ./internal/respfile FuzzExpand
run ./internal/generate FuzzUnityIncludes
run ./internal/generate FuzzPCHIncludes
run ./internal/adapters/pkgmanager FuzzDiscover
run ./internal/adapters/binfmt FuzzInspectBytes
run ./internal/testutil FuzzLoadFixtureManifest
run ./internal/adapters/manifest FuzzParse

# The readers of the package-manager lock files, each one written here rather
# than vendored, each one handed a file out of somebody else's build tree.
run ./internal/adapters/pkgmanager FuzzIDFLock
run ./internal/adapters/pkgmanager FuzzIDFManifest
run ./internal/adapters/pkgmanager FuzzCPMLock

# The manifest a Zephyr workspace declares and the config that names it. The
# manifest decides where a component root lies, so a path out of it is joined
# onto this machine's filesystem, and both are read by the reader written here.
run ./internal/adapters/pkgmanager FuzzWestManifest
run ./internal/adapters/pkgmanager FuzzWestConfig

# The image manifest an embedded-Linux distribution build wrote about its image.
# It comes out of no build tree this tool has ever seen, and both of its formats
# are read by a parser written here.
run ./internal/adapters/pkgmanager FuzzDistroManifest

# The pkg-config file a distribution installs beside a system library. It comes
# out of a sysroot this tool did not build, and what it decides is not only a
# version but which component a file belongs to.
run ./internal/adapters/pkgmanager FuzzPkgConfig

# The copyright extractor of section 22.10. It reads the first 64 KiB of every
# used file and of every retained licence artifact -- somebody else's source
# tree, which section 30 calls untrusted input -- and what it stores has to be
# a verbatim substring of what it was handed.
run ./internal/license FuzzCopyright

# The remaining manifest readers of the package managers, and the reader of
# the command list Ninja prints.
run ./internal/adapters/pkgmanager FuzzCMSISPack
run ./internal/adapters/pkgmanager FuzzMesonWrap
run ./internal/adapters/pkgmanager FuzzRootManifests
run ./internal/adapters/compiledb FuzzParseNinjaCommands

if [ -n "$failed" ]; then
	echo "fuzzing found a failure in:$failed" >&2
	exit 1
fi
