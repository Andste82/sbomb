package inventory

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/example/sbomb/internal/digest"
	"github.com/example/sbomb/internal/domain"
	"github.com/example/sbomb/internal/pathmodel"
)

// InventoryFile is the JSON-serializable representation used for --inventory-dump.
type InventoryFile struct {
	Canonical  string              `json:"canonical"`
	Class      string              `json:"class"`
	Hashes     map[string]string   `json:"hashes,omitempty"`
	SizeBytes  int64               `json:"sizeBytes,omitempty"`
	Missing    bool                `json:"missing,omitempty"`
	Component  string              `json:"component,omitempty"`
	Properties map[string][]string `json:"properties,omitempty"`
}

// InventoryComponent is the minimal stable component listing for inventory dumps.
type InventoryComponent struct {
	ID     string `json:"id"`
	BomRef string `json:"bomRef,omitempty"`
	Name   string `json:"name,omitempty"`
	// LicenseArtifacts are the licence and notice files retained per section
	// 22.9, ordered by (kind, file).
	LicenseArtifacts []InventoryLicenseArtifact `json:"licenseArtifacts,omitempty"`
}

// InventoryLicenseArtifact records one retained licence artifact (section
// 22.9). The bytes are deliberately absent: the digest pins them exactly and
// stays reviewable in a diff, which a line of embedded base64 would not, and
// the bytes themselves reach the document and the attribution outputs.
type InventoryLicenseArtifact struct {
	Kind      string `json:"kind"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	SizeBytes int    `json:"sizeBytes"`
	// DetectedID and Technique are empty for a notice or a copyright file,
	// which section 22.2 no longer consults, and for a licence text that none
	// of the techniques of section 22.3 recognized.
	DetectedID string `json:"detectedId,omitempty"`
	Technique  string `json:"technique,omitempty"`
}

// InventoryDump is the stable, CycloneDX-independent inventory document.
type InventoryDump struct {
	SchemaVersion int                  `json:"schemaVersion"`
	Files         []InventoryFile      `json:"files"`
	Components    []InventoryComponent `json:"components,omitempty"`
}

// HashAlgorithmSHA256 is the CycloneDX spelling of the default algorithm.
const HashAlgorithmSHA256 = digest.SHA256

type HashOptions struct {
	// Anchors are the directories a symbolic link may lead into. A link whose
	// target lies in none of them is not read (section 7.6). They are given
	// as they appear in the evidence and may themselves lie behind a link.
	Anchors              []string
	AllowUnanchoredReads bool
	// Resolve maps a file identity to where its bytes can be read. A canonical
	// identity such as "project:main.c" is not a filesystem path, so without
	// this nothing can be hashed.
	Resolve func(domain.FileID) string
	// Jobs bounds the worker pool. Section 23 requires hashing to be
	// parallelized and its results to be order-independent.
	Jobs int
	// Observe is handed the bytes of every file that was read, with the
	// identity they belong to. Hashing already has the whole file in memory
	// when it computes the digest, so a caller that needs to look at content
	// -- the copyright extraction of section 22.10 does -- pays no second
	// read and no second pass over the tree (decision Q9).
	//
	// It is called from the worker pool and MUST be safe for concurrent use.
	// It is called once per readable file and never for one that could not be
	// read. This package learns nothing about what the caller looks for: that
	// is the layering of section 35, and the reason this is a callback rather
	// than a licence-shaped option.
	Observe func(domain.FileID, []byte)
	// Digests are the algorithms computed beside SHA-256, over the same
	// bytes and in the same read. The caller learns which ones the document
	// needs from the writer; this package learns only their names. A name
	// the digest table does not know is ignored, so the caller checks first.
	Digests []string
}

// readFile is the one read of the hashing pass. It is a variable so that a
// test can record which paths a run opens: section 22.10 claims extraction
// adds no I/O, and a claim about reads that nothing counts is not a claim.
var readFile = os.ReadFile

// MergeUsedFiles collapses duplicate file evidence records into a single inhabited record.
func MergeUsedFiles(files []domain.UsedFile) []domain.UsedFile {
	if len(files) == 0 {
		return nil
	}
	byKey := make(map[string]*domain.UsedFile)
	order := make([]string, 0, len(files))
	for _, f := range files {
		key := f.ID.Canonical()
		if existing, ok := byKey[key]; ok {
			if existing.Class == "" {
				existing.Class = f.Class
			}
			if existing.ComponentID == "" {
				existing.ComponentID = f.ComponentID
			}
			if existing.Hashes == nil && len(f.Hashes) > 0 {
				existing.Hashes = make(map[string]string, len(f.Hashes))
			}
			for alg, hash := range f.Hashes {
				if hash == "" {
					continue
				}
				if existing.Hashes == nil {
					existing.Hashes = map[string]string{}
				}
				existing.Hashes[alg] = hash
			}
			if existing.SizeBytes == 0 && f.SizeBytes != 0 {
				existing.SizeBytes = f.SizeBytes
			}
			existing.Missing = existing.Missing || f.Missing
			if f.Properties != nil {
				for k, values := range f.Properties {
					if existing.Properties == nil {
						existing.Properties = make(map[string][]string)
					}
					if _, ok := existing.Properties[k]; !ok {
						existing.Properties[k] = nil
					}
					for _, v := range values {
						if !containsString(existing.Properties[k], v) {
							existing.Properties[k] = append(existing.Properties[k], v)
						}
					}
				}
			}
			continue
		}
		clone := f
		if clone.Properties == nil {
			clone.Properties = map[string][]string{}
		}
		if clone.Hashes == nil {
			clone.Hashes = map[string]string{}
		}
		byKey[key] = &clone
		order = append(order, key)
	}
	if len(order) == 0 {
		return nil
	}
	sort.Strings(order)
	out := make([]domain.UsedFile, 0, len(order))
	for _, key := range order {
		out = append(out, *byKey[key])
	}
	return out
}

// HashUsedFiles computes SHA-256 hashes for all readable file records and marks missing files.
func HashUsedFiles(files []domain.UsedFile) []domain.UsedFile {
	return HashUsedFilesWithOptions(files, HashOptions{})
}

func HashUsedFilesWithOptions(files []domain.UsedFile, options HashOptions) []domain.UsedFile {
	jobs := options.Jobs
	if jobs <= 0 {
		jobs = runtime.NumCPU()
	}
	if jobs > len(files) {
		jobs = len(files)
	}
	out := make([]domain.UsedFile, len(files))
	if len(files) == 0 {
		return out
	}

	// Resolved once here: it costs a walk over the path, and the answer is the
	// same for every file.
	options.Anchors = resolveAnchors(options.Anchors)

	// Results are written to a fixed index, so the output order does not
	// depend on which worker finished first.
	indexes := make(chan int)
	var group sync.WaitGroup
	for worker := 0; worker < jobs; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for i := range indexes {
				out[i] = hashOne(files[i], options)
			}
		}()
	}
	for i := range files {
		indexes <- i
	}
	close(indexes)
	group.Wait()
	return out
}

func hashOne(file domain.UsedFile, options HashOptions) domain.UsedFile {
	clone := file
	clone.Properties = cloneStringMap(file.Properties)
	if clone.Properties == nil {
		clone.Properties = map[string][]string{}
	}
	clone.Hashes = map[string]string{}

	unreadable := func() domain.UsedFile {
		clone.Missing = true
		clone.Hashes = nil
		clone.Properties["finding"] = appendUnique(clone.Properties["finding"], "MISSING_FILE_HASH")
		return clone
	}

	path := canonicalFilePath(clone.ID, options)
	if path == "" {
		return unreadable()
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return unreadable()
	}
	// A link is a path whose resolved location differs from where it says it
	// is. On Windows EvalSymlinks also expands short names and takes the
	// disk's case, so the path is put in that form before the two are
	// compared; otherwise every file below a short-named directory counted as
	// a link out of its anchor.
	resolved, err := filepath.EvalSymlinks(path)
	isSymlink := err == nil && !samePath(resolved, longPath(path))
	if err != nil || (isSymlink && !options.AllowUnanchoredReads && !withinAnchor(resolved, options.Anchors)) {
		return unreadable()
	}
	data, err := readFile(path)
	if err != nil {
		return unreadable()
	}
	clone.SizeBytes = info.Size()
	sum := sha256.Sum256(data)
	for _, name := range options.Digests {
		if name == HashAlgorithmSHA256 {
			continue
		}
		if value, known := digest.Compute(name, data); known {
			clone.Hashes[name] = value
		}
	}
	if options.Observe != nil {
		// After the digest, not before it. The intent is that nothing is
		// observed that was not also hashed, and calling it here satisfies
		// that just as well -- while a callback that wrote into the slice
		// could otherwise change the digest this run publishes, silently,
		// from a package that has no business deciding what a file hashes to.
		options.Observe(clone.ID, data)
	}
	// CycloneDX names the algorithm "SHA-256"; the inventory dump and the
	// SBOM must agree on one spelling (section 28.6).
	clone.Hashes[HashAlgorithmSHA256] = hex.EncodeToString(sum[:])
	return clone
}

// resolveAnchors puts the anchors in the form EvalSymlinks gives the files that
// are compared with them. An anchor behind a link -- /var on macOS, a home
// directory on another disk -- otherwise contains none of its own files. On
// Windows the same call expands an anchor registered as C:\Users\RUNNER~1. An
// anchor that is not on this host has no file to compare and stays as it is.
func resolveAnchors(anchors []string) []string {
	out := make([]string, 0, len(anchors))
	for _, anchor := range anchors {
		if anchor == "" {
			// Abs would turn it into the working directory.
			continue
		}
		absolute, err := filepath.Abs(anchor)
		if err != nil {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
			absolute = resolved
		}
		out = append(out, absolute)
	}
	return out
}

// withinAnchor reports whether a resolved path lies in one of the anchors,
// which resolveAnchors has prepared.
func withinAnchor(path string, anchors []string) bool {
	cleanPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	for _, anchor := range anchors {
		// filepath.Rel already ignores case on Windows.
		rel, err := filepath.Rel(anchor, cleanPath)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !pathmodel.IsAbsolute(rel) {
			return true
		}
	}
	return false
}

// BuildInventoryDump converts a file set into the stable machine-readable inventory dump format.
func BuildInventoryDump(files []domain.UsedFile, components []domain.Component) InventoryDump {
	merged := MergeUsedFiles(files)
	ordered := make([]InventoryFile, 0, len(merged))
	for _, f := range merged {
		entry := InventoryFile{
			Canonical:  f.ID.Canonical(),
			Class:      string(f.Class),
			Hashes:     map[string]string{},
			SizeBytes:  f.SizeBytes,
			Missing:    f.Missing,
			Component:  f.ComponentID,
			Properties: cloneStringMap(f.Properties),
		}
		for alg, hash := range f.Hashes {
			// A digest computed only because the chosen writer asked for it
			// is left out: the dump must not move when the serialization
			// does (WriteDump).
			if digest.OnRequest(alg) {
				continue
			}
			entry.Hashes[alg] = hash
		}
		ordered = append(ordered, entry)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Canonical < ordered[j].Canonical })

	componentEntries := make([]InventoryComponent, 0, len(components))
	for _, c := range components {
		componentEntries = append(componentEntries, InventoryComponent{
			ID: c.ID, BomRef: c.BomRef, Name: c.Name,
			LicenseArtifacts: licenseArtifactEntries(c.LicenseArtifacts),
		})
	}
	// Section 40 orders components by bom-ref. A bom-ref is the writer's to
	// derive (section 36.1), so a component handed here straight out of
	// discovery carries none, and the id is what is left to order by. Both
	// keys are compared, in that order, so the document says the same thing
	// whether or not a writer has been through it.
	sort.Slice(componentEntries, func(i, j int) bool {
		if componentEntries[i].BomRef != componentEntries[j].BomRef {
			return componentEntries[i].BomRef < componentEntries[j].BomRef
		}
		return componentEntries[i].ID < componentEntries[j].ID
	})

	return InventoryDump{SchemaVersion: 1, Files: ordered, Components: componentEntries}
}

// licenseArtifactEntries renders the retained artifacts of one component. The
// order is section 29's -- (kind, file) -- and it is imposed here rather than
// trusted, because the dump is what inventory correctness is asserted against
// and a caller that assembled a component by hand has no such guarantee.
func licenseArtifactEntries(artifacts []domain.LicenseArtifact) []InventoryLicenseArtifact {
	if len(artifacts) == 0 {
		return nil
	}
	entries := make([]InventoryLicenseArtifact, 0, len(artifacts))
	for _, artifact := range artifacts {
		entries = append(entries, InventoryLicenseArtifact{
			Kind:       artifact.Kind,
			File:       artifact.File.Canonical(),
			SHA256:     artifact.SHA256,
			SizeBytes:  len(artifact.Bytes),
			DetectedID: artifact.DetectedID,
			Technique:  artifact.Technique,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Kind != entries[j].Kind {
			return entries[i].Kind < entries[j].Kind
		}
		return entries[i].File < entries[j].File
	})
	return entries
}

// WriteDump serializes the inventory dump of section 40 to path. The format is
// the tool's own and is independent of the CycloneDX writer on purpose: it is
// what inventory correctness is asserted against, so it must not move when a
// serialization does.
func WriteDump(path string, files []domain.UsedFile, components []domain.Component) error {
	encoded, err := json.MarshalIndent(BuildInventoryDump(files, components), "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(encoded, '\n'), 0o600)
}

// DetectStaleness checks for timestamp violations where a source or header is newer than the artifact.
// DetectStaleness compares file and artifact timestamps (section 27.3).
// Resolve maps identities to readable paths, exactly as in HashOptions.
func DetectStaleness(files []domain.UsedFile, artifacts []string, buildID string, resolve func(domain.FileID) string) ([]domain.Finding, error) {
	_ = buildID
	findings := make([]domain.Finding, 0, len(files))
	for _, f := range files {
		if f.Class == "" || !isSourceLike(f.Class) {
			continue
		}
		filePath := canonicalFilePath(f.ID, HashOptions{Resolve: resolve})
		if filePath == "" {
			continue
		}
		info, err := os.Stat(filePath)
		if err != nil {
			continue
		}
		for _, artifact := range artifacts {
			artInfo, err := os.Stat(artifact)
			if err != nil {
				continue
			}
			if info.ModTime().After(artInfo.ModTime()) {
				findings = append(findings, domain.Finding{
					ID:       "STALE_BUILD_EVIDENCE",
					Severity: domain.SeverityError,
					Subject:  domain.Subject{Kind: "file", Ref: f.ID.Canonical()},
					Message:  "Source file is newer than the build artifact",
					Detail: map[string]any{
						"source":         f.ID.Canonical(),
						"artifact":       artifact,
						"source_mtime":   info.ModTime().UTC().Format(time.RFC3339),
						"artifact_mtime": artInfo.ModTime().UTC().Format(time.RFC3339),
					},
					Evidence: []string{artifact},
				})
				break
			}
		}
	}
	return findings, nil
}

func classifyFile(path string, generated bool) domain.FileClass {
	lower := strings.ToLower(filepath.ToSlash(path))
	switch {
	case strings.HasSuffix(lower, ".o"), strings.HasSuffix(lower, ".obj"):
		return domain.FileClassObject
	case strings.Contains(lower, ".so") || strings.HasSuffix(lower, ".dylib") || strings.HasSuffix(lower, ".dll"):
		return domain.FileClassSharedLibrary
	case strings.HasSuffix(lower, ".a"), strings.HasSuffix(lower, ".lib"):
		return domain.FileClassArchive
	case strings.HasSuffix(lower, ".h"), strings.HasSuffix(lower, ".hh"), strings.HasSuffix(lower, ".hpp"), strings.HasSuffix(lower, ".hxx"):
		if generated {
			return domain.FileClassGeneratedHeader
		}
		return domain.FileClassHeader
	case strings.HasSuffix(lower, ".c"), strings.HasSuffix(lower, ".cc"), strings.HasSuffix(lower, ".cpp"), strings.HasSuffix(lower, ".cxx"), strings.HasSuffix(lower, ".c++"):
		if generated {
			return domain.FileClassGeneratedSource
		}
		return domain.FileClassSource
	default:
		return domain.FileClassUnknown
	}
}

// canonicalFilePath maps a file identity to where its bytes can be read. An
// identity is not a path -- "project:main.c" names no file -- so the caller
// supplies the mapping; the fallback exists only for callers that still work
// with plain paths.
func canonicalFilePath(id domain.FileID, options HashOptions) string {
	if options.Resolve != nil {
		return options.Resolve(id)
	}
	if id.RelPath == "" {
		return ""
	}
	if pathmodel.IsAbsolute(id.RelPath) {
		return id.RelPath
	}
	return filepath.Clean(id.RelPath)
}

func isSourceLike(cls domain.FileClass) bool {
	switch cls {
	case domain.FileClassSource, domain.FileClassGeneratedSource, domain.FileClassHeader, domain.FileClassGeneratedHeader:
		return true
	default:
		return false
	}
}

func containsString(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

func appendUnique(values []string, item string) []string {
	if containsString(values, item) {
		return values
	}
	return append(values, item)
}

func cloneStringMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		if v == nil {
			out[k] = nil
			continue
		}
		cp := make([]string, len(v))
		copy(cp, v)
		out[k] = cp
	}
	return out
}
