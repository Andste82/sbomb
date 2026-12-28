package generate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/example/sbomb/internal/domain"
	"github.com/example/sbomb/internal/limits"
)

// Section 7.6: a link that leads out of every anchor is not read, and the run
// says so. The refusal used to leave the hash out without a word.
func TestALinkOutOfEveryAnchorIsReported(t *testing.T) {
	dir := t.TempDir()
	project := filepath.Join(dir, "project")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "outside.c")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(project, "link.c")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	files := []domain.UsedFile{{ID: domain.FileID{Anchor: "project", RelPath: "link.c"}}}
	hashed, findings := hashUsedFiles(files, map[string]string{"project:link.c": link}, []string{project},
		limits.Config{}, NewLogger(0, os.Stderr), nil, nil, &Counters{})
	if len(hashed[0].Hashes) != 0 {
		t.Errorf("the link was followed out of the project: %v", hashed[0].Hashes)
	}
	if len(findings) != 1 || findings[0].ID != "MISSING_FILE_HASH" || findings[0].Subject.Ref != "project:link.c" {
		t.Errorf("findings = %+v, want one MISSING_FILE_HASH for project:link.c", findings)
	}
}
