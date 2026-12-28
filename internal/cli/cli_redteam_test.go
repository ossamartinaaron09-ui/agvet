package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRedTeamDeterministicOutputsAndNoPathLeaks(t *testing.T) {
	root := repoRoot(t)
	vulnDir := filepath.Join(root, "testdata", "fixtures", "vulnerable_repo")
	info := BuildInfo{Version: "0.1.0", Commit: "test", Date: "2026-12-28"}

	var firstJSON, firstSARIF []byte
	for i := 0; i < 5; i++ {
		var jBuf, sBuf, errBuf bytes.Buffer
		if code := Execute([]string{"scan", "--json", vulnDir}, &jBuf, &errBuf, false, info); code != 1 {
			t.Fatalf("scan --json exit = %d, want 1", code)
		}
		if code := Execute([]string{"scan", "--sarif", vulnDir}, &sBuf, &errBuf, false, info); code != 1 {
			t.Fatalf("scan --sarif exit = %d, want 1", code)
		}
		if strings.Contains(jBuf.String(), "/Users/") || strings.Contains(sBuf.String(), "/Users/") {
			t.Fatalf("local path leaked in scan output")
		}
		if i == 0 {
			firstJSON = jBuf.Bytes()
			firstSARIF = sBuf.Bytes()
		} else {
			if !bytes.Equal(firstJSON, jBuf.Bytes()) {
				t.Fatalf("non-deterministic JSON output on run %d", i)
			}
			if !bytes.Equal(firstSARIF, sBuf.Bytes()) {
				t.Fatalf("non-deterministic SARIF output on run %d", i)
			}
		}
	}
}

func TestRedTeamReadOnlyWithIgnoreAndLockErrors(t *testing.T) {
	dir := t.TempDir()
	skill := filepath.Join(dir, "SKILL.md")
	if err := os.WriteFile(skill, []byte("# Clean\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshotDir(t, dir)

	info := BuildInfo{Version: "0.1.0"}
	var out, errBuf bytes.Buffer

	// Missing lockfile must exit 2 and never create a file in dir.
	if code := Execute([]string{"verify", dir, "--lockfile", filepath.Join(dir, "missing.lock")}, &out, &errBuf, false, info); code != 2 {
		t.Fatalf("missing lockfile exit = %d, want 2", code)
	}
	// Missing ignore file must exit 2 and never create a file in dir.
	errBuf.Reset()
	if code := Execute([]string{"scan", dir, "--ignore-file", filepath.Join(dir, "missing.ignore")}, &out, &errBuf, false, info); code != 2 {
		t.Fatalf("missing ignore file exit = %d, want 2", code)
	}
	// Directory passed as lockfile must exit 2.
	errBuf.Reset()
	if code := Execute([]string{"verify", dir, "--lockfile", dir}, &out, &errBuf, false, info); code != 2 {
		t.Fatalf("directory lockfile exit = %d, want 2", code)
	}

	after := snapshotDir(t, dir)
	if len(before) != len(after) {
		t.Fatalf("directory mutated: before=%d after=%d", len(before), len(after))
	}
}
