package walk

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRedTeamSymlinkLoopAndEscapeSkipped(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "SKILL.md"), []byte("sk-proj-TEST_ONLY_OUTSIDE_SECRET_1234567890"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "AGENTS.md"), []byte("# Safe\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "SKILL.md"), filepath.Join(root, "SKILL.md")); err != nil {
		t.Fatal(err)
	}

	entries, err := Discover(Options{Root: root})
	if err != nil {
		t.Fatalf("Discover failed on symlink tree: %v", err)
	}
	if len(entries) != 1 || entries[0].RelPath != "AGENTS.md" {
		t.Fatalf("expected only AGENTS.md (symlinks skipped), got %+v", entries)
	}
}

func TestRedTeamSymlinkedIgnoreFileNotFollowed(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret_ignore"), []byte("*.md\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "SKILL.md"), []byte("# Skill\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret_ignore"), filepath.Join(root, ".agvetignore")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	entries, err := Discover(Options{Root: root})
	if err == nil {
		for _, e := range entries {
			if e.RelPath == "SKILL.md" {
				return
			}
		}
		t.Fatalf("symlinked .agvetignore outside root was followed and hid SKILL.md")
	}
}

func TestRedTeamMatcherDoubleStarDoS(t *testing.T) {
	m := NewMatcher()
	m.Parse([]byte("**/**/**/**/**/**/**/**/**/never_matches\n"), "")

	start := time.Now()
	got := m.Match("a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/q/r", false)
	elapsed := time.Since(start)

	if got {
		t.Fatalf("unexpected match")
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("exponential glob backtracking detected: took %v", elapsed)
	}
}
