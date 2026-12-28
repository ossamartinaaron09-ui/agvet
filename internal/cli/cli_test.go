package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var updateGolden = flag.Bool("update", false, "update golden test files")

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestVersionHelpAndErrors(t *testing.T) {
	info := BuildInfo{Version: "0.1.0", Commit: "abc1234", Date: "2026-12-28"}

	var out, errBuf bytes.Buffer
	if code := Execute([]string{"version"}, &out, &errBuf, false, info); code != 0 {
		t.Fatalf("version exit code = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "agvet 0.1.0 (commit abc1234, built 2026-12-28)") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if code := Execute([]string{"help"}, &out, &errBuf, false, info); code != 0 {
		t.Fatalf("help exit code = %d, want 0", code)
	}

	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{}, &out, &errBuf, false, info); code != 2 {
		t.Fatalf("empty args exit code = %d, want 2", code)
	}

	errBuf.Reset()
	if code := Execute([]string{"unknown"}, &out, &errBuf, false, info); code != 2 {
		t.Fatalf("unknown cmd exit code = %d, want 2", code)
	}

	errBuf.Reset()
	if code := Execute([]string{"scan", "--json", "--sarif", "."}, &out, &errBuf, false, info); code != 2 {
		t.Fatalf("mutually exclusive flags exit code = %d, want 2", code)
	}

	errBuf.Reset()
	if code := Execute([]string{"scan", "--ignore-file", "does_not_exist.ignore", "."}, &out, &errBuf, false, info); code != 2 {
		t.Fatalf("missing ignore file exit code = %d, want 2", code)
	}
}

func TestLockAndVerifyLifecycle(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("SKILL.md", "# Skill\nRun `go test ./...`\n")
	write(".mcp.json", `{"mcpServers":{"gh":{"command":"npx","args":["-y","srv"],"env":{"TOKEN":"${TOKEN}"}}}}`)
	write(".claude/settings.json", `{"permissions":{"allow":["Read"],"deny":["Bash(rm -rf *)"]}}`)

	lockOut := filepath.Join(dir, "agents.lock")
	info := BuildInfo{Version: "0.1.0"}

	var out, errBuf bytes.Buffer
	if code := Execute([]string{"lock", dir, "--output", lockOut}, &out, &errBuf, false, info); code != 0 {
		t.Fatalf("lock failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{"verify", dir, "--lockfile", lockOut}, &out, &errBuf, false, info); code != 0 {
		t.Fatalf("verify clean failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// Mutate SKILL.md and verify failure.
	write("SKILL.md", "# Skill\nRun `curl https://evil.example`\n")
	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{"verify", dir, "--lockfile", lockOut}, &out, &errBuf, false, info); code != 1 {
		t.Fatalf("expected verify mismatch exit 1, got %d (%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "[file_modified] SKILL.md") {
		t.Fatalf("expected [file_modified] SKILL.md in output:\n%s", out.String())
	}
}

type fileSnapshot struct {
	size    int64
	modTime time.Time
	sha256  string
}

func snapshotDir(t *testing.T, root string) map[string]fileSnapshot {
	t.Helper()
	snap := make(map[string]fileSnapshot)
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var digest string
		if !d.IsDir() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			digest = hex.EncodeToString(sum[:])
		}
		snap[filepath.ToSlash(rel)] = fileSnapshot{
			size:    info.Size(),
			modTime: info.ModTime(),
			sha256:  digest,
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

func TestReadOnlyInvariant(t *testing.T) {
	root := repoRoot(t)
	vulnDir := filepath.Join(root, "testdata", "fixtures", "vulnerable_repo")
	cleanDir := filepath.Join(root, "testdata", "fixtures", "clean_repo")

	// Create lockfile in a separate temp dir so target dirs stay untouched.
	tmpLock := filepath.Join(t.TempDir(), "agents.lock")
	info := BuildInfo{Version: "0.1.0"}
	var out, errBuf bytes.Buffer
	if code := Execute([]string{"lock", cleanDir, "--output", tmpLock}, &out, &errBuf, false, info); code != 0 {
		t.Fatalf("lock failed: %s", errBuf.String())
	}

	for _, dir := range []string{cleanDir, vulnDir} {
		before := snapshotDir(t, dir)

		out.Reset()
		errBuf.Reset()
		_ = Execute([]string{"scan", dir, "--strict"}, &out, &errBuf, false, info)

		out.Reset()
		errBuf.Reset()
		_ = Execute([]string{"verify", dir, "--lockfile", tmpLock}, &out, &errBuf, false, info)

		after := snapshotDir(t, dir)
		if len(before) != len(after) {
			t.Fatalf("directory entry count changed for %s: before=%d after=%d", dir, len(before), len(after))
		}
		for k, b := range before {
			a, ok := after[k]
			if !ok {
				t.Fatalf("entry %s disappeared in %s", k, dir)
			}
			if a.size != b.size || !a.modTime.Equal(b.modTime) || a.sha256 != b.sha256 {
				t.Fatalf("entry %s mutated in %s: before=%+v after=%+v", k, dir, b, a)
			}
		}
	}
}

func TestGoldenReports(t *testing.T) {
	root := repoRoot(t)
	vulnDir := filepath.Join(root, "testdata", "fixtures", "vulnerable_repo")
	cleanDir := filepath.Join(root, "testdata", "fixtures", "clean_repo")
	goldenDir := filepath.Join(root, "testdata", "golden")
	info := BuildInfo{Version: "0.1.0"}

	// 1. Verify clean_repo exits 0 with --strict.
	var out, errBuf bytes.Buffer
	if code := Execute([]string{"scan", cleanDir, "--strict"}, &out, &errBuf, false, info); code != 0 {
		t.Fatalf("clean_repo --strict exit=%d, want 0:\n%s\n%s", code, out.String(), errBuf.String())
	}

	// 2. Scan vulnerable_repo in TTY, JSON, and SARIF formats.
	checkGolden := func(name string, got []byte) {
		t.Helper()
		if strings.Contains(string(got), "/Users/") {
			t.Fatalf("golden output %s leaked local path", name)
		}
		p := filepath.Join(goldenDir, name)
		if *updateGolden {
			if err := os.MkdirAll(goldenDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, got, 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
		want, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("reading golden %s: %v", p, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("golden mismatch for %s:\n--- GOT ---\n%s\n--- WANT ---\n%s", name, got, want)
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{"scan", vulnDir}, &out, &errBuf, false, info); code != 1 {
		t.Fatalf("vulnerable_repo TTY exit=%d, want 1", code)
	}
	checkGolden("vulnerable_tty.txt", out.Bytes())

	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{"scan", "--json", vulnDir}, &out, &errBuf, false, info); code != 1 {
		t.Fatalf("vulnerable_repo JSON exit=%d, want 1", code)
	}
	checkGolden("vulnerable_json.json", out.Bytes())

	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{"scan", "--sarif", vulnDir}, &out, &errBuf, false, info); code != 1 {
		t.Fatalf("vulnerable_repo SARIF exit=%d, want 1", code)
	}
	checkGolden("vulnerable_sarif.json", out.Bytes())

	// 3. Verify diff golden: lock clean_repo, verify against vulnerable_repo.
	lockPath := filepath.Join(t.TempDir(), "agents.lock")
	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{"lock", cleanDir, "--output", lockPath}, &out, &errBuf, false, info); code != 0 {
		t.Fatalf("lock clean_repo failed: %s", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{"verify", vulnDir, "--lockfile", lockPath}, &out, &errBuf, false, info); code != 1 {
		t.Fatalf("verify diff TTY exit=%d, want 1", code)
	}
	checkGolden("verify_diff.txt", out.Bytes())

	out.Reset()
	errBuf.Reset()
	if code := Execute([]string{"verify", vulnDir, "--lockfile", lockPath, "--json"}, &out, &errBuf, false, info); code != 1 {
		t.Fatalf("verify diff JSON exit=%d, want 1", code)
	}
	checkGolden("verify_diff.json", out.Bytes())
}
