package walk

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMatcherPatterns(t *testing.T) {
	m := NewMatcher()
	m.Parse([]byte(`
# comment
*.log
/rootonly.txt
testdata/**
build/
!testdata/keep.md
`), "")

	cases := []struct {
		path  string
		isDir bool
		want  bool
	}{
		{"debug.log", false, true},
		{"sub/debug.log", false, true},
		{"rootonly.txt", false, true},
		{"sub/rootonly.txt", false, false},
		{"testdata/a/b.json", false, true},
		{"testdata/keep.md", false, false},
		{"build", true, true},
		{"build/out.txt", false, true},
		{"SKILL.md", false, false},
	}

	for _, tc := range cases {
		if got := m.Match(tc.path, tc.isDir); got != tc.want {
			t.Errorf("Match(%q, %v) = %v, want %v", tc.path, tc.isDir, got, tc.want)
		}
	}
}

func TestDiscoverRespectsIgnoresAndLocalState(t *testing.T) {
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

	write(".gitignore", ".claude/settings.local.json\nignored_dir/\n")
	write(".agvetignore", "skipped/**\n")
	write(".claude/settings.local.json", `{"ok": true}`)
	write(".claude/settings.json", `{"permissions": {"deny": ["Bash(rm -rf *)"]}}`)
	write("SKILL.md", "# Skill")
	write("ignored_dir/SKILL.md", "# Ignored by gitignore")
	write("skipped/AGENTS.md", "# Ignored by agvetignore")
	write("node_modules/pkg/SKILL.md", "# Ignored node_modules")
	write("src/main.go", "package main")

	entries, err := Discover(Options{Root: dir})
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}

	found := make(map[string]FileEntry)
	for _, e := range entries {
		found[e.RelPath] = e
	}

	if _, ok := found["SKILL.md"]; !ok {
		t.Fatalf("expected SKILL.md to be discovered")
	}
	if _, ok := found[".claude/settings.json"]; !ok {
		t.Fatalf("expected .claude/settings.json to be discovered")
	}
	localEntry, ok := found[".claude/settings.local.json"]
	if !ok {
		t.Fatalf("expected .claude/settings.local.json to be discovered with GitIgnored=true")
	}
	if !localEntry.GitIgnored {
		t.Fatalf("expected .claude/settings.local.json GitIgnored=true")
	}

	for _, excluded := range []string{"ignored_dir/SKILL.md", "skipped/AGENTS.md", "node_modules/pkg/SKILL.md", "src/main.go"} {
		if _, ok := found[excluded]; ok {
			t.Fatalf("expected %s to be excluded", excluded)
		}
	}
}

func TestDiscoverSingleFileAndMissingIgnore(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "custom.md")
	if err := os.WriteFile(filePath, []byte("# Test"), 0o600); err != nil {
		t.Fatal(err)
	}

	entries, err := Discover(Options{Root: filePath})
	if err != nil {
		t.Fatalf("single file Discover failed: %v", err)
	}
	if len(entries) != 1 || entries[0].RelPath != "custom.md" {
		t.Fatalf("unexpected single file entries: %+v", entries)
	}

	if _, err := Discover(Options{Root: dir, IgnoreFile: filepath.Join(dir, "missing.ignore")}); err == nil {
		t.Fatalf("expected error for missing explicit ignore file")
	}
}

func TestFieldAuditTargetFiltering(t *testing.T) {
	if IsMCPConfigPath("schemas/McpServerOAuthLoginCompletedNotification.json") {
		t.Errorf("schema file should not be classified as MCP config")
	}
	if !IsMCPConfigPath("configs/mcp.prod.json") {
		t.Errorf("configs/mcp.prod.json should be classified as MCP config")
	}
	if !IsMCPConfigPath(".vscode/mcp.json") {
		t.Errorf(".vscode/mcp.json should be classified as MCP config")
	}
	if IsAgentDirConfigFile(".codex/skills/demo/bootstrap.sh") {
		t.Errorf("shell script under .codex should not be classified as agent config")
	}
	if !IsAgentDirConfigFile(".codex/config.toml") {
		t.Errorf(".codex/config.toml should be classified as agent config")
	}
	if IsRelevantFile(".codex/skills/demo/bootstrap.sh") {
		t.Errorf(".codex/skills/demo/bootstrap.sh should not be relevant")
	}
}
