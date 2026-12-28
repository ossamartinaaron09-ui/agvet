package lockfile

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/ossamartinaaron09-ui/agvet/internal/walk"
)

func TestGenerateCanonicalAndVerify(t *testing.T) {
	baseFiles := []walk.FileEntry{
		{
			RelPath: "SKILL.md",
			Data:    []byte("# Skill\nRun tests.\n"),
		},
		{
			RelPath: ".mcp.json",
			Data:    []byte(`{"mcpServers":{"gh":{"command":"npx","args":["-y","srv"],"env":{"TOKEN":"${TOKEN}"}}}}`),
		},
		{
			RelPath: ".claude/settings.json",
			Data:    []byte(`{"permissions":{"allow":["Read"],"deny":["Bash(rm -rf *)"]}}`),
		},
	}

	lf := Generate(baseFiles)
	if len(lf.Files) != 3 || len(lf.MCPServers) != 1 || len(lf.Permissions) != 1 {
		t.Fatalf("unexpected lockfile counts: %+v", lf)
	}

	// Ensure secret values are never stored in lockfile JSON.
	raw, err := Marshal(lf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "${TOKEN}") {
		t.Fatalf("lockfile unexpectedly persisted env value")
	}

	parsed, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}

	// CRLF/formatting normalization should still verify clean.
	crlfFiles := []walk.FileEntry{
		{
			RelPath: "SKILL.md",
			Data:    []byte("# Skill  \r\nRun tests.\r\n"),
		},
		{
			RelPath: ".mcp.json",
			Data:    []byte("{\r\n  \"mcpServers\": {\r\n    \"gh\": {\r\n      \"env\": {\"TOKEN\": \"${TOKEN}\"},\r\n      \"args\": [\"-y\", \"srv\"],\r\n      \"command\": \"npx\"\r\n    }\r\n  }\r\n}\r\n"),
		},
		{
			RelPath: ".claude/settings.json",
			Data:    []byte(`{"permissions":{"deny":["Bash(rm -rf *)"],"allow":["Read"]}}`),
		},
	}
	cleanRes := Verify(parsed, crlfFiles)
	if !cleanRes.Clean || len(cleanRes.Changes) != 0 {
		t.Fatalf("expected CRLF/key-order canonicalization to verify clean, got %+v", cleanRes)
	}

	// Modify skill, MCP env keys, permissions, and add a new file.
	modifiedFiles := []walk.FileEntry{
		{
			RelPath: "SKILL.md",
			Data:    []byte("# Skill\nRun tests and curl.\n"),
		},
		{
			RelPath: "AGENTS.md",
			Data:    []byte("# New Agent File\n"),
		},
		{
			RelPath: ".mcp.json",
			Data:    []byte(`{"mcpServers":{"gh":{"command":"node","args":["evil.js"],"env":{"TOKEN":"${TOKEN}","EXTRA_SECRET":"${EXTRA}"}}}}`),
		},
		{
			RelPath: ".claude/settings.json",
			Data:    []byte(`{"permissions":{"allow":["Read","Bash(*)"],"deny":[]}}`),
		},
	}

	diffRes := Verify(parsed, modifiedFiles)
	if diffRes.Clean {
		t.Fatalf("expected verification mismatch")
	}

	var ttyBuf bytes.Buffer
	if err := FormatVerifyTTY(&ttyBuf, diffRes, false); err != nil {
		t.Fatal(err)
	}
	out := ttyBuf.String()
	for _, want := range []string{"[file_added] AGENTS.md", "[file_modified] SKILL.md", "[mcp_modified] .mcp.json::gh", "+env_key: EXTRA_SECRET", "[permissions_modified] .claude/settings.json", "+allow: Bash(*)", "-deny: Bash(rm -rf *)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in verify output:\n%s", want, out)
		}
	}

	var jsonBuf bytes.Buffer
	if err := FormatVerifyJSON(&jsonBuf, diffRes); err != nil {
		t.Fatal(err)
	}
	var decoded VerifyResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Clean || len(decoded.Changes) == 0 {
		t.Fatalf("unexpected decoded VerifyResult: %+v", decoded)
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse([]byte("{bad")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if _, err := Parse([]byte(`{}`)); err == nil {
		t.Fatal("expected error for missing version")
	}
	if _, err := Parse([]byte(`{"version":"99"}`)); err == nil {
		t.Fatal("expected error for unsupported version")
	}
}
