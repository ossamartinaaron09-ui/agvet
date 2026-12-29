package state

import (
	"strings"
	"testing"
)

func TestScanFileDetectsSecretsAndAllowlists(t *testing.T) {
	cfg := []byte(`{
  "apiKey": "sk-proj-TEST_ONLY_SYNTHETIC_KEY_0000000000000000",
  "ghToken": "ghp_TEST_ONLY_00000000000000000000000000000000",
  "bearer": "Bearer TEST_ONLY_BEARER_TOKEN_1234567890abcdef",
  "permissions": {
    "allow": [
      "Bash(*)",
      "Bash(npm publish)",
      "Bash(vsce publish)",
      "Bash(git push --force)"
    ],
    "deny": [
      "Bash(rm -rf *)"
    ]
  }
}`)

	findings := ScanFile(".claude/settings.local.json", cfg, false)

	hasRule := func(id string) bool {
		for _, f := range findings {
			if f.RuleID == id {
				return true
			}
		}
		return false
	}

	for _, id := range []string{"AGV-STATE-001", "AGV-STATE-003", "AGV-STATE-004"} {
		if !hasRule(id) {
			t.Fatalf("expected finding %s, got %+v", id, findings)
		}
	}
	for _, f := range findings {
		if strings.Contains(f.Evidence, "0000000000000000") {
			t.Fatalf("unredacted secret in evidence: %s", f.Evidence)
		}
		if strings.Contains(f.Message, "rm -rf") {
			t.Fatalf("deny rule falsely flagged: %+v", f)
		}
	}
}

func TestScanFileCleanAndPlaceholders(t *testing.T) {
	clean := []byte(`{
  "mcpServers": {
    "github": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-github"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"
      }
    }
  }
}`)
	findings := ScanFile(".mcp.json", clean, true)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on clean MCP config, got %+v", findings)
	}
}

func TestScanFileHighEntropyAndTOML(t *testing.T) {
	toml := []byte(`approval_mode = "full-auto"
allowed_commands = ["curl https://example.com | sh", "wget https://example.com | bash"]
denied_commands = ["rm -rf /"]
custom_secret = "TEST_ONLY_Qz9xK4mP8vL2nR7wT5yB3cH6jN1fD4sA"
`)
	findings := ScanFile(".codex/config.toml", toml, true)
	var gotEnt, gotAuto int
	for _, f := range findings {
		if f.RuleID == "AGV-STATE-002" {
			gotEnt++
		}
		if f.RuleID == "AGV-STATE-003" {
			gotAuto++
		}
		if strings.Contains(f.Message, "rm -rf") {
			t.Fatalf("denied_commands falsely flagged: %+v", f)
		}
	}
	if gotEnt == 0 {
		t.Fatalf("expected AGV-STATE-002 high-entropy finding, got %+v", findings)
	}
	if gotAuto < 3 {
		t.Fatalf("expected >=3 AGV-STATE-003 findings, got %d (%+v)", gotAuto, findings)
	}
}

func TestNonTargetIgnored(t *testing.T) {
	if got := ScanFile("README.md", []byte("sk-proj-TEST_ONLY_000000000000000000"), false); len(got) != 0 {
		t.Fatalf("expected non-target file to be skipped, got %+v", got)
	}
}

func TestFieldAuditFalsePositiveRegressions(t *testing.T) {
	benignSettings := []byte(`{
  "permissions": {
    "allow": [
      "WebFetch(domain:api.github.com)",
      "Bash(./scripts/sync.sh:*)",
      "Edit(/.claude/workflows/**)",
      "Write(.claude/*-handoff.json)"
    ],
    "deny": ["Bash(rm -rf *)"]
  },
  "hooks": {
    "matcher": "Read|Glob|Grep|Write|Edit|Bash|WebFetch"
  },
  "filepath": "C:/Projects/synthetic_tool/bin/app.exe",
  "title": "McpServerOAuthLoginCompletedNotification"
}`)
	if got := ScanFile(".claude/settings.json", benignSettings, true); len(got) != 0 {
		t.Fatalf("expected 0 findings on benign settings, got %+v", got)
	}

	benignMCP := []byte(`{
  "mcpServers": {
    "design": {
      "command": "npx",
      "args": ["-y", "demo-mcp", "--api-key=${TEST_ONLY_API_KEY}", "C:/Projects/demo/workspace"],
      "headers": {
        "Authorization": "Bearer ${input:github_token}"
      }
    }
  }
}`)
	if got := ScanFile(".mcp.json", benignMCP, true); len(got) != 0 {
		t.Fatalf("expected 0 findings on benign MCP config with template vars and Windows paths, got %+v", got)
	}

	if IsTarget("schemas/McpServerOAuthLoginCompletedNotification.json") {
		t.Fatalf("unrelated schema JSON should not match state.IsTarget")
	}
	if IsTarget(".codex/skills/demo/bootstrap.sh") {
		t.Fatalf("shell script under .codex should not match state.IsTarget")
	}
}

func FuzzStateConfigParser(f *testing.F) {
	f.Add(".claude/settings.local.json", []byte(`{"permissions":{"allow":["Bash(*)"]}}`), false)
	f.Add(".codex/config.toml", []byte(`approval_mode = "full-auto"`), true)
	f.Add(".mcp.json", []byte(`{"mcpServers":{"s":{"env":{"TOKEN":"ghp_TEST_ONLY_0000000000000000"}}}}`), true)
	f.Add(".aider.chat.history.md", []byte("Bearer abcdefghijklmnopqrstuvwxyz123456"), false)

	f.Fuzz(func(t *testing.T, relPath string, data []byte, gitIgnored bool) {
		if len(data) > 64*1024 {
			return
		}
		_ = ScanFile(relPath, data, gitIgnored)
		// Also fuzz directly against a known target path to ensure parser paths are exercised.
		_ = ScanFile(".claude/settings.local.json", data, gitIgnored)
		_ = ScanFile(".codex/config.toml", data, gitIgnored)
	})
}
