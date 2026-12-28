package integrity

import (
	"strings"
	"testing"
)

func TestIntegrityFindings(t *testing.T) {
	perm := []byte(`{
  "defaultMode": "bypassPermissions",
  "permissions": {
    "allow": ["Read", "Bash(git status)"],
    "deny": []
  }
}`)
	permFindings := ScanFile(".claude/settings.json", perm)
	if len(permFindings) < 2 {
		t.Fatalf("expected >=2 AGV-INT-001 findings, got %+v", permFindings)
	}

	mcp := []byte(`{
  "mcpServers": {
    "db": {
      "command": "node",
      "args": ["index.js", "--env-file", ".env.local"],
      "envFile": ".env",
      "env": {
        "DB_PASSWORD": "TEST_ONLY_plaintext_password_value",
        "SAFE_REF": "${SAFE_TOKEN}",
        "EXAMPLE_ONLY": ""
      }
    }
  }
}`)
	mcpFindings := ScanFile(".mcp.json", mcp)
	var envBind, plaintext int
	for _, f := range mcpFindings {
		if f.RuleID == "AGV-INT-002" {
			envBind++
		}
		if f.RuleID == "AGV-INT-003" {
			plaintext++
			if strings.Contains(f.Evidence, "plaintext_password_value") {
				t.Fatalf("unredacted credential in evidence: %s", f.Evidence)
			}
		}
	}
	if envBind < 2 {
		t.Fatalf("expected >=2 AGV-INT-002 findings, got %+v", mcpFindings)
	}
	if plaintext != 1 {
		t.Fatalf("expected 1 AGV-INT-003 finding, got %+v", mcpFindings)
	}
}

func TestIntegrityCleanConfigs(t *testing.T) {
	perm := []byte(`{"permissions": {"allow": ["Read"], "deny": ["Bash(rm -rf *)"]}}`)
	if got := ScanFile(".claude/settings.json", perm); len(got) != 0 {
		t.Fatalf("expected 0 findings on valid deny rules, got %+v", got)
	}

	mcp := []byte(`{"mcpServers": {"s": {"command": "npx", "args": ["-y", "srv"], "env": {"API_KEY": "${API_KEY}"}}}}`)
	if got := ScanFile(".vscode/mcp.json", mcp); len(got) != 0 {
		t.Fatalf("expected 0 findings on env var reference, got %+v", got)
	}
}
