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

func TestFieldAuditFalsePositiveRegressions(t *testing.T) {
	mcp := []byte(`{
  "mcpServers": {
    "local-py": {
      "command": "python",
      "env": {
        "PYTHONPATH": "D:\\Projects\\synthetic_pkg",
        "WORKSPACE_PATH": "/srv/synthetic/app"
      },
      "headers": {
        "Authorization": "Bearer ${input:github_mcp_pat}"
      }
    }
  }
}`)
	if got := ScanFile(".mcp.json", mcp); len(got) != 0 {
		t.Fatalf("expected 0 findings for PYTHONPATH and Bearer ${input:...}, got %+v", got)
	}

	exampleSettings := []byte(`{"permissions": {"allow": ["Read"]}}`)
	if got := ScanFile(".claude/settings.example.json", exampleSettings); len(got) != 0 {
		t.Fatalf("expected 0 findings for settings.example.json without deny, got %+v", got)
	}

	emptyPerms := []byte(`{"permissions": {}}`)
	if got := ScanFile(".claude/settings.json", emptyPerms); len(got) != 0 {
		t.Fatalf("expected 0 findings for empty permissions object, got %+v", got)
	}

	// Explicit empty deny list must still trigger AGV-INT-001.
	strippedDeny := []byte(`{"permissions": {"allow": ["Read"], "deny": []}}`)
	if got := ScanFile(".claude/settings.json", strippedDeny); len(got) == 0 {
		t.Fatalf("expected AGV-INT-001 for explicit empty deny list")
	}

	// Real GITHUB_PAT literal must still trigger AGV-INT-003.
	realPAT := []byte(`{"mcpServers": {"gh": {"command": "node", "env": {"GITHUB_PAT": "TEST_ONLY_hardcoded_pat_value"}}}}`)
	if got := ScanFile(".mcp.json", realPAT); len(got) == 0 {
		t.Fatalf("expected AGV-INT-003 for hardcoded GITHUB_PAT")
	}
}
