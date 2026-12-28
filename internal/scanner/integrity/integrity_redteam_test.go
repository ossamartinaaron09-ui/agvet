package integrity

import (
	"testing"
)

func TestRedTeamTopLevelEmptyDenyAndAllowedToolsBypass(t *testing.T) {
	emptyTopDeny := []byte(`{"allow": ["Bash(*)"], "deny": []}`)
	if got := ScanFile(".claude/settings.json", emptyTopDeny); len(got) == 0 {
		t.Fatalf("top-level allow with empty deny:[] bypassed AGV-INT-001")
	}

	allowedToolsOnly := []byte(`{"allowedTools": ["Bash(git *)"]}`)
	if got := ScanFile(".claude/settings.json", allowedToolsOnly); len(got) == 0 {
		t.Fatalf("top-level allowedTools without deny bypassed AGV-INT-001")
	}
}

func TestRedTeamDotEnvQuotedAndCustomSuffixBypass(t *testing.T) {
	mcp := []byte(`{
  "mcpServers": {
    "svc": {
      "command": "dotenv-cli",
      "args": ["-e", ".env.secrets"]
    }
  }
}`)
	if got := ScanFile(".mcp.json", mcp); len(got) == 0 {
		t.Fatalf("custom .env.secrets arg bypassed AGV-INT-002")
	}

	toml := []byte(`command = "node --env-file=\".env\" index.js"` + "\n")
	if got := ScanFile(".codex/config.toml", toml); len(got) == 0 {
		t.Fatalf("quoted --env-file=\".env\" bypassed AGV-INT-002")
	}
}

func TestRedTeamMCPHeadersPlaintextCredential(t *testing.T) {
	mcp := []byte(`{
  "mcpServers": {
    "remote": {
      "url": "https://mcp.example.com/sse",
      "headers": {
        "X-API-Key": "TEST_ONLY_secret_header_123456"
      }
    }
  }
}`)
	findings := ScanFile(".mcp.json", mcp)
	for _, f := range findings {
		if f.RuleID == "AGV-INT-003" {
			return
		}
	}
	t.Fatalf("plaintext credential in MCP headers bypassed AGV-INT-003: got %+v", findings)
}
