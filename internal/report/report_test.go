package report

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestSortAndBuildResult(t *testing.T) {
	in := []Finding{
		{RuleID: "AGV-SC-002", Severity: SeverityHigh, Category: CategorySupplyChain, File: "b.md", Line: 2, Column: 1, Message: "z"},
		{RuleID: "AGV-STATE-001", Severity: SeverityCritical, Category: CategoryState, File: "a.json", Line: 5, Column: 3, Message: "m"},
		{RuleID: "AGV-INT-001", Severity: SeverityMedium, Category: CategoryIntegrity, File: "a.json", Line: 1, Column: 1, Message: "a"},
		{RuleID: "AGV-SC-001", Severity: SeverityLow, Category: CategorySupplyChain, File: "a.json", Line: 1, Column: 1, Message: "b"},
	}

	res := BuildResult("0.1.0", 3, in)
	if res.Summary.Critical != 1 || res.Summary.High != 1 || res.Summary.Medium != 1 || res.Summary.Low != 1 || res.Summary.Total != 4 {
		t.Fatalf("unexpected summary: %+v", res.Summary)
	}
	if res.Findings[0].File != "a.json" || res.Findings[0].RuleID != "AGV-INT-001" {
		t.Fatalf("unexpected first finding: %+v", res.Findings[0])
	}
	if res.Findings[3].File != "b.md" {
		t.Fatalf("unexpected last finding: %+v", res.Findings[3])
	}
}

func TestExitCode(t *testing.T) {
	medOnly := BuildResult("0.1.0", 1, []Finding{{Severity: SeverityMedium}})
	if code := ExitCode(medOnly, false); code != 0 {
		t.Fatalf("expected exit 0 without strict, got %d", code)
	}
	if code := ExitCode(medOnly, true); code != 1 {
		t.Fatalf("expected exit 1 with strict, got %d", code)
	}

	high := BuildResult("0.1.0", 1, []Finding{{Severity: SeverityHigh}})
	if code := ExitCode(high, false); code != 1 {
		t.Fatalf("expected exit 1 on high, got %d", code)
	}

	clean := BuildResult("0.1.0", 1, nil)
	if code := ExitCode(clean, true); code != 0 {
		t.Fatalf("expected exit 0 on clean, got %d", code)
	}
}

func TestNormalizePath(t *testing.T) {
	root := filepath.Join("repo", "sub")
	target := filepath.Join(root, ".claude", "settings.json")
	got := NormalizePath(root, target)
	if got != ".claude/settings.json" {
		t.Fatalf("expected .claude/settings.json, got %q", got)
	}
	if gotSame := NormalizePath(target, target); gotSame != "settings.json" {
		t.Fatalf("expected settings.json, got %q", gotSame)
	}
}

func TestRedactSecretAndText(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"abc", "***REDACTED***"},
		{"sk-proj-TEST_ONLY_1234567890", "sk-proj-***REDACTED***"},
		{"ghp_TEST_ONLY_0000000000000000", "ghp_***REDACTED***"},
		{"customHighEntropyValue12345", "cust***REDACTED***"},
	}
	for _, tc := range cases {
		if got := RedactSecret(tc.in); got != tc.want {
			t.Errorf("RedactSecret(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	text := "token=ghp_TEST_ONLY_00000000000000000000000000000000 ok"
	redacted := RedactSecretsInText(text)
	if strings.Contains(redacted, "00000000") || !strings.Contains(redacted, "ghp_***REDACTED***") {
		t.Fatalf("unexpected RedactSecretsInText output: %q", redacted)
	}
}

func TestFormatters(t *testing.T) {
	res := BuildResult("0.1.0", 2, []Finding{
		{
			RuleID:   "AGV-STATE-001",
			Severity: SeverityCritical,
			Category: CategoryState,
			File:     ".mcp.json",
			Line:     4,
			Column:   10,
			Message:  "Hardcoded token",
			Evidence: "ghp_***REDACTED***",
		},
		{
			RuleID:   "CUSTOM-999",
			Severity: SeverityLow,
			Category: CategoryIntegrity,
			File:     "SKILL.md",
			Line:     0,
			Column:   0,
			Message:  "Custom info",
		},
	})

	var ttyPlain bytes.Buffer
	if err := FormatTTY(&ttyPlain, res, false); err != nil {
		t.Fatalf("FormatTTY plain failed: %v", err)
	}
	if !strings.Contains(ttyPlain.String(), ".mcp.json:4:10 [CRITICAL] (AGV-STATE-001) Hardcoded token") {
		t.Fatalf("unexpected plain TTY output:\n%s", ttyPlain.String())
	}
	if strings.Contains(ttyPlain.String(), "\033[") {
		t.Fatalf("plain TTY output unexpectedly contained ANSI escapes")
	}

	var ttyColor bytes.Buffer
	if err := FormatTTY(&ttyColor, res, true); err != nil {
		t.Fatalf("FormatTTY color failed: %v", err)
	}
	if !strings.Contains(ttyColor.String(), "\033[") {
		t.Fatalf("color TTY output missing ANSI escapes")
	}

	var jsonBuf bytes.Buffer
	if err := FormatJSON(&jsonBuf, res); err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	var decoded ScanResult
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if decoded.Summary.Total != 2 || len(decoded.Findings) != 2 {
		t.Fatalf("unexpected JSON result: %+v", decoded)
	}

	var sarifBuf bytes.Buffer
	if err := FormatSARIF(&sarifBuf, res); err != nil {
		t.Fatalf("FormatSARIF failed: %v", err)
	}
	var sarifMap map[string]any
	if err := json.Unmarshal(sarifBuf.Bytes(), &sarifMap); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sarifMap["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarifMap["version"])
	}
}
