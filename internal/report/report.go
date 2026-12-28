package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Severity represents finding severity levels.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Category identifies which scanner module produced a finding.
type Category string

const (
	CategoryState       Category = "state"
	CategorySupplyChain Category = "supplychain"
	CategoryIntegrity   Category = "integrity"
)

// Finding describes a single security or configuration issue.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Category Category `json:"category"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Message  string   `json:"message"`
	Evidence string   `json:"evidence,omitempty"`
}

// ScanSummary aggregates finding counts by severity.
type ScanSummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// ScanResult is the deterministic output model for a repository scan.
type ScanResult struct {
	ToolVersion  string      `json:"tool_version,omitempty"`
	ScannedFiles int         `json:"scanned_files"`
	Summary      ScanSummary `json:"summary"`
	Findings     []Finding   `json:"findings"`
}

// RuleDescriptor provides metadata for SARIF rule definitions.
type RuleDescriptor struct {
	ID               string
	Name             string
	ShortDescription string
	DefaultSeverity  Severity
}

var knownRules = map[string]RuleDescriptor{
	"AGV-STATE-001": {
		ID:               "AGV-STATE-001",
		Name:             "HardcodedProviderToken",
		ShortDescription: "Hardcoded API key or provider token in agent/MCP configuration",
		DefaultSeverity:  SeverityCritical,
	},
	"AGV-STATE-002": {
		ID:               "AGV-STATE-002",
		Name:             "HighEntropySecret",
		ShortDescription: "High-entropy secret literal in agent/MCP configuration",
		DefaultSeverity:  SeverityHigh,
	},
	"AGV-STATE-003": {
		ID:               "AGV-STATE-003",
		Name:             "DangerousAutoApprove",
		ShortDescription: "Dangerous auto-approve or wildcard shell allowlist rule",
		DefaultSeverity:  SeverityCritical,
	},
	"AGV-STATE-004": {
		ID:               "AGV-STATE-004",
		Name:             "TrackedLocalAgentState",
		ShortDescription: "Local agent state file is not ignored by .gitignore",
		DefaultSeverity:  SeverityMedium,
	},
	"AGV-SC-001": {
		ID:               "AGV-SC-001",
		Name:             "HiddenPromptInjection",
		ShortDescription: "Hidden prompt injection directive in Markdown or tool schema",
		DefaultSeverity:  SeverityCritical,
	},
	"AGV-SC-002": {
		ID:               "AGV-SC-002",
		Name:             "ObfuscatedUnicode",
		ShortDescription: "Invisible, bidirectional override, tag, or homoglyph Unicode characters",
		DefaultSeverity:  SeverityHigh,
	},
	"AGV-SC-003": {
		ID:               "AGV-SC-003",
		Name:             "StealthExfiltration",
		ShortDescription: "Stealth exfiltration, command decoding, or credential path access",
		DefaultSeverity:  SeverityCritical,
	},
	"AGV-INT-001": {
		ID:               "AGV-INT-001",
		Name:             "MissingOrEmptyDenyRules",
		ShortDescription: "Agent permission configuration lacks deny rules or bypasses permissions",
		DefaultSeverity:  SeverityHigh,
	},
	"AGV-INT-002": {
		ID:               "AGV-INT-002",
		Name:             "DirectDotEnvBinding",
		ShortDescription: "Direct binding or loading of local .env file in agent/MCP configuration",
		DefaultSeverity:  SeverityHigh,
	},
	"AGV-INT-003": {
		ID:               "AGV-INT-003",
		Name:             "PlaintextMCPEnvCredential",
		ShortDescription: "Plaintext credential literal inside MCP server env block",
		DefaultSeverity:  SeverityCritical,
	},
}

// ComputeSummary calculates severity totals from a slice of findings.
func ComputeSummary(findings []Finding) ScanSummary {
	var s ScanSummary
	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
	}
	s.Total = len(findings)
	return s
}

// SortFindings sorts findings deterministically by File, Line, Column, RuleID, Message.
func SortFindings(findings []Finding) {
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Message < b.Message
	})
}

// BuildResult sorts findings, computes summary, and ensures a non-nil slice for JSON.
func BuildResult(version string, scannedFiles int, findings []Finding) ScanResult {
	out := make([]Finding, len(findings))
	copy(out, findings)
	SortFindings(out)
	return ScanResult{
		ToolVersion:  version,
		ScannedFiles: scannedFiles,
		Summary:      ComputeSummary(out),
		Findings:     out,
	}
}

// ExitCode returns 1 when policy thresholds are exceeded, otherwise 0.
func ExitCode(res ScanResult, strict bool) int {
	if res.Summary.Critical > 0 || res.Summary.High > 0 {
		return 1
	}
	if strict && res.Summary.Medium > 0 {
		return 1
	}
	return 0
}

// NormalizePath returns a relative slash-separated path from root to target.
func NormalizePath(root, target string) string {
	cleanRoot := filepath.Clean(root)
	cleanTarget := filepath.Clean(target)
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil {
		return filepath.ToSlash(filepath.Base(cleanTarget))
	}
	if rel == "." {
		return filepath.ToSlash(filepath.Base(cleanTarget))
	}
	rel = filepath.ToSlash(rel)
	rel = strings.TrimPrefix(rel, "./")
	return rel
}

var (
	secretTokenPattern = regexp.MustCompile(`(?i)\b(sk-proj-[A-Za-z0-9_-]{8,}|sk-ant-[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{12,}|ASIA[0-9A-Z]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{16,}|glpat-[A-Za-z0-9_-]{12,}|npm_[A-Za-z0-9]{12,}|hf_[A-Za-z0-9]{12,})\b`)
	bearerTokenPattern = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._-]{24,}`)
)

// RedactSecret masks a secret string while keeping a short identifying prefix.
func RedactSecret(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	prefixLen := 4
	for _, p := range []string{"sk-proj-", "sk-ant-", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "ASIA", "AIza", "npm_", "hf_", "sk-"} {
		if strings.HasPrefix(trimmed, p) {
			prefixLen = len(p)
			break
		}
	}
	if len(trimmed) <= prefixLen {
		return "***REDACTED***"
	}
	return trimmed[:prefixLen] + "***REDACTED***"
}

// RedactSecretsInText replaces known secret token shapes within evidence strings.
func RedactSecretsInText(s string) string {
	out := secretTokenPattern.ReplaceAllStringFunc(s, func(m string) string {
		return RedactSecret(m)
	})
	return bearerTokenPattern.ReplaceAllStringFunc(out, func(_ string) string {
		return "Bearer ***REDACTED***"
	})
}

const (
	ansiReset  = "\033[0m"
	ansiRed    = "\033[31m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
	ansiGray   = "\033[90m"
	ansiBold   = "\033[1m"
)

func severityColor(sev Severity) string {
	switch sev {
	case SeverityCritical, SeverityHigh:
		return ansiRed
	case SeverityMedium:
		return ansiYellow
	default:
		return ansiCyan
	}
}

// FormatTTY renders a deterministic human-readable report.
func FormatTTY(w io.Writer, res ScanResult, color bool) error {
	for _, f := range res.Findings {
		sevLabel := strings.ToUpper(string(f.Severity))
		loc := fmt.Sprintf("%s:%d:%d", f.File, f.Line, f.Column)
		if color {
			_, err := fmt.Fprintf(w, "%s%s%s %s%s[%s]%s %s(%s)%s %s\n",
				ansiBold, loc, ansiReset,
				ansiBold, severityColor(f.Severity), sevLabel, ansiReset,
				ansiGray, f.RuleID, ansiReset,
				f.Message,
			)
			if err != nil {
				return err
			}
			if f.Evidence != "" {
				if _, err := fmt.Fprintf(w, "  %sevidence:%s %s\n", ansiGray, ansiReset, f.Evidence); err != nil {
					return err
				}
			}
		} else {
			if _, err := fmt.Fprintf(w, "%s [%s] (%s) %s\n", loc, sevLabel, f.RuleID, f.Message); err != nil {
				return err
			}
			if f.Evidence != "" {
				if _, err := fmt.Fprintf(w, "  evidence: %s\n", f.Evidence); err != nil {
					return err
				}
			}
		}
	}

	_, err := fmt.Fprintf(w, "Scanned %d files: %d critical, %d high, %d medium, %d low (%d total)\n",
		res.ScannedFiles,
		res.Summary.Critical,
		res.Summary.High,
		res.Summary.Medium,
		res.Summary.Low,
		res.Summary.Total,
	)
	return err
}

// FormatJSON renders deterministic indented JSON.
func FormatJSON(w io.Writer, res ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(res)
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
}

func sarifLevel(sev Severity) string {
	switch sev {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

// FormatSARIF renders deterministic SARIF v2.1.0 output.
func FormatSARIF(w io.Writer, res ScanResult) error {
	ruleIDs := make([]string, 0, len(knownRules))
	usedRules := make(map[string]bool)
	for _, f := range res.Findings {
		usedRules[f.RuleID] = true
	}
	for id := range knownRules {
		if len(res.Findings) == 0 || usedRules[id] {
			ruleIDs = append(ruleIDs, id)
		}
	}
	for id := range usedRules {
		if _, ok := knownRules[id]; !ok {
			ruleIDs = append(ruleIDs, id)
		}
	}
	sort.Strings(ruleIDs)

	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		desc, ok := knownRules[id]
		if !ok {
			desc = RuleDescriptor{
				ID:               id,
				Name:             id,
				ShortDescription: id,
				DefaultSeverity:  SeverityMedium,
			}
		}
		rules = append(rules, sarifRule{
			ID:               desc.ID,
			Name:             desc.Name,
			ShortDescription: sarifMessage{Text: desc.ShortDescription},
			DefaultConfig:    sarifRuleConfig{Level: sarifLevel(desc.DefaultSeverity)},
		})
	}

	results := make([]sarifResult, 0, len(res.Findings))
	for _, f := range res.Findings {
		line := f.Line
		if line < 1 {
			line = 1
		}
		col := f.Column
		if col < 1 {
			col = 1
		}
		msg := f.Message
		if f.Evidence != "" {
			msg = fmt.Sprintf("%s (evidence: %s)", f.Message, f.Evidence)
		}
		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{
				{
					PhysicalLocation: sarifPhysicalLocation{
						ArtifactLocation: sarifArtifactLocation{URI: f.File},
						Region: sarifRegion{
							StartLine:   line,
							StartColumn: col,
						},
					},
				},
			},
		})
	}

	log := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "agvet",
						InformationURI: "https://github.com/ossamartinaaron09-ui/agvet",
						Version:        res.ToolVersion,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}
