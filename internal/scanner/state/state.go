package state

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"regexp"
	"strings"
	"unicode"

	"github.com/ossamartinaaron09-ui/agvet/internal/report"
	"github.com/ossamartinaaron09-ui/agvet/internal/walk"
)

// IsTarget reports whether relPath is scanned by the state scanner.
func IsTarget(relPath string) bool {
	p := filepathToSlashLower(relPath)
	base := path.Base(p)

	if base == ".aider.chat.history.md" || base == ".aider.conf.yml" {
		return true
	}
	if walk.IsMCPConfigPath(p) {
		return true
	}
	if strings.Contains("/"+p, "/.claude/") && strings.HasPrefix(base, "settings") && strings.HasSuffix(base, ".json") {
		return true
	}
	if walk.IsAgentDirConfigFile(p) {
		return true
	}
	return false
}

func filepathToSlashLower(p string) string {
	return strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
}

type providerPattern struct {
	name string
	re   *regexp.Regexp
}

var providerPatterns = []providerPattern{
	{name: "OpenAI project key", re: regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_-]{12,}\b`)},
	{name: "Anthropic API key", re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{12,}\b`)},
	{name: "Generic sk- API key", re: regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{20,}\b`)},
	{name: "GitHub token", re: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
	{name: "AWS access key", re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{name: "Slack token", re: regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{12,}\b`)},
	{name: "Google API key", re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}\b`)},
	{name: "GitLab token", re: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{16,}\b`)},
	{name: "npm token", re: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{16,}\b`)},
	{name: "HuggingFace token", re: regexp.MustCompile(`\bhf_[A-Za-z0-9]{16,}\b`)},
	{name: "Bearer token", re: regexp.MustCompile(`(?i)\bBearer\s+([A-Za-z0-9._-]{24,})`)},
}

var (
	dangerousWildcardAllowRe = regexp.MustCompile(`(?i)(?:^|["'\s\[,])(?:bash\s*\(\s*\*+(?:\s*:\s*\*+)?\s*\)|bash\s*\*+|shell\s*\(\s*\*+\s*\)|"bash"|'bash'|\*)(?:$|["'\s\],])`)
	wildcardAllowItemRe      = regexp.MustCompile(`(?i)^(?:bash\s*\(\s*\*+(?:\s*:\s*\*+)?\s*\)|bash\s*\*+|shell\s*\(\s*\*+\s*\)|bash|\*)$`)
	dangerousFullAutoRe      = regexp.MustCompile(`(?i)(?:["']?(?:autoapprove|auto_approve|dangerouslyskippermissions)["']?\s*[:=]\s*true|["']?(?:approval_mode|approval-mode|approvalmode)["']?\s*[:=]\s*["']full-auto["'])`)
	dangerousCommandPatterns = []struct {
		label string
		re    *regexp.Regexp
	}{
		{label: "npm publish", re: regexp.MustCompile(`(?i)\bnpm\s+publish\b`)},
		{label: "vsce publish", re: regexp.MustCompile(`(?i)\bvsce\s+publish\b`)},
		{label: "rm -rf", re: regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r\b`)},
		{label: "curl piped to shell", re: regexp.MustCompile(`(?i)\bcurl\b[^|\n\r]*\|\s*(?:sh|bash|zsh|dash)\b`)},
		{label: "wget piped to shell", re: regexp.MustCompile(`(?i)\bwget\b[^|\n\r]*\|\s*(?:sh|bash|zsh|dash)\b`)},
		{label: "git push --force", re: regexp.MustCompile(`(?i)\bgit\s+push\s+(?:[^\n\r]*\s)?(?:--force(?:-with-lease)?|-f)\b`)},
	}

	kvPairRe          = regexp.MustCompile(`["']?([A-Za-z0-9_.-]+)["']?\s*[:=]\s*["']([^"'\n\r]+)["']`)
	quotedLiteralRe   = regexp.MustCompile(`["']([^"'\s]{16,})["']`)
	uuidRe            = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hexHashRe         = regexp.MustCompile(`^[0-9a-fA-F]{32,128}$`)
	templateVarRe     = regexp.MustCompile(`\$\{[A-Za-z0-9_:.-]+\}`)
	authPrefixRe      = regexp.MustCompile(`(?i)^(?:bearer|token|basic)\s+`)
	cliFlagPrefixRe   = regexp.MustCompile(`^--?[A-Za-z0-9_-]+=`)
	toolPermExprRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*\(.*\)$`)
	winDrivePathRe    = regexp.MustCompile(`^[A-Za-z]:[/\\]`)
	pipeAlternationRe = regexp.MustCompile(`^[A-Za-z0-9_.*-]+(?:\|[A-Za-z0-9_.*-]+){2,}$`)
	pureAlphaRe       = regexp.MustCompile(`^[A-Za-z]+$`)
)

// ScanFile inspects a single state/config file for secrets, dangerous allowlists,
// and unignored local state.
func ScanFile(relPath string, data []byte, gitIgnored bool) []report.Finding {
	if !IsTarget(relPath) {
		return nil
	}

	var findings []report.Finding
	normPath := filepathToSlash(relPath)

	// AGV-STATE-004: Tracked local agent state file not in .gitignore.
	if walk.IsLocalStateFile(normPath) && !gitIgnored {
		findings = append(findings, report.Finding{
			RuleID:   "AGV-STATE-004",
			Severity: report.SeverityMedium,
			Category: report.CategoryState,
			File:     normPath,
			Line:     1,
			Column:   1,
			Message:  "Local agent state file is not ignored by .gitignore",
			Evidence: normPath,
		})
	}

	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	// Parse JSON allowlists structurally when valid JSON so `deny` rules never
	// trigger false positives and multi-line allow entries are inspected cleanly.
	isValidJSON := false
	if strings.HasSuffix(strings.ToLower(normPath), ".json") {
		var parsed map[string]any
		if err := json.Unmarshal(data, &parsed); err == nil {
			isValidJSON = true
			findings = append(findings, scanJSONPermissions(normPath, parsed, lines)...)
		}
	}

	inTOMLDeny := false
	for idx, line := range lines {
		lineNum := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasSuffix(strings.ToLower(normPath), ".toml") {
			lowerTrim := strings.ToLower(trimmed)
			if strings.HasPrefix(lowerTrim, "deny") || strings.HasPrefix(lowerTrim, "denied_") {
				inTOMLDeny = true
			} else if strings.Contains(lowerTrim, "=") || strings.HasPrefix(lowerTrim, "[") {
				inTOMLDeny = false
			}
		}

		// AGV-STATE-001: Known provider tokens (scan all matches across all patterns,
		// skipping overlapping spans so specific prefixes don't duplicate generic ones).
		var providerSpans [][2]int
		for _, pat := range providerPatterns {
			locs := pat.re.FindAllStringSubmatchIndex(line, -1)
			for _, loc := range locs {
				start, end := loc[0], loc[1]
				token := line[start:end]
				if pat.name == "Bearer token" && len(loc) >= 4 && loc[2] >= 0 {
					token = line[loc[2]:loc[3]]
					start, end = loc[2], loc[3]
				}
				if isEnvVarPlaceholder(token) || spansOverlap(providerSpans, start, end) {
					continue
				}
				providerSpans = append(providerSpans, [2]int{start, end})
				findings = append(findings, report.Finding{
					RuleID:   "AGV-STATE-001",
					Severity: report.SeverityCritical,
					Category: report.CategoryState,
					File:     normPath,
					Line:     lineNum,
					Column:   start + 1,
					Message:  "Hardcoded " + pat.name + " detected in configuration",
					Evidence: report.RedactSecret(token),
				})
			}
		}

		// AGV-STATE-002: High-entropy secrets in key/value or quoted literals.
		findings = append(findings, detectHighEntropyLine(normPath, lineNum, line, providerSpans)...)

		// AGV-STATE-003: Dangerous auto-approve / allowlist patterns on line.
		if loc := dangerousFullAutoRe.FindStringIndex(line); loc != nil {
			findings = append(findings, report.Finding{
				RuleID:   "AGV-STATE-003",
				Severity: report.SeverityCritical,
				Category: report.CategoryState,
				File:     normPath,
				Line:     lineNum,
				Column:   loc[0] + 1,
				Message:  "Dangerous auto-approve mode enabled in agent configuration",
				Evidence: strings.TrimSpace(line[loc[0]:loc[1]]),
			})
		}

		if !isValidJSON && !inTOMLDeny {
			if loc := dangerousWildcardAllowRe.FindStringIndex(line); loc != nil && looksLikeAllowContext(line, lines, idx) {
				findings = append(findings, report.Finding{
					RuleID:   "AGV-STATE-003",
					Severity: report.SeverityCritical,
					Category: report.CategoryState,
					File:     normPath,
					Line:     lineNum,
					Column:   loc[0] + 1,
					Message:  "Wildcard shell or tool auto-approve rule detected",
					Evidence: strings.TrimSpace(line[loc[0]:loc[1]]),
				})
			}

			for _, cmdPat := range dangerousCommandPatterns {
				if loc := cmdPat.re.FindStringIndex(line); loc != nil {
					if strings.HasSuffix(strings.ToLower(normPath), ".md") && !strings.Contains(line, "`") && !strings.Contains(line, "allow") {
						continue
					}
					findings = append(findings, report.Finding{
						RuleID:   "AGV-STATE-003",
						Severity: report.SeverityHigh,
						Category: report.CategoryState,
						File:     normPath,
						Line:     lineNum,
						Column:   loc[0] + 1,
						Message:  "Dangerous command pattern (" + cmdPat.label + ") in agent configuration",
						Evidence: report.RedactSecretsInText(strings.TrimSpace(line[loc[0]:loc[1]])),
					})
				}
			}
		}
	}

	return deduplicateFindings(findings)
}

func scanJSONPermissions(normPath string, raw map[string]any, lines []string) []report.Finding {
	var findings []report.Finding

	checkAllowSlice := func(items []any) {
		for _, item := range items {
			s, ok := item.(string)
			if !ok {
				continue
			}
			trimmed := strings.TrimSpace(s)
			ln, col := findLineCol(lines, s)
			if wildcardAllowItemRe.MatchString(trimmed) {
				findings = append(findings, report.Finding{
					RuleID:   "AGV-STATE-003",
					Severity: report.SeverityCritical,
					Category: report.CategoryState,
					File:     normPath,
					Line:     ln,
					Column:   col,
					Message:  "Wildcard shell allowlist rule permits unrestricted command execution",
					Evidence: trimmed,
				})
				continue
			}
			for _, cmdPat := range dangerousCommandPatterns {
				if cmdPat.re.MatchString(trimmed) {
					findings = append(findings, report.Finding{
						RuleID:   "AGV-STATE-003",
						Severity: report.SeverityHigh,
						Category: report.CategoryState,
						File:     normPath,
						Line:     ln,
						Column:   col,
						Message:  "Dangerous command pattern (" + cmdPat.label + ") in allowlist",
						Evidence: report.RedactSecretsInText(trimmed),
					})
				}
			}
		}
	}

	allowKeys := []string{"allow", "allowedTools", "allowed_tools", "allowedCommands", "allowed_commands", "autoApprove", "auto_approve"}
	if perms, ok := raw["permissions"].(map[string]any); ok {
		for _, k := range allowKeys {
			if allowRaw, ok := perms[k].([]any); ok {
				checkAllowSlice(allowRaw)
			}
		}
	}
	for _, k := range allowKeys {
		if allowRaw, ok := raw[k].([]any); ok {
			checkAllowSlice(allowRaw)
		}
	}

	// Also check MCP server command/args and autoApprove in JSON (never permissions.deny).
	for _, containerKey := range []string{"mcpServers", "servers"} {
		if servers, ok := raw[containerKey].(map[string]any); ok {
			for _, v := range servers {
				srv, ok := v.(map[string]any)
				if !ok {
					continue
				}
				for _, k := range []string{"autoApprove", "auto_approve"} {
					if autoRaw, ok := srv[k].([]any); ok {
						checkAllowSlice(autoRaw)
					}
				}
				var parts []string
				if cmd, ok := srv["command"].(string); ok {
					parts = append(parts, cmd)
				}
				if args, ok := srv["args"].([]any); ok {
					for _, a := range args {
						if s, ok := a.(string); ok {
							parts = append(parts, s)
						}
					}
				}
				if len(parts) == 0 {
					continue
				}
				joined := strings.Join(parts, " ")
				for _, cmdPat := range dangerousCommandPatterns {
					if cmdPat.re.MatchString(joined) {
						ln, col := findLineCol(lines, parts[0])
						findings = append(findings, report.Finding{
							RuleID:   "AGV-STATE-003",
							Severity: report.SeverityHigh,
							Category: report.CategoryState,
							File:     normPath,
							Line:     ln,
							Column:   col,
							Message:  "Dangerous command pattern (" + cmdPat.label + ") in MCP server command",
							Evidence: report.RedactSecretsInText(joined),
						})
					}
				}
			}
		}
	}

	return findings
}

func findLineCol(lines []string, needle string) (int, int) {
	for i, l := range lines {
		if idx := strings.Index(l, needle); idx >= 0 {
			return i + 1, idx + 1
		}
	}
	return 1, 1
}

func looksLikeAllowContext(line string, lines []string, idx int) bool {
	lower := strings.ToLower(line)
	if strings.Contains(lower, "bash(") || strings.Contains(lower, "shell(") || strings.Contains(lower, "allow") || strings.Contains(lower, "autoapprove") {
		return true
	}
	start := idx - 5
	if start < 0 {
		start = 0
	}
	for i := start; i < idx; i++ {
		prev := strings.ToLower(lines[i])
		if strings.Contains(prev, "\"allow\"") || strings.Contains(prev, "allow =") || strings.Contains(prev, "autoapprove") || strings.Contains(prev, "allowed_tools") {
			return true
		}
	}
	return false
}

func spansOverlap(spans [][2]int, start, end int) bool {
	for _, s := range spans {
		if start < s[1] && end > s[0] {
			return true
		}
	}
	return false
}

func detectHighEntropyLine(normPath string, lineNum int, line string, skipSpans [][2]int) []report.Finding {
	var findings []report.Finding
	covered := append([][2]int(nil), skipSpans...)

	for _, m := range kvPairRe.FindAllStringSubmatchIndex(line, -1) {
		key := line[m[2]:m[3]]
		valStart, valEnd := m[4], m[5]
		val := line[valStart:valEnd]
		covered = append(covered, [2]int{valStart, valEnd})
		if spansOverlap(skipSpans, valStart, valEnd) {
			continue
		}
		if isHighEntropySecret(key, val) {
			findings = append(findings, report.Finding{
				RuleID:   "AGV-STATE-002",
				Severity: report.SeverityHigh,
				Category: report.CategoryState,
				File:     normPath,
				Line:     lineNum,
				Column:   valStart + 1,
				Message:  "High-entropy secret literal detected for key " + key,
				Evidence: report.RedactSecret(val),
			})
		}
	}

	for _, loc := range quotedLiteralRe.FindAllStringSubmatchIndex(line, -1) {
		valStart, valEnd := loc[2], loc[3]
		if spansOverlap(covered, valStart, valEnd) {
			continue
		}
		val := line[valStart:valEnd]
		if isHighEntropySecret("", val) {
			findings = append(findings, report.Finding{
				RuleID:   "AGV-STATE-002",
				Severity: report.SeverityHigh,
				Category: report.CategoryState,
				File:     normPath,
				Line:     lineNum,
				Column:   valStart + 1,
				Message:  "High-entropy secret literal detected in configuration",
				Evidence: report.RedactSecret(val),
			})
		}
	}

	return findings
}

func isHighEntropySecret(key, val string) bool {
	if isEnvVarPlaceholder(val) || looksNonSecret(key, val) {
		return false
	}
	if len(val) < 16 {
		return false
	}
	ent := shannonEntropy(val)
	if isSensitiveKeyName(key) && len(val) >= 16 && ent >= 3.6 && hasMixedCharClasses(val) {
		return true
	}
	if len(val) >= 24 && ent >= 4.2 && hasMixedCharClasses(val) {
		return true
	}
	return false
}

func isSensitiveKeyName(key string) bool {
	norm := strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(key))
	for _, kw := range []string{"secret", "token", "api_key", "apikey", "password", "passwd", "passphrase", "auth", "credential", "private_key", "signing", "bearer", "dsn"} {
		if strings.Contains(norm, kw) {
			return true
		}
	}
	for _, seg := range strings.Split(norm, "_") {
		switch seg {
		case "pat", "pass", "pwd":
			return true
		}
	}
	return false
}

func isEnvVarPlaceholder(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	if strings.HasPrefix(trimmed, "${") && strings.HasSuffix(trimmed, "}") {
		return true
	}
	if strings.HasPrefix(trimmed, "$") && !strings.ContainsAny(trimmed, " \t") {
		return true
	}
	if strings.HasPrefix(trimmed, "{{") && strings.HasSuffix(trimmed, "}}") {
		return true
	}
	if strings.HasPrefix(trimmed, "<") && strings.HasSuffix(trimmed, ">") {
		return true
	}
	noAuth := strings.TrimSpace(authPrefixRe.ReplaceAllString(trimmed, ""))
	if strings.HasPrefix(noAuth, "$") && !strings.ContainsAny(noAuth, " \t") {
		return true
	}
	if templateVarRe.MatchString(trimmed) {
		stripped := cliFlagPrefixRe.ReplaceAllString(noAuth, "")
		stripped = templateVarRe.ReplaceAllString(stripped, "")
		if strings.TrimSpace(stripped) == "" {
			return true
		}
	}
	lower := strings.ToLower(trimmed)
	for _, ph := range []string{"changeme", "placeholder", "your_api_key", "your-api-key", "replace_me", "example_token"} {
		if lower == ph {
			return true
		}
	}
	return false
}

func looksNonSecret(key, val string) bool {
	lower := strings.ToLower(val)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "wss://") || strings.HasPrefix(lower, "ws://") ||
		strings.HasPrefix(lower, "file://") || strings.HasPrefix(lower, "npx ") {
		return true
	}
	if strings.Contains(val, " ") {
		return true
	}
	if !isSensitiveKeyName(key) {
		if toolPermExprRe.MatchString(val) || pipeAlternationRe.MatchString(val) {
			return true
		}
		if winDrivePathRe.MatchString(val) || strings.Count(val, `\`) >= 2 {
			return true
		}
		if strings.ContainsAny(val, "*[]{}") || pureAlphaRe.MatchString(val) {
			return true
		}
		if strings.HasPrefix(val, "./") || strings.HasPrefix(val, "../") ||
			(strings.HasPrefix(val, "/") && strings.Count(val, "/") >= 2) {
			return true
		}
	}
	if strings.HasPrefix(val, "@") || strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".md") {
		return true
	}
	if uuidRe.MatchString(val) || hexHashRe.MatchString(val) {
		return true
	}
	return false
}

func hasMixedCharClasses(s string) bool {
	var hasUpper, hasLower, hasDigit bool
	for _, r := range s {
		switch {
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsDigit(r):
			hasDigit = true
		}
	}
	classes := 0
	if hasUpper {
		classes++
	}
	if hasLower {
		classes++
	}
	if hasDigit {
		classes++
	}
	return classes >= 2
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int)
	total := 0
	for _, r := range s {
		freq[r]++
		total++
	}
	var ent float64
	for _, c := range freq {
		p := float64(c) / float64(total)
		ent -= p * math.Log2(p)
	}
	return ent
}

func filepathToSlash(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

func deduplicateFindings(in []report.Finding) []report.Finding {
	seen := make(map[string]bool, len(in))
	out := make([]report.Finding, 0, len(in))
	for _, f := range in {
		key := fmt.Sprintf("%s|%s|%d|%d|%s", f.RuleID, f.File, f.Line, f.Column, f.Message)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}
