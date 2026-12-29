package integrity

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/ossamartinaaron09-ui/agvet/internal/report"
	"github.com/ossamartinaaron09-ui/agvet/internal/walk"
)

// IsPermissionTarget reports whether relPath is an agent permission config.
func IsPermissionTarget(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(p)
	if strings.Contains("/"+p, "/.claude/") && strings.HasPrefix(base, "settings") && strings.HasSuffix(base, ".json") {
		return true
	}
	return walk.IsAgentDirConfigFile(p)
}

// IsMCPTarget reports whether relPath is an MCP configuration file.
func IsMCPTarget(relPath string) bool {
	return walk.IsMCPConfigPath(relPath)
}

// IsTarget reports whether relPath is scanned by the integrity scanner.
func IsTarget(relPath string) bool {
	return IsPermissionTarget(relPath) || IsMCPTarget(relPath)
}

var (
	dotEnvCmdRe       = regexp.MustCompile(`(?i)(?:--env-file(?:=\s*\\?["']?|\s+\\?["']?)|source\s+\\?["']?|\.\s+\\?["']?|dotenv(?:-cli)?\s+(?:-e\s+\\?["']?))(?:[^\s"'\\]*/)?\.env(?:\.[A-Za-z0-9_-]+)?\b`)
	dotEnvFileArgRe   = regexp.MustCompile(`(?:^|[/\\])\.env(?:\.[A-Za-z0-9_-]+)?$`)
	tomlEmptyDenyRe   = regexp.MustCompile(`(?i)^\s*(?:deny|denied_commands|denied_tools)\s*=\s*\[\s*\]`)
	tomlAllowKeyRe    = regexp.MustCompile(`(?i)^\s*(?:allow|allowed_commands|allowed_tools)\s*=`)
	tomlDenyKeyRe     = regexp.MustCompile(`(?i)^\s*(?:deny|denied_commands|denied_tools)\s*=`)
	bypassPermFieldRe = regexp.MustCompile(`(?i)["']?(?:defaultMode|bypassPermissions|bypass_permissions)["']?\s*[:=]\s*["']?(?:bypassPermissions|true)["']?`)
	authSchemeRe      = regexp.MustCompile(`(?i)^(?:bearer|token|basic)\s+`)
	envTemplateRe     = regexp.MustCompile(`\$\{[A-Za-z0-9_:.-]+\}`)
)

// ScanFile inspects agent permission and MCP config files for integrity gaps.
func ScanFile(relPath string, data []byte) []report.Finding {
	if !IsTarget(relPath) {
		return nil
	}

	normPath := strings.ReplaceAll(relPath, "\\", "/")
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	var findings []report.Finding

	if IsPermissionTarget(normPath) {
		findings = append(findings, scanPermissionFile(normPath, data, lines)...)
	}
	if IsMCPTarget(normPath) || IsPermissionTarget(normPath) {
		findings = append(findings, scanDotEnvBindings(normPath, data, lines)...)
	}
	if IsMCPTarget(normPath) {
		findings = append(findings, scanMCPEnvBlocks(normPath, data, lines)...)
	}

	return deduplicate(findings)
}

func scanPermissionFile(normPath string, data []byte, lines []string) []report.Finding {
	var findings []report.Finding

	for idx, line := range lines {
		if loc := bypassPermFieldRe.FindStringIndex(line); loc != nil {
			findings = append(findings, report.Finding{
				RuleID:   "AGV-INT-001",
				Severity: report.SeverityCritical,
				Category: report.CategoryIntegrity,
				File:     normPath,
				Line:     idx + 1,
				Column:   loc[0] + 1,
				Message:  "Permission bypass mode enabled in agent configuration",
				Evidence: strings.TrimSpace(line[loc[0]:loc[1]]),
			})
		}
	}

	lower := strings.ToLower(normPath)
	if strings.HasSuffix(lower, ".json") {
		var raw map[string]any
		if err := json.Unmarshal(data, &raw); err == nil {
			if perms, ok := raw["permissions"].(map[string]any); ok {
				denyVal, hasDeny := perms["deny"]
				denyList, _ := denyVal.([]any)
				hasNonEmptyAllow := false
				for _, ak := range []string{"allow", "allowedTools", "allowed_tools", "allowedCommands", "allowed_commands"} {
					if al, ok := perms[ak].([]any); ok && len(al) > 0 {
						hasNonEmptyAllow = true
						break
					}
				}
				shouldFlagMissing := !hasDeny && hasNonEmptyAllow && !isSafeEnvExample(normPath)
				shouldFlagEmpty := hasDeny && (denyVal == nil || len(denyList) == 0)
				if shouldFlagMissing || shouldFlagEmpty {
					ln, col := findLineCol(lines, `"deny"`)
					if ln == 1 && !hasDeny {
						ln, col = findLineCol(lines, `"permissions"`)
					}
					msg := "Missing deny rules in agent permissions configuration"
					if hasDeny {
						msg = "Empty deny rules list in agent permissions configuration"
					}
					findings = append(findings, report.Finding{
						RuleID:   "AGV-INT-001",
						Severity: report.SeverityHigh,
						Category: report.CategoryIntegrity,
						File:     normPath,
						Line:     ln,
						Column:   col,
						Message:  msg,
						Evidence: `"permissions.deny"`,
					})
				}
			} else {
				allowKey := ""
				for _, k := range []string{"allow", "allowedTools", "allowed_tools", "allowedCommands", "allowed_commands"} {
					if _, ok := raw[k]; ok {
						allowKey = k
						break
					}
				}
				if allowKey != "" {
					var denyVal any
					var hasDeny bool
					for _, dk := range []string{"deny", "deniedTools", "denied_tools", "deniedCommands", "denied_commands"} {
						if v, ok := raw[dk]; ok {
							denyVal = v
							hasDeny = true
							break
						}
					}
					denyList, _ := denyVal.([]any)
					if !hasDeny || denyVal == nil || len(denyList) == 0 {
						ln, col := findLineCol(lines, `"`+allowKey+`"`)
						msg := fmt.Sprintf("Top-level %s rules defined without corresponding deny rules", allowKey)
						if hasDeny {
							msg = fmt.Sprintf("Top-level %s rules paired with empty deny rules list", allowKey)
						}
						findings = append(findings, report.Finding{
							RuleID:   "AGV-INT-001",
							Severity: report.SeverityHigh,
							Category: report.CategoryIntegrity,
							File:     normPath,
							Line:     ln,
							Column:   col,
							Message:  msg,
							Evidence: fmt.Sprintf("%q without non-empty deny", allowKey),
						})
					}
				}
			}
		}
		return findings
	}

	if strings.HasSuffix(lower, ".toml") {
		hasAllow := false
		hasDeny := false
		allowLine := 1
		for idx, line := range lines {
			if tomlEmptyDenyRe.MatchString(line) {
				findings = append(findings, report.Finding{
					RuleID:   "AGV-INT-001",
					Severity: report.SeverityHigh,
					Category: report.CategoryIntegrity,
					File:     normPath,
					Line:     idx + 1,
					Column:   1,
					Message:  "Empty deny rules list in TOML agent configuration",
					Evidence: strings.TrimSpace(line),
				})
				hasDeny = true
			} else if tomlDenyKeyRe.MatchString(line) {
				hasDeny = true
			}
			if tomlAllowKeyRe.MatchString(line) {
				hasAllow = true
				allowLine = idx + 1
			}
		}
		if hasAllow && !hasDeny {
			findings = append(findings, report.Finding{
				RuleID:   "AGV-INT-001",
				Severity: report.SeverityHigh,
				Category: report.CategoryIntegrity,
				File:     normPath,
				Line:     allowLine,
				Column:   1,
				Message:  "Allowed commands/tools configured without deny rules",
				Evidence: "missing deny/denied_commands",
			})
		}
	}

	return findings
}

func scanDotEnvBindings(normPath string, data []byte, lines []string) []report.Finding {
	var findings []report.Finding

	for idx, line := range lines {
		if loc := dotEnvCmdRe.FindStringIndex(line); loc != nil {
			matched := strings.TrimSpace(line[loc[0]:loc[1]])
			if isSafeEnvExample(matched) {
				continue
			}
			findings = append(findings, report.Finding{
				RuleID:   "AGV-INT-002",
				Severity: report.SeverityHigh,
				Category: report.CategoryIntegrity,
				File:     normPath,
				Line:     idx + 1,
				Column:   loc[0] + 1,
				Message:  "Direct binding to .env file detected",
				Evidence: matched,
			})
		}
	}

	if strings.HasSuffix(strings.ToLower(normPath), ".json") {
		var raw map[string]any
		if err := json.Unmarshal(data, &raw); err == nil {
			servers := extractMCPServers(raw)
			names := sortedKeys(servers)
			for _, srvName := range names {
				srv, ok := servers[srvName].(map[string]any)
				if !ok {
					continue
				}
				for _, field := range []string{"envFile", "env_file"} {
					if val, ok := srv[field].(string); ok && val != "" && !isSafeEnvExample(val) {
						ln, col := findLineCol(lines, val)
						findings = append(findings, report.Finding{
							RuleID:   "AGV-INT-002",
							Severity: report.SeverityHigh,
							Category: report.CategoryIntegrity,
							File:     normPath,
							Line:     ln,
							Column:   col,
							Message:  fmt.Sprintf("MCP server %q binds directly to env file %q", srvName, val),
							Evidence: fmt.Sprintf("%s: %s", field, val),
						})
					}
				}
				if args, ok := srv["args"].([]any); ok {
					for _, a := range args {
						s, ok := a.(string)
						if !ok {
							continue
						}
						if dotEnvFileArgRe.MatchString(s) && !isSafeEnvExample(s) {
							ln, col := findLineCol(lines, s)
							findings = append(findings, report.Finding{
								RuleID:   "AGV-INT-002",
								Severity: report.SeverityHigh,
								Category: report.CategoryIntegrity,
								File:     normPath,
								Line:     ln,
								Column:   col,
								Message:  fmt.Sprintf("MCP server %q passes local .env path in args", srvName),
								Evidence: s,
							})
						}
					}
				}
			}
		}
	}

	return findings
}

func scanMCPEnvBlocks(normPath string, data []byte, lines []string) []report.Finding {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}

	var findings []report.Finding
	servers := extractMCPServers(raw)
	for _, srvName := range sortedKeys(servers) {
		srv, ok := servers[srvName].(map[string]any)
		if !ok {
			continue
		}
		for _, blockName := range []string{"env", "headers"} {
			blockMap, ok := srv[blockName].(map[string]any)
			if !ok {
				continue
			}
			for _, k := range sortedKeys(blockMap) {
				val, ok := blockMap[k].(string)
				if !ok {
					continue
				}
				if isEnvReference(val) {
					continue
				}
				if isSensitiveEnvKey(k) {
					ln, col := findLineCol(lines, `"`+k+`"`)
					findings = append(findings, report.Finding{
						RuleID:   "AGV-INT-003",
						Severity: report.SeverityCritical,
						Category: report.CategoryIntegrity,
						File:     normPath,
						Line:     ln,
						Column:   col,
						Message:  fmt.Sprintf("Plaintext credential in MCP server %q %s block for key %s", srvName, blockName, k),
						Evidence: fmt.Sprintf("%s=%s", k, report.RedactSecret(val)),
					})
				}
			}
		}
	}
	return findings
}

func extractMCPServers(raw map[string]any) map[string]any {
	out := make(map[string]any)
	for _, containerKey := range []string{"mcpServers", "servers"} {
		if m, ok := raw[containerKey].(map[string]any); ok {
			for k, v := range m {
				out[k] = v
			}
		}
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isSafeEnvExample(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, ".example") || strings.Contains(lower, ".sample") || strings.Contains(lower, ".template")
}

func isEnvReference(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	trimmed = strings.TrimSpace(authSchemeRe.ReplaceAllString(trimmed, ""))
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
	if envTemplateRe.MatchString(trimmed) {
		rest := envTemplateRe.ReplaceAllString(trimmed, "")
		if strings.Trim(rest, " \t:-_/=.") == "" {
			return true
		}
	}
	return false
}

func isSensitiveEnvKey(k string) bool {
	norm := strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToUpper(k))
	for _, kw := range []string{"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "AUTH", "CREDENTIAL", "PRIVATE", "DSN", "BEARER", "SIGNING", "APIKEY", "API_KEY"} {
		if strings.Contains(norm, kw) {
			return true
		}
	}
	for _, seg := range strings.Split(norm, "_") {
		switch seg {
		case "KEY", "PAT", "PASS", "PWD":
			return true
		}
	}
	return false
}

func findLineCol(lines []string, needle string) (int, int) {
	for i, l := range lines {
		if idx := strings.Index(l, needle); idx >= 0 {
			return i + 1, idx + 1
		}
	}
	return 1, 1
}

func deduplicate(in []report.Finding) []report.Finding {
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
