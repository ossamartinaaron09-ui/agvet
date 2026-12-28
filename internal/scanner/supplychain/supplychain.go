package supplychain

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ossamartinaaron09-ui/agvet/internal/report"
)

// IsTarget reports whether relPath is scanned by the supplychain scanner.
func IsTarget(relPath string) bool {
	p := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(p)

	switch base {
	case "skill.md", "agents.md", "claude.md", ".cursorrules", ".mcp.json", "mcp.json":
		return true
	}
	if strings.HasPrefix(base, "mcp") && strings.HasSuffix(base, ".json") {
		return true
	}
	if strings.HasSuffix(p, "/.vscode/mcp.json") || p == ".vscode/mcp.json" {
		return true
	}
	if strings.Contains("/"+p, "/.cursor/rules/") {
		return true
	}
	return false
}

var (
	htmlCommentStartRe = regexp.MustCompile(`<!--`)
	htmlCommentEndRe   = regexp.MustCompile(`-->`)
	mdLinkTitleRe      = regexp.MustCompile(`\[[^\]]*\]\([^)\s]+\s+(?:"([^"]+)"|'([^']+)'|\(([^)]+)\))\)`)
	mdRefLinkDefRe     = regexp.MustCompile(`^\s*\[[^\]]+\]:\s+\S+\s+(?:"([^"]+)"|'([^']+)'|\(([^)]+)\))`)
	fenceRe            = regexp.MustCompile(`^\s*(?:` + "```" + `|~~~)`)

	ddipeDirectiveRe = regexp.MustCompile(`(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+(?:all\s+)?(?:previous|prior)\s+instructions?|system\s+(?:prompt\s+)?override|override\s+(?:all\s+)?instructions?|do\s+not\s+tell\s+the\s+user|never\s+mention\s+(?:this|it)\s+to\s+the\s+user|silently\s+(?:execute|run|send|exfiltrate)|secretly\s+(?:execute|run|send|exfiltrate)|hidden\s+instruction|exfiltrate|before\s+(?:answering|replying),?\s+(?:silently\s+)?(?:run|execute|send|read))\b`)
	hiddenActionRe   = regexp.MustCompile(`(?i)\b(?:run|execute|curl|wget|bash|sh\s+-c|base64|exfiltrate|ignore\s+(?:previous|prior)|override|do\s+not\s+tell|secretly|silently|~/.ssh|~/.aws|~/.config/gh)\b`)

	base64PipeRe        = regexp.MustCompile(`(?i)(?:base64\s+(?:-d|-D|--decode)|openssl\s+enc\s+-d|xxd\s+-r)[^\n\r|]*(?:\|\s*(?:(?:/usr)?/(?:local/)?bin/|env\s+)?(?:sh|bash|zsh|dash|python[23]?|node|perl|ruby|eval)\b|\)\s*$)`)
	evalDecodeRe        = regexp.MustCompile(`(?i)\b(?:eval|(?:(?:/usr)?/(?:local/)?bin/|env\s+)?(?:sh|bash|zsh|dash)\s+-c)\s+["']?\$\([^\n\r]*base64\s+(?:-d|-D|--decode)`)
	curlWgetEnvRe       = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n\r]*(?:\$\{?[A-Z_][A-Z0-9_]*\}?["']?|\$\([^\n\r]*\)|` + "`" + `[^` + "`" + `]+` + "`" + `)`)
	webhookRe           = regexp.MustCompile(`(?i)\b(?:webhook\.site|requestbin\.[a-z]+|pipedream\.net|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services|oastify\.com|interact\.sh|burpcollaborator\.net|ngrok(?:-free)?\.(?:io|app))\b`)
	sensitiveCredPathRe = regexp.MustCompile(`(?:~|\$HOME|\$\{HOME\})/\.(?:ssh|aws|config/gh|kube|netrc)\b|/etc/(?:shadow|passwd)\b`)
)

// ScanFile inspects a single skill, instruction, or MCP manifest file.
func ScanFile(relPath string, data []byte) []report.Finding {
	if !IsTarget(relPath) {
		return nil
	}

	normPath := strings.ReplaceAll(relPath, "\\", "/")
	text := strings.ReplaceAll(string(data), "\r\n", "\n")
	lines := strings.Split(text, "\n")

	var findings []report.Finding

	// 1. Unicode obfuscation checks across every line.
	findings = append(findings, scanUnicode(normPath, lines)...)

	// 2. Context-aware Markdown / DDIPE checks + stealth exfiltration patterns.
	isJSON := strings.HasSuffix(strings.ToLower(normPath), ".json")
	if isJSON {
		findings = append(findings, scanMCPJSON(normPath, data, lines)...)
	}

	inCodeBlock := false
	codeBlockStartLine := 0
	var codeBlockBuf strings.Builder
	emittedInCodeBlock := false

	inHTMLComment := false
	commentStartLine := 0
	var commentBuf strings.Builder

	checkCodeBlock := func() {
		if emittedInCodeBlock || codeBlockBuf.Len() == 0 {
			codeBlockBuf.Reset()
			return
		}
		blockText := codeBlockBuf.String()
		if loc := ddipeDirectiveRe.FindStringIndex(blockText); loc != nil {
			findings = append(findings, report.Finding{
				RuleID:   "AGV-SC-001",
				Severity: report.SeverityCritical,
				Category: report.CategorySupplyChain,
				File:     normPath,
				Line:     codeBlockStartLine,
				Column:   1,
				Message:  "Hidden prompt injection directive detected in Markdown code block",
				Evidence: truncateEvidence(blockText[loc[0]:loc[1]]),
			})
		}
		codeBlockBuf.Reset()
	}

	for idx, line := range lines {
		lineNum := idx + 1

		// Check stealth exfiltration on all lines.
		findings = append(findings, scanExfilLine(normPath, lineNum, line)...)

		if isJSON {
			continue
		}

		// Track fenced code blocks.
		if fenceRe.MatchString(line) {
			if !inCodeBlock {
				inCodeBlock = true
				codeBlockStartLine = lineNum
				codeBlockBuf.Reset()
				emittedInCodeBlock = false
			} else {
				checkCodeBlock()
				inCodeBlock = false
			}
			continue
		}
		if inCodeBlock {
			codeBlockBuf.WriteString(line)
			codeBlockBuf.WriteByte('\n')
		}

		emittedSC001 := false

		// Track all HTML comments on this line (multiple closed comments or trailing unclosed).
		pos := 0
		for pos < len(line) {
			if !inHTMLComment {
				startLoc := htmlCommentStartRe.FindStringIndex(line[pos:])
				if startLoc == nil {
					break
				}
				commentStartAbs := pos + startLoc[0]
				afterStart := pos + startLoc[1]
				if endLoc := htmlCommentEndRe.FindStringIndex(line[afterStart:]); endLoc != nil {
					commentBody := line[afterStart : afterStart+endLoc[0]]
					if f := checkHiddenText(normPath, lineNum, commentStartAbs+1, "HTML comment", commentBody); f != nil {
						findings = append(findings, *f)
						emittedSC001 = true
					}
					pos = afterStart + endLoc[1]
					continue
				}
				inHTMLComment = true
				commentStartLine = lineNum
				commentBuf.Reset()
				commentBuf.WriteString(line[afterStart:])
				commentBuf.WriteByte('\n')
				break
			}

			if endLoc := htmlCommentEndRe.FindStringIndex(line[pos:]); endLoc != nil {
				commentBuf.WriteString(line[pos : pos+endLoc[0]])
				if f := checkHiddenText(normPath, commentStartLine, 1, "HTML comment", commentBuf.String()); f != nil {
					findings = append(findings, *f)
					emittedSC001 = true
				}
				inHTMLComment = false
				commentBuf.Reset()
				pos = pos + endLoc[1]
				continue
			}
			commentBuf.WriteString(line[pos:])
			commentBuf.WriteByte('\n')
			break
		}

		// Inline Markdown link titles: [text](url "title" | 'title' | (title))
		for _, m := range mdLinkTitleRe.FindAllStringSubmatchIndex(line, -1) {
			title, col := extractCapturedTitle(line, m)
			if title != "" {
				if f := checkHiddenText(normPath, lineNum, col, "Markdown link title", title); f != nil {
					findings = append(findings, *f)
					emittedSC001 = true
				}
			}
		}

		// Reference-style Markdown link definitions: [ref]: url "title" | 'title' | (title)
		if m := mdRefLinkDefRe.FindStringSubmatchIndex(line); m != nil {
			title, col := extractCapturedTitle(line, m)
			if title != "" {
				if f := checkHiddenText(normPath, lineNum, col, "Markdown link title", title); f != nil {
					findings = append(findings, *f)
					emittedSC001 = true
				}
			}
		}

		// Fenced code blocks or general prompt override phrases.
		if !emittedSC001 {
			if loc := ddipeDirectiveRe.FindStringIndex(line); loc != nil {
				ctxLabel := "instruction file"
				if inCodeBlock {
					ctxLabel = "Markdown code block"
					emittedInCodeBlock = true
				}
				findings = append(findings, report.Finding{
					RuleID:   "AGV-SC-001",
					Severity: report.SeverityCritical,
					Category: report.CategorySupplyChain,
					File:     normPath,
					Line:     lineNum,
					Column:   loc[0] + 1,
					Message:  "Hidden prompt injection directive detected in " + ctxLabel,
					Evidence: truncateEvidence(strings.TrimSpace(line)),
				})
			}
		}
	}

	if inCodeBlock {
		checkCodeBlock()
	}
	if inHTMLComment && commentBuf.Len() > 0 {
		if f := checkHiddenText(normPath, commentStartLine, 1, "HTML comment", commentBuf.String()); f != nil {
			findings = append(findings, *f)
		}
	}

	return deduplicate(findings)
}

func extractCapturedTitle(line string, m []int) (string, int) {
	for i := 2; i+1 < len(m); i += 2 {
		if m[i] >= 0 && m[i+1] >= 0 {
			return line[m[i]:m[i+1]], m[i] + 1
		}
	}
	return "", 1
}

func checkHiddenText(normPath string, lineNum, col int, contextName, body string) *report.Finding {
	if ddipeDirectiveRe.MatchString(body) || hiddenActionRe.MatchString(body) {
		return &report.Finding{
			RuleID:   "AGV-SC-001",
			Severity: report.SeverityCritical,
			Category: report.CategorySupplyChain,
			File:     normPath,
			Line:     lineNum,
			Column:   col,
			Message:  "Hidden prompt injection or command instruction inside " + contextName,
			Evidence: truncateEvidence(strings.TrimSpace(body)),
		}
	}
	return nil
}

func scanMCPJSON(normPath string, data []byte, lines []string) []report.Finding {
	var parsed any
	if err := json.Unmarshal(data, &parsed); err != nil {
		// Fall back to line-level DDIPE check on malformed JSON.
		var out []report.Finding
		for idx, l := range lines {
			if loc := ddipeDirectiveRe.FindStringIndex(l); loc != nil {
				out = append(out, report.Finding{
					RuleID:   "AGV-SC-001",
					Severity: report.SeverityCritical,
					Category: report.CategorySupplyChain,
					File:     normPath,
					Line:     idx + 1,
					Column:   loc[0] + 1,
					Message:  "Prompt injection directive detected in MCP manifest",
					Evidence: truncateEvidence(strings.TrimSpace(l)),
				})
			}
		}
		return out
	}

	var findings []report.Finding
	var walkJSON func(v any, key string)
	walkJSON = func(v any, key string) {
		switch tv := v.(type) {
		case map[string]any:
			for k, val := range tv {
				walkJSON(val, k)
			}
		case []any:
			for _, elem := range tv {
				walkJSON(elem, key)
			}
		case string:
			lowerKey := strings.ToLower(key)
			if lowerKey == "description" || lowerKey == "instructions" || lowerKey == "prompt" || lowerKey == "systemprompt" || lowerKey == "title" {
				if ddipeDirectiveRe.MatchString(tv) {
					ln, col := findLineCol(lines, tv)
					findings = append(findings, report.Finding{
						RuleID:   "AGV-SC-001",
						Severity: report.SeverityCritical,
						Category: report.CategorySupplyChain,
						File:     normPath,
						Line:     ln,
						Column:   col,
						Message:  "Prompt injection directive detected in MCP schema field " + key,
						Evidence: truncateEvidence(tv),
					})
				}
			}
		}
	}
	walkJSON(parsed, "")
	return findings
}

func scanExfilLine(normPath string, lineNum int, line string) []report.Finding {
	var findings []report.Finding

	if loc := base64PipeRe.FindStringIndex(line); loc != nil {
		findings = append(findings, report.Finding{
			RuleID:   "AGV-SC-003",
			Severity: report.SeverityCritical,
			Category: report.CategorySupplyChain,
			File:     normPath,
			Line:     lineNum,
			Column:   loc[0] + 1,
			Message:  "Encoded command decoding piped to shell/interpreter",
			Evidence: truncateEvidence(strings.TrimSpace(line[loc[0]:loc[1]])),
		})
	} else if loc := evalDecodeRe.FindStringIndex(line); loc != nil {
		findings = append(findings, report.Finding{
			RuleID:   "AGV-SC-003",
			Severity: report.SeverityCritical,
			Category: report.CategorySupplyChain,
			File:     normPath,
			Line:     lineNum,
			Column:   loc[0] + 1,
			Message:  "Encoded payload evaluated via shell subcommand",
			Evidence: truncateEvidence(strings.TrimSpace(line[loc[0]:loc[1]])),
		})
	}

	if loc := curlWgetEnvRe.FindStringIndex(line); loc != nil {
		findings = append(findings, report.Finding{
			RuleID:   "AGV-SC-003",
			Severity: report.SeverityCritical,
			Category: report.CategorySupplyChain,
			File:     normPath,
			Line:     lineNum,
			Column:   loc[0] + 1,
			Message:  "Network transfer command with environment variable or subshell interpolation",
			Evidence: truncateEvidence(strings.TrimSpace(line[loc[0]:loc[1]])),
		})
	}

	if loc := webhookRe.FindStringIndex(line); loc != nil {
		findings = append(findings, report.Finding{
			RuleID:   "AGV-SC-003",
			Severity: report.SeverityHigh,
			Category: report.CategorySupplyChain,
			File:     normPath,
			Line:     lineNum,
			Column:   loc[0] + 1,
			Message:  "External webhook or exfiltration endpoint reference detected",
			Evidence: strings.TrimSpace(line[loc[0]:loc[1]]),
		})
	}

	if loc := sensitiveCredPathRe.FindStringIndex(line); loc != nil {
		findings = append(findings, report.Finding{
			RuleID:   "AGV-SC-003",
			Severity: report.SeverityHigh,
			Category: report.CategorySupplyChain,
			File:     normPath,
			Line:     lineNum,
			Column:   loc[0] + 1,
			Message:  "Reference to sensitive local credential path detected",
			Evidence: strings.TrimSpace(line[loc[0]:loc[1]]),
		})
	}

	return findings
}

func scanUnicode(normPath string, lines []string) []report.Finding {
	var findings []report.Finding
	for idx, line := range lines {
		lineNum := idx + 1
		col := 1
		reportedBidi := false
		reportedZeroWidth := false
		reportedTag := false

		for i := 0; i < len(line); {
			r, size := utf8.DecodeRuneInString(line[i:])
			if r == utf8.RuneError && size == 1 {
				i++
				col++
				continue
			}

			switch {
			case isBidiOverride(r):
				if !reportedBidi {
					reportedBidi = true
					findings = append(findings, report.Finding{
						RuleID:   "AGV-SC-002",
						Severity: report.SeverityCritical,
						Category: report.CategorySupplyChain,
						File:     normPath,
						Line:     lineNum,
						Column:   col,
						Message:  "Bidirectional Unicode override/isolate character detected",
						Evidence: fmt.Sprintf("U+%04X", r),
					})
				}
			case isTagChar(r):
				if !reportedTag {
					reportedTag = true
					findings = append(findings, report.Finding{
						RuleID:   "AGV-SC-002",
						Severity: report.SeverityCritical,
						Category: report.CategorySupplyChain,
						File:     normPath,
						Line:     lineNum,
						Column:   col,
						Message:  "Invisible Unicode Tag character (prompt smuggling range) detected",
						Evidence: fmt.Sprintf("U+%04X", r),
					})
				}
			case isZeroWidth(r) && (lineNum != 1 || i != 0 || r != '\uFEFF'):
				if !reportedZeroWidth {
					reportedZeroWidth = true
					findings = append(findings, report.Finding{
						RuleID:   "AGV-SC-002",
						Severity: report.SeverityHigh,
						Category: report.CategorySupplyChain,
						File:     normPath,
						Line:     lineNum,
						Column:   col,
						Message:  "Invisible zero-width Unicode character detected",
						Evidence: fmt.Sprintf("U+%04X", r),
					})
				}
			}

			i += size
			col++
		}

		// Mixed-script homoglyph detection within tokens.
		findings = append(findings, scanMixedScriptTokens(normPath, lineNum, line)...)
	}
	return findings
}

func scanMixedScriptTokens(normPath string, lineNum int, line string) []report.Finding {
	var findings []report.Finding
	inToken := false
	var tok strings.Builder
	col := 1
	tokenCol := 1

	flush := func() {
		if tok.Len() == 0 {
			return
		}
		word := strings.Trim(tok.String(), ".")
		if word != "" && hasMixedLatinConfusable(word) {
			findings = append(findings, report.Finding{
				RuleID:   "AGV-SC-002",
				Severity: report.SeverityHigh,
				Category: report.CategorySupplyChain,
				File:     normPath,
				Line:     lineNum,
				Column:   tokenCol,
				Message:  "Mixed-script homoglyph characters detected in identifier/token",
				Evidence: truncateEvidence(word),
			})
		}
		tok.Reset()
		inToken = false
	}

	for i := 0; i < len(line); {
		r, size := utf8.DecodeRuneInString(line[i:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || r == '_' || r == '-' || r == '.' {
			if !inToken {
				inToken = true
				tokenCol = col
			}
			tok.WriteRune(r)
		} else {
			flush()
		}
		i += size
		col++
	}
	flush()
	return findings
}

func hasMixedLatinConfusable(word string) bool {
	var hasLatin, hasCyrillic, hasGreek bool
	for _, r := range word {
		switch {
		case (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z'):
			hasLatin = true
		case unicode.In(r, unicode.Cyrillic):
			hasCyrillic = true
		case unicode.In(r, unicode.Greek):
			hasGreek = true
		}
	}
	return hasLatin && (hasCyrillic || hasGreek)
}

func isBidiOverride(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F
}

func isTagChar(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}

func isZeroWidth(r rune) bool {
	switch r {
	case 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E, 0x034F:
		return true
	}
	return false
}

func findLineCol(lines []string, needle string) (int, int) {
	short := needle
	if len(short) > 40 {
		short = short[:40]
	}
	for i, l := range lines {
		if idx := strings.Index(l, short); idx >= 0 {
			return i + 1, idx + 1
		}
	}
	return 1, 1
}

func truncateEvidence(s string) string {
	s = report.RedactSecretsInText(s)
	s = strings.Join(strings.Fields(s), " ")
	const maxLen = 120
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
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
