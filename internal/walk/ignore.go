package walk

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type ignoreRule struct {
	baseDir  string // slash-separated relative dir from scan root ("" for root)
	pattern  string
	negated  bool
	dirOnly  bool
	anchored bool
}

// Matcher evaluates gitignore-style patterns scoped by directory.
type Matcher struct {
	rules []ignoreRule
}

// NewMatcher creates an empty Matcher.
func NewMatcher() *Matcher {
	return &Matcher{}
}

// LoadFile reads ignore patterns from a file anchored at baseDir (relative slash path).
func (m *Matcher) LoadFile(filePath, baseDir string) error {
	cleanPath := filepath.Clean(filePath)
	info, err := os.Stat(cleanPath)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("ignore file %s is not a regular file", cleanPath)
	}
	if info.Size() > maxFileSizeBytes {
		return fmt.Errorf("ignore file %s exceeds maximum size limit (%d bytes)", cleanPath, maxFileSizeBytes)
	}
	// #nosec G304 -- cleanPath is a caller-supplied --ignore-file or repo-scoped ignore file validated above
	f, err := os.Open(cleanPath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSizeBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxFileSizeBytes {
		return fmt.Errorf("ignore file %s exceeds maximum size limit (%d bytes)", cleanPath, maxFileSizeBytes)
	}
	return m.parse(data, baseDir)
}

// Parse parses gitignore-style lines anchored at baseDir.
func (m *Matcher) Parse(data []byte, baseDir string) {
	_ = m.parse(data, baseDir)
}

func (m *Matcher) parse(data []byte, baseDir string) error {
	baseDir = strings.Trim(filepath.ToSlash(baseDir), "/")
	if baseDir == "." {
		baseDir = ""
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		// Trim unescaped trailing spaces.
		line = trimTrailingSpaces(line)
		if line == "" {
			continue
		}
		r := ignoreRule{baseDir: baseDir}
		if strings.HasPrefix(line, "!") {
			r.negated = true
			line = line[1:]
		} else if strings.HasPrefix(line, `\#`) || strings.HasPrefix(line, `\!`) {
			line = line[1:]
		}
		if line == "" {
			continue
		}
		if strings.HasSuffix(line, "/") {
			r.dirOnly = true
			line = strings.TrimSuffix(line, "/")
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "/") {
			r.anchored = true
			line = strings.TrimPrefix(line, "/")
		} else if strings.Contains(line, "/") {
			r.anchored = true
		}
		r.pattern = collapseDoubleStars(line)
		m.rules = append(m.rules, r)
	}
	return scanner.Err()
}

func collapseDoubleStars(pattern string) string {
	if !strings.Contains(pattern, "**") {
		return pattern
	}
	segs := strings.Split(pattern, "/")
	out := make([]string, 0, len(segs))
	for _, s := range segs {
		if s == "**" && len(out) > 0 && out[len(out)-1] == "**" {
			continue
		}
		out = append(out, s)
	}
	return strings.Join(out, "/")
}

func trimTrailingSpaces(s string) string {
	for len(s) > 0 && s[len(s)-1] == ' ' {
		if len(s) >= 2 && s[len(s)-2] == '\\' {
			return s[:len(s)-2] + " "
		}
		s = s[:len(s)-1]
	}
	return s
}

// Match returns true if relPath (slash-separated, relative to scan root) is ignored.
func (m *Matcher) Match(relPath string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	relPath = strings.Trim(filepath.ToSlash(relPath), "/")
	if relPath == "" || relPath == "." {
		return false
	}

	ignored := false
	for _, r := range m.rules {
		if r.dirOnly && !isDir {
			// If a rule only matches directories, also match files inside a matching dir
			// when checking full path prefixes.
			if matchRulePrefix(r, relPath) {
				ignored = !r.negated
			}
			continue
		}
		if matchRule(r, relPath, isDir) {
			ignored = !r.negated
		}
	}
	return ignored
}

func matchRulePrefix(r ignoreRule, relPath string) bool {
	sub, ok := relativeToBase(r.baseDir, relPath)
	if !ok {
		return false
	}
	parts := strings.Split(sub, "/")
	for i := 1; i < len(parts); i++ {
		prefix := strings.Join(parts[:i], "/")
		if matchPattern(r.pattern, prefix, r.anchored) {
			return true
		}
	}
	return false
}

func matchRule(r ignoreRule, relPath string, isDir bool) bool {
	sub, ok := relativeToBase(r.baseDir, relPath)
	if !ok {
		return false
	}
	if matchPattern(r.pattern, sub, r.anchored) {
		return true
	}
	if !r.dirOnly && !isDir {
		// Check if any parent directory matches an unanchored/anchored directory pattern.
		parts := strings.Split(sub, "/")
		for i := 1; i < len(parts); i++ {
			prefix := strings.Join(parts[:i], "/")
			if matchPattern(r.pattern, prefix, r.anchored) {
				return true
			}
		}
	}
	return false
}

func relativeToBase(baseDir, relPath string) (string, bool) {
	if baseDir == "" {
		return relPath, true
	}
	prefix := baseDir + "/"
	if !strings.HasPrefix(relPath, prefix) {
		return "", false
	}
	return strings.TrimPrefix(relPath, prefix), true
}

func matchPattern(pattern, target string, anchored bool) bool {
	if !anchored && !strings.Contains(pattern, "/") {
		// Match against basename or full target.
		return globMatch(pattern, path.Base(target))
	}
	return matchSegments(strings.Split(pattern, "/"), strings.Split(target, "/"))
}

func matchSegments(patSegs, pathSegs []string) bool {
	pIdx, sIdx := 0, 0
	starPat, starPath := -1, 0

	for sIdx < len(pathSegs) {
		if pIdx < len(patSegs) && patSegs[pIdx] == "**" {
			starPat = pIdx
			starPath = sIdx
			pIdx++
			continue
		}
		if pIdx < len(patSegs) && globMatch(patSegs[pIdx], pathSegs[sIdx]) {
			pIdx++
			sIdx++
			continue
		}
		if starPat != -1 {
			pIdx = starPat + 1
			starPath++
			sIdx = starPath
			continue
		}
		return false
	}

	for pIdx < len(patSegs) && patSegs[pIdx] == "**" {
		pIdx++
	}
	return pIdx == len(patSegs)
}

func globMatch(pattern, name string) bool {
	ok, err := path.Match(pattern, name)
	if err != nil {
		return pattern == name
	}
	return ok
}
