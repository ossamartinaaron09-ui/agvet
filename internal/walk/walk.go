package walk

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

const maxFileSizeBytes = 10 * 1024 * 1024 // 10 MiB safety cap

// FileEntry holds a discovered target file and its read-only contents.
type FileEntry struct {
	AbsPath    string
	RelPath    string
	Data       []byte
	GitIgnored bool
}

// Options configures repository traversal.
type Options struct {
	Root       string
	IgnoreFile string
}

// IsLocalStateFile reports whether relPath is a local agent state file that should
// normally be listed in .gitignore.
func IsLocalStateFile(relPath string) bool {
	p := strings.ToLower(filepath.ToSlash(relPath))
	base := path.Base(p)
	if base == ".aider.chat.history.md" || base == "settings.local.json" {
		return true
	}
	if strings.HasSuffix(p, "/.claude/settings.local.json") || p == ".claude/settings.local.json" {
		return true
	}
	if strings.Contains("/"+p, "/.codex/") && (strings.Contains(base, "history") || strings.Contains(base, "session")) {
		return true
	}
	if strings.Contains("/"+p, "/.cursor/") && (strings.HasSuffix(base, ".vscdb") || strings.Contains(base, "state")) {
		return true
	}
	return false
}

// IsMCPConfigPath reports whether relPath matches a known MCP server configuration file.
func IsMCPConfigPath(relPath string) bool {
	p := strings.ToLower(filepath.ToSlash(relPath))
	base := path.Base(p)
	switch base {
	case ".mcp.json", "mcp.json",
		"mcp_config.json", "mcp-config.json",
		"mcp_servers.json", "mcp-servers.json",
		"mcp-catalog.json", "mcp_catalog.json":
		return true
	}
	if (strings.HasPrefix(base, "mcp.") || strings.HasPrefix(base, ".mcp.")) && strings.HasSuffix(base, ".json") {
		return true
	}
	return p == ".vscode/mcp.json" || strings.HasSuffix(p, "/.vscode/mcp.json")
}

// IsAgentDirConfigFile reports whether relPath is a config/state/history file
// inside .codex/ or .cursor/ (excluding .cursor/rules/ and helper code scripts).
func IsAgentDirConfigFile(relPath string) bool {
	p := strings.ToLower(filepath.ToSlash(relPath))
	inCodex := strings.Contains("/"+p, "/.codex/")
	inCursor := strings.Contains("/"+p, "/.cursor/") && !strings.Contains("/"+p, "/.cursor/rules/")
	if !inCodex && !inCursor {
		return false
	}
	base := path.Base(p)
	ext := path.Ext(base)
	switch ext {
	case "", ".toml", ".json", ".jsonc", ".yaml", ".yml", ".jsonl", ".vscdb", ".db", ".sqlite", ".conf", ".cfg", ".ini", ".md":
		return true
	default:
		return false
	}
}

// IsRelevantFile reports whether relPath matches any scanner or lockfile target.
func IsRelevantFile(relPath string) bool {
	p := filepath.ToSlash(relPath)
	lower := strings.ToLower(p)
	base := path.Base(p)
	lowerBase := strings.ToLower(base)

	switch lowerBase {
	case "skill.md", "agents.md", "claude.md", ".cursorrules",
		".aider.chat.history.md", ".aider.conf.yml":
		return true
	}

	if IsMCPConfigPath(p) {
		return true
	}
	if strings.Contains("/"+lower, "/.claude/") && strings.HasPrefix(lowerBase, "settings") && strings.HasSuffix(lowerBase, ".json") {
		return true
	}
	if strings.Contains("/"+lower, "/.cursor/rules/") {
		return true
	}
	if IsAgentDirConfigFile(p) {
		return true
	}
	return false
}

// Discover traverses opts.Root concurrently without modifying any files or directories.
func Discover(opts Options) ([]FileEntry, error) {
	if opts.Root == "" {
		opts.Root = "."
	}
	info, err := os.Stat(opts.Root)
	if err != nil {
		return nil, err
	}

	// Single-file target mode.
	if !info.IsDir() {
		if info.Size() > maxFileSizeBytes {
			return nil, fmt.Errorf("file %s exceeds maximum size limit (%d bytes)", opts.Root, maxFileSizeBytes)
		}
		data, err := os.ReadFile(opts.Root)
		if err != nil {
			return nil, err
		}
		rel := filepath.ToSlash(filepath.Base(opts.Root))
		return []FileEntry{
			{
				AbsPath: opts.Root,
				RelPath: rel,
				Data:    data,
			},
		}, nil
	}

	agvetIgnore := NewMatcher()
	if opts.IgnoreFile != "" {
		if err := agvetIgnore.LoadFile(opts.IgnoreFile, ""); err != nil {
			return nil, fmt.Errorf("reading ignore file %s: %w", opts.IgnoreFile, err)
		}
	} else {
		defaultIgnore := filepath.Join(opts.Root, ".agvetignore")
		if linfo, statErr := os.Lstat(defaultIgnore); statErr == nil {
			if linfo.Mode().IsRegular() {
				if err := agvetIgnore.LoadFile(defaultIgnore, ""); err != nil {
					return nil, fmt.Errorf("reading %s: %w", defaultIgnore, err)
				}
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, fmt.Errorf("checking %s: %w", defaultIgnore, statErr)
		}
	}

	gitIgnore := NewMatcher()
	rootGitIgnore := filepath.Join(opts.Root, ".gitignore")
	if linfo, statErr := os.Lstat(rootGitIgnore); statErr == nil {
		if linfo.Mode().IsRegular() {
			if err := gitIgnore.LoadFile(rootGitIgnore, ""); err != nil {
				return nil, fmt.Errorf("reading %s: %w", rootGitIgnore, err)
			}
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, fmt.Errorf("checking %s: %w", rootGitIgnore, statErr)
	}

	type pendingFile struct {
		absPath    string
		relPath    string
		gitIgnored bool
		size       int64
	}

	var pending []pendingFile
	var walkErr error

	// Breadth/depth traversal collecting directory .gitignore rules in deterministic order.
	var walkDir func(absDir, relDir string, localGit *Matcher) error
	walkDir = func(absDir, relDir string, localGit *Matcher) error {
		entries, err := os.ReadDir(absDir)
		if err != nil {
			return err
		}

		// Load nested .gitignore if present (non-root), skipping symlinks.
		currentGit := localGit
		if relDir != "" {
			nestedGit := filepath.Join(absDir, ".gitignore")
			if linfo, statErr := os.Lstat(nestedGit); statErr == nil && linfo.Mode().IsRegular() {
				clone := &Matcher{rules: append([]ignoreRule(nil), localGit.rules...)}
				if loadErr := clone.LoadFile(nestedGit, relDir); loadErr == nil {
					currentGit = clone
				}
			}
		}

		for _, entry := range entries {
			name := entry.Name()
			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}
			absPath := filepath.Join(absDir, name)

			isDir := entry.IsDir()
			if entry.Type()&fs.ModeSymlink != 0 {
				// Skip symlinks to avoid loops or escaping the repository boundary.
				continue
			}

			if isDir {
				if name == ".git" || name == "node_modules" {
					continue
				}
				if agvetIgnore.Match(relPath, true) {
					continue
				}
				// Allow descending into agent config directories even if partially gitignored,
				// so local state files inside them can be checked for secrets.
				isAgentDir := name == ".claude" || name == ".codex" || name == ".cursor" || name == ".vscode"
				if !isAgentDir && currentGit.Match(relPath, true) {
					continue
				}
				if err := walkDir(absPath, relPath, currentGit); err != nil {
					return err
				}
				continue
			}

			if agvetIgnore.Match(relPath, false) {
				continue
			}
			if !IsRelevantFile(relPath) {
				continue
			}

			gitIgnored := currentGit.Match(relPath, false)
			if gitIgnored && !IsLocalStateFile(relPath) {
				continue
			}

			fInfo, err := entry.Info()
			if err != nil {
				return err
			}
			if fInfo.Size() > maxFileSizeBytes {
				continue
			}

			pending = append(pending, pendingFile{
				absPath:    absPath,
				relPath:    relPath,
				gitIgnored: gitIgnored,
				size:       fInfo.Size(),
			})
		}
		return nil
	}

	walkErr = walkDir(opts.Root, "", gitIgnore)
	if walkErr != nil {
		return nil, walkErr
	}

	if len(pending) == 0 {
		return nil, nil
	}

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > len(pending) {
		workers = len(pending)
	}

	jobs := make(chan pendingFile, len(pending))
	results := make(chan FileEntry, len(pending))
	errs := make(chan error, len(pending))

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				data, err := os.ReadFile(job.absPath)
				if err != nil {
					errs <- fmt.Errorf("reading %s: %w", job.relPath, err)
					return
				}
				results <- FileEntry{
					AbsPath:    job.absPath,
					RelPath:    job.relPath,
					Data:       data,
					GitIgnored: job.gitIgnored,
				}
			}
		}()
	}

	for _, p := range pending {
		jobs <- p
	}
	close(jobs)
	wg.Wait()
	close(results)
	close(errs)

	if err, ok := <-errs; ok {
		return nil, err
	}

	files := make([]FileEntry, 0, len(pending))
	for res := range results {
		files = append(files, res)
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].RelPath < files[j].RelPath
	})
	return files, nil
}
