package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/ossamartinaaron09-ui/agvet/internal/lockfile"
	"github.com/ossamartinaaron09-ui/agvet/internal/report"
	"github.com/ossamartinaaron09-ui/agvet/internal/scanner/integrity"
	"github.com/ossamartinaaron09-ui/agvet/internal/scanner/state"
	"github.com/ossamartinaaron09-ui/agvet/internal/scanner/supplychain"
	"github.com/ossamartinaaron09-ui/agvet/internal/walk"
)

// BuildInfo carries version metadata injected at link time.
type BuildInfo struct {
	Version string
	Commit  string
	Date    string
}

// Execute runs the agvet CLI and returns a process exit code (0, 1, or 2).
func Execute(args []string, stdout, stderr io.Writer, isTTY bool, info BuildInfo) int {
	if info.Version == "" {
		info.Version = "dev"
	}
	if info.Commit == "" {
		info.Commit = "none"
	}
	if info.Date == "" {
		info.Date = "unknown"
	}

	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	useColor := isTTY && os.Getenv("NO_COLOR") == ""

	switch args[0] {
	case "scan":
		return runScan(args[1:], stdout, stderr, useColor, info)
	case "lock":
		return runLock(args[1:], stdout, stderr)
	case "verify":
		return runVerify(args[1:], stdout, stderr, useColor)
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "agvet %s (commit %s, built %s)\n", info.Version, info.Commit, info.Date)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "agvet: unknown command %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `agvet - static security and supply-chain auditor for AI agent environments

Usage:
  agvet scan [path] [--json] [--sarif] [--strict] [--ignore-file path]
  agvet lock [path] [--output agents.lock] [--ignore-file path]
  agvet verify [path] [--lockfile agents.lock] [--json] [--ignore-file path]
  agvet version

Exit codes:
  0  Clean / lockfile verified
  1  Policy findings detected or lockfile mismatch
  2  Runtime, I/O, or CLI usage error
`)
}

func runScan(args []string, stdout, stderr io.Writer, useColor bool, info BuildInfo) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output findings as JSON")
	sarifOut := fs.Bool("sarif", false, "output findings as SARIF v2.1.0")
	strict := fs.Bool("strict", false, "fail on medium severity findings")
	ignoreFile := fs.String("ignore-file", "", "path to ignore pattern file (default .agvetignore)")

	reordered := reorderArgs(args, map[string]bool{"--ignore-file": true, "-ignore-file": true})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *jsonOut && *sarifOut {
		_, _ = fmt.Fprintln(stderr, "agvet scan: --json and --sarif cannot be used together")
		return 2
	}
	if fs.NArg() > 1 {
		_, _ = fmt.Fprintln(stderr, "agvet scan: expected at most one target path")
		return 2
	}

	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}

	res, err := ScanPath(target, *ignoreFile, info.Version)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet scan: %v\n", err)
		return 2
	}

	switch {
	case *jsonOut:
		err = report.FormatJSON(stdout, res)
	case *sarifOut:
		err = report.FormatSARIF(stdout, res)
	default:
		err = report.FormatTTY(stdout, res, useColor)
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet scan: writing output: %v\n", err)
		return 2
	}

	return report.ExitCode(res, *strict)
}

// ScanPath executes all security scanners concurrently over target in strict read-only mode.
func ScanPath(target, ignoreFile, version string) (report.ScanResult, error) {
	files, err := walk.Discover(walk.Options{
		Root:       target,
		IgnoreFile: ignoreFile,
	})
	if err != nil {
		return report.ScanResult{}, err
	}

	if len(files) == 0 {
		return report.BuildResult(version, 0, nil), nil
	}

	workers := runtime.GOMAXPROCS(0)
	if workers < 1 {
		workers = 1
	}
	if workers > len(files) {
		workers = len(files)
	}

	jobs := make(chan walk.FileEntry, len(files))
	results := make(chan []report.Finding, len(files))

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				var fileFindings []report.Finding
				fileFindings = append(fileFindings, state.ScanFile(f.RelPath, f.Data, f.GitIgnored)...)
				fileFindings = append(fileFindings, supplychain.ScanFile(f.RelPath, f.Data)...)
				fileFindings = append(fileFindings, integrity.ScanFile(f.RelPath, f.Data)...)
				results <- fileFindings
			}
		}()
	}

	for _, f := range files {
		jobs <- f
	}
	close(jobs)
	wg.Wait()
	close(results)

	var all []report.Finding
	for batch := range results {
		all = append(all, batch...)
	}

	return report.BuildResult(version, len(files), all), nil
}

func runLock(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outputPath := fs.String("output", "agents.lock", "output lockfile path")
	ignoreFile := fs.String("ignore-file", "", "path to ignore pattern file (default .agvetignore)")

	reordered := reorderArgs(args, map[string]bool{
		"--output": true, "-output": true,
		"--ignore-file": true, "-ignore-file": true,
	})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		_, _ = fmt.Fprintln(stderr, "agvet lock: expected at most one target path")
		return 2
	}

	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}

	files, err := walk.Discover(walk.Options{
		Root:       target,
		IgnoreFile: *ignoreFile,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet lock: %v\n", err)
		return 2
	}

	lf := lockfile.Generate(files)
	payload, err := lockfile.Marshal(lf)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet lock: %v\n", err)
		return 2
	}

	if err := os.WriteFile(*outputPath, payload, 0o600); err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet lock: writing %s: %v\n", *outputPath, err)
		return 2
	}

	_, _ = fmt.Fprintf(stdout, "Wrote %s (%d files, %d MCP servers, %d permission configs)\n",
		*outputPath, len(lf.Files), len(lf.MCPServers), len(lf.Permissions))
	return 0
}

func runVerify(args []string, stdout, stderr io.Writer, useColor bool) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	lockPath := fs.String("lockfile", "", "path to lockfile (default agents.lock)")
	jsonOut := fs.Bool("json", false, "output verification diff as JSON")
	ignoreFile := fs.String("ignore-file", "", "path to ignore pattern file (default .agvetignore)")

	reordered := reorderArgs(args, map[string]bool{
		"--lockfile": true, "-lockfile": true,
		"--ignore-file": true, "-ignore-file": true,
	})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 1 {
		_, _ = fmt.Fprintln(stderr, "agvet verify: expected at most one target path")
		return 2
	}

	target := "."
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}

	resolvedLock := *lockPath
	if resolvedLock == "" {
		resolvedLock = "agents.lock"
		if _, err := os.Stat(resolvedLock); errors.Is(err, os.ErrNotExist) && target != "." {
			candidate := filepath.Join(target, "agents.lock")
			if _, candErr := os.Stat(candidate); candErr == nil {
				resolvedLock = candidate
			}
		}
	}
	resolvedLock = filepath.Clean(resolvedLock)
	lockInfo, err := os.Stat(resolvedLock)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet verify: reading lockfile %s: %v\n", resolvedLock, err)
		return 2
	}
	if !lockInfo.Mode().IsRegular() {
		_, _ = fmt.Fprintf(stderr, "agvet verify: lockfile %s is not a regular file\n", resolvedLock)
		return 2
	}
	const maxLockfileBytes = 10 * 1024 * 1024
	if lockInfo.Size() > maxLockfileBytes {
		_, _ = fmt.Fprintf(stderr, "agvet verify: lockfile %s exceeds maximum size limit\n", resolvedLock)
		return 2
	}

	// #nosec G304 -- resolvedLock is an explicit CLI --lockfile path or default agents.lock validated above
	rawLock, err := os.ReadFile(resolvedLock)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet verify: reading lockfile %s: %v\n", resolvedLock, err)
		return 2
	}

	expected, err := lockfile.Parse(rawLock)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet verify: %v\n", err)
		return 2
	}

	files, err := walk.Discover(walk.Options{
		Root:       target,
		IgnoreFile: *ignoreFile,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "agvet verify: %v\n", err)
		return 2
	}

	res := lockfile.Verify(expected, files)
	if *jsonOut {
		if err := lockfile.FormatVerifyJSON(stdout, res); err != nil {
			_, _ = fmt.Fprintf(stderr, "agvet verify: writing output: %v\n", err)
			return 2
		}
	} else {
		if err := lockfile.FormatVerifyTTY(stdout, res, useColor); err != nil {
			_, _ = fmt.Fprintf(stderr, "agvet verify: writing output: %v\n", err)
			return 2
		}
	}

	if !res.Clean {
		return 1
	}
	return 0
}

// reorderArgs moves flags (and their values) ahead of positional arguments so
// `agvet scan path --strict` and `agvet scan --strict path` behave identically.
func reorderArgs(args []string, valueFlags map[string]bool) []string {
	var flags []string
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, a)
	}
	return append(flags, positional...)
}
