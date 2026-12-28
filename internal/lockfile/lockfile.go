package lockfile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/ossamartinaaron09-ui/agvet/internal/walk"
)

const CurrentVersion = "1"

// FileEntry records a canonicalized file digest in agents.lock.
type FileEntry struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
}

// MCPServerEntry records declared MCP server metadata without secret values.
type MCPServerEntry struct {
	Name       string   `json:"name"`
	SourceFile string   `json:"source_file"`
	Command    string   `json:"command,omitempty"`
	Args       []string `json:"args,omitempty"`
	URL        string   `json:"url,omitempty"`
	EnvKeys    []string `json:"env_keys,omitempty"`
	SHA256     string   `json:"sha256"`
}

// PermissionEntry records sorted allow and deny lists from agent configs.
type PermissionEntry struct {
	SourceFile string   `json:"source_file"`
	Allow      []string `json:"allow,omitempty"`
	Deny       []string `json:"deny,omitempty"`
}

// Lockfile is the deterministic snapshot written by `agvet lock`.
type Lockfile struct {
	Version     string            `json:"version"`
	Files       []FileEntry       `json:"files"`
	MCPServers  []MCPServerEntry  `json:"mcp_servers,omitempty"`
	Permissions []PermissionEntry `json:"permissions,omitempty"`
}

// Change describes a single difference detected by Verify.
type Change struct {
	Kind    string   `json:"kind"`
	Target  string   `json:"target"`
	Details []string `json:"details,omitempty"`
}

// VerifyResult captures lockfile verification status and deterministic diffs.
type VerifyResult struct {
	Clean   bool     `json:"clean"`
	Changes []Change `json:"changes"`
}

// Generate builds a deterministic Lockfile from discovered repository files.
func Generate(files []walk.FileEntry) Lockfile {
	lf := Lockfile{
		Version: CurrentVersion,
		Files:   make([]FileEntry, 0),
	}

	sorted := make([]walk.FileEntry, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].RelPath < sorted[j].RelPath
	})

	for _, f := range sorted {
		kind := classifyKind(f.RelPath)
		if kind == "" {
			continue
		}
		canon := canonicalizeContent(f.RelPath, f.Data)
		sum := sha256.Sum256(canon)
		lf.Files = append(lf.Files, FileEntry{
			Path:   f.RelPath,
			Kind:   kind,
			SHA256: hex.EncodeToString(sum[:]),
		})

		if kind == "mcp_config" {
			lf.MCPServers = append(lf.MCPServers, extractMCPEntries(f.RelPath, f.Data)...)
		}
		if kind == "agent_config" {
			if perm, ok := extractPermissionEntry(f.RelPath, f.Data); ok {
				lf.Permissions = append(lf.Permissions, perm)
			}
		}
	}

	sort.Slice(lf.Files, func(i, j int) bool {
		return lf.Files[i].Path < lf.Files[j].Path
	})
	sort.Slice(lf.MCPServers, func(i, j int) bool {
		if lf.MCPServers[i].SourceFile != lf.MCPServers[j].SourceFile {
			return lf.MCPServers[i].SourceFile < lf.MCPServers[j].SourceFile
		}
		return lf.MCPServers[i].Name < lf.MCPServers[j].Name
	})
	sort.Slice(lf.Permissions, func(i, j int) bool {
		return lf.Permissions[i].SourceFile < lf.Permissions[j].SourceFile
	})

	return lf
}

func classifyKind(relPath string) string {
	p := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(p)

	switch base {
	case "skill.md":
		return "skill"
	case "agents.md", "claude.md", ".cursorrules":
		return "instruction"
	case ".mcp.json", "mcp.json":
		return "mcp_config"
	}
	if strings.HasPrefix(base, "mcp") && strings.HasSuffix(base, ".json") {
		return "mcp_config"
	}
	if strings.HasSuffix(p, "/.vscode/mcp.json") || p == ".vscode/mcp.json" {
		return "mcp_config"
	}
	if strings.Contains("/"+p, "/.cursor/rules/") {
		return "instruction"
	}
	if strings.Contains("/"+p, "/.cursor/") {
		return "agent_config"
	}
	if strings.Contains("/"+p, "/.claude/") && strings.HasPrefix(base, "settings") && strings.HasSuffix(base, ".json") {
		return "agent_config"
	}
	if strings.Contains("/"+p, "/.codex/") {
		return "agent_config"
	}
	return ""
}

func canonicalizeContent(relPath string, data []byte) []byte {
	norm := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.HasSuffix(strings.ToLower(relPath), ".json") {
		var parsed any
		if err := json.Unmarshal([]byte(norm), &parsed); err == nil {
			if canon, err := json.Marshal(parsed); err == nil {
				return canon
			}
		}
	}
	lines := strings.Split(norm, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return []byte(strings.Join(lines, "\n"))
}

func extractMCPEntries(relPath string, data []byte) []MCPServerEntry {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	servers := make(map[string]any)
	for _, key := range []string{"mcpServers", "servers"} {
		if m, ok := raw[key].(map[string]any); ok {
			for k, v := range m {
				servers[k] = v
			}
		}
	}

	names := make([]string, 0, len(servers))
	for k := range servers {
		names = append(names, k)
	}
	sort.Strings(names)

	entries := make([]MCPServerEntry, 0, len(names))
	for _, name := range names {
		srv, ok := servers[name].(map[string]any)
		if !ok {
			continue
		}
		entry := MCPServerEntry{
			Name:       name,
			SourceFile: relPath,
		}
		if cmd, ok := srv["command"].(string); ok {
			entry.Command = cmd
		}
		if urlStr, ok := srv["url"].(string); ok {
			entry.URL = urlStr
		}
		if argsRaw, ok := srv["args"].([]any); ok {
			for _, a := range argsRaw {
				if s, ok := a.(string); ok {
					entry.Args = append(entry.Args, s)
				}
			}
		}
		if envMap, ok := srv["env"].(map[string]any); ok {
			for k := range envMap {
				entry.EnvKeys = append(entry.EnvKeys, k)
			}
			sort.Strings(entry.EnvKeys)
		}

		// Hash structural fields (never env secret values).
		payload, _ := json.Marshal(struct {
			Command string   `json:"command,omitempty"`
			Args    []string `json:"args,omitempty"`
			URL     string   `json:"url,omitempty"`
			EnvKeys []string `json:"env_keys,omitempty"`
		}{
			Command: entry.Command,
			Args:    entry.Args,
			URL:     entry.URL,
			EnvKeys: entry.EnvKeys,
		})
		sum := sha256.Sum256(payload)
		entry.SHA256 = hex.EncodeToString(sum[:])
		entries = append(entries, entry)
	}
	return entries
}

func extractPermissionEntry(relPath string, data []byte) (PermissionEntry, bool) {
	if !strings.HasSuffix(strings.ToLower(relPath), ".json") {
		return PermissionEntry{}, false
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return PermissionEntry{}, false
	}
	var allow, deny []string
	if perms, ok := raw["permissions"].(map[string]any); ok {
		allow = toStringSlice(perms["allow"])
		deny = toStringSlice(perms["deny"])
	} else {
		allow = toStringSlice(raw["allow"])
		deny = toStringSlice(raw["deny"])
	}
	if len(allow) == 0 && len(deny) == 0 {
		return PermissionEntry{}, false
	}
	sort.Strings(allow)
	sort.Strings(deny)
	return PermissionEntry{
		SourceFile: relPath,
		Allow:      allow,
		Deny:       deny,
	}, true
}

func toStringSlice(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, elem := range arr {
		if s, ok := elem.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Marshal serializes a Lockfile into deterministic indented JSON.
func Marshal(lf Lockfile) ([]byte, error) {
	data, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Parse deserializes and validates a Lockfile JSON payload.
func Parse(data []byte) (Lockfile, error) {
	var lf Lockfile
	if err := json.Unmarshal(data, &lf); err != nil {
		return Lockfile{}, fmt.Errorf("invalid lockfile JSON: %w", err)
	}
	if lf.Version == "" {
		return Lockfile{}, fmt.Errorf("missing lockfile version")
	}
	if lf.Version != CurrentVersion {
		return Lockfile{}, fmt.Errorf("unsupported lockfile version %q", lf.Version)
	}
	return lf, nil
}

// Verify compares expected Lockfile state against current discovered files.
func Verify(expected Lockfile, currentFiles []walk.FileEntry) VerifyResult {
	actual := Generate(currentFiles)
	var changes []Change

	// 1. Compare files.
	expFiles := make(map[string]FileEntry, len(expected.Files))
	for _, f := range expected.Files {
		expFiles[f.Path] = f
	}
	actFiles := make(map[string]FileEntry, len(actual.Files))
	for _, f := range actual.Files {
		actFiles[f.Path] = f
	}

	for p, ef := range expFiles {
		af, ok := actFiles[p]
		if !ok {
			changes = append(changes, Change{
				Kind:    "file_removed",
				Target:  p,
				Details: []string{fmt.Sprintf("removed %s (%s)", ef.Kind, shortHash(ef.SHA256))},
			})
			continue
		}
		if ef.SHA256 != af.SHA256 {
			changes = append(changes, Change{
				Kind:    "file_modified",
				Target:  p,
				Details: []string{fmt.Sprintf("sha256 %s -> %s", shortHash(ef.SHA256), shortHash(af.SHA256))},
			})
		}
	}
	for p, af := range actFiles {
		if _, ok := expFiles[p]; !ok {
			changes = append(changes, Change{
				Kind:    "file_added",
				Target:  p,
				Details: []string{fmt.Sprintf("added %s (%s)", af.Kind, shortHash(af.SHA256))},
			})
		}
	}

	// 2. Compare MCP servers.
	mcpKey := func(m MCPServerEntry) string { return m.SourceFile + "::" + m.Name }
	expMCP := make(map[string]MCPServerEntry, len(expected.MCPServers))
	for _, m := range expected.MCPServers {
		expMCP[mcpKey(m)] = m
	}
	actMCP := make(map[string]MCPServerEntry, len(actual.MCPServers))
	for _, m := range actual.MCPServers {
		actMCP[mcpKey(m)] = m
	}

	for k, em := range expMCP {
		am, ok := actMCP[k]
		if !ok {
			changes = append(changes, Change{
				Kind:    "mcp_removed",
				Target:  k,
				Details: []string{"MCP server removed"},
			})
			continue
		}
		if details := diffMCPEntry(em, am); len(details) > 0 {
			changes = append(changes, Change{
				Kind:    "mcp_modified",
				Target:  k,
				Details: details,
			})
		}
	}
	for k, am := range actMCP {
		if _, ok := expMCP[k]; !ok {
			var details []string
			if am.Command != "" {
				details = append(details, "command="+am.Command)
			}
			if am.URL != "" {
				details = append(details, "url="+am.URL)
			}
			if len(am.EnvKeys) > 0 {
				details = append(details, "env_keys="+strings.Join(am.EnvKeys, ","))
			}
			changes = append(changes, Change{
				Kind:    "mcp_added",
				Target:  k,
				Details: details,
			})
		}
	}

	// 3. Compare permissions.
	expPerms := make(map[string]PermissionEntry, len(expected.Permissions))
	for _, p := range expected.Permissions {
		expPerms[p.SourceFile] = p
	}
	actPerms := make(map[string]PermissionEntry, len(actual.Permissions))
	for _, p := range actual.Permissions {
		actPerms[p.SourceFile] = p
	}

	for src, ep := range expPerms {
		ap, ok := actPerms[src]
		if !ok {
			changes = append(changes, Change{
				Kind:    "permissions_removed",
				Target:  src,
				Details: []string{"permission block removed"},
			})
			continue
		}
		if details := diffPermissions(ep, ap); len(details) > 0 {
			changes = append(changes, Change{
				Kind:    "permissions_modified",
				Target:  src,
				Details: details,
			})
		}
	}
	for src, ap := range actPerms {
		if _, ok := expPerms[src]; !ok {
			var details []string
			for _, a := range ap.Allow {
				details = append(details, "+allow: "+a)
			}
			for _, d := range ap.Deny {
				details = append(details, "+deny: "+d)
			}
			changes = append(changes, Change{
				Kind:    "permissions_added",
				Target:  src,
				Details: details,
			})
		}
	}

	sort.Slice(changes, func(i, j int) bool {
		if changes[i].Target != changes[j].Target {
			return changes[i].Target < changes[j].Target
		}
		return changes[i].Kind < changes[j].Kind
	})
	if changes == nil {
		changes = []Change{}
	}

	return VerifyResult{
		Clean:   len(changes) == 0,
		Changes: changes,
	}
}

func diffMCPEntry(oldE, newE MCPServerEntry) []string {
	var details []string
	if oldE.Command != newE.Command {
		details = append(details, fmt.Sprintf("command: %q -> %q", oldE.Command, newE.Command))
	}
	if !slices.Equal(oldE.Args, newE.Args) {
		details = append(details, fmt.Sprintf("args: %v -> %v", oldE.Args, newE.Args))
	}
	if oldE.URL != newE.URL {
		details = append(details, fmt.Sprintf("url: %q -> %q", oldE.URL, newE.URL))
	}
	addedEnv, removedEnv := diffStringSlices(oldE.EnvKeys, newE.EnvKeys)
	for _, k := range addedEnv {
		details = append(details, "+env_key: "+k)
	}
	for _, k := range removedEnv {
		details = append(details, "-env_key: "+k)
	}
	return details
}

func diffPermissions(oldP, newP PermissionEntry) []string {
	var details []string
	addedAllow, removedAllow := diffStringSlices(oldP.Allow, newP.Allow)
	for _, a := range addedAllow {
		details = append(details, "+allow: "+a)
	}
	for _, a := range removedAllow {
		details = append(details, "-allow: "+a)
	}
	addedDeny, removedDeny := diffStringSlices(oldP.Deny, newP.Deny)
	for _, d := range addedDeny {
		details = append(details, "+deny: "+d)
	}
	for _, d := range removedDeny {
		details = append(details, "-deny: "+d)
	}
	return details
}

func diffStringSlices(oldS, newS []string) (added, removed []string) {
	oldSet := make(map[string]bool, len(oldS))
	for _, s := range oldS {
		oldSet[s] = true
	}
	newSet := make(map[string]bool, len(newS))
	for _, s := range newS {
		newSet[s] = true
	}
	for _, s := range newS {
		if !oldSet[s] {
			added = append(added, s)
		}
	}
	for _, s := range oldS {
		if !newSet[s] {
			removed = append(removed, s)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func shortHash(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12]
}

// FormatVerifyTTY renders a deterministic human-readable verification diff.
func FormatVerifyTTY(w io.Writer, res VerifyResult, color bool) error {
	if res.Clean {
		_, err := fmt.Fprintln(w, "OK: repository matches lockfile")
		return err
	}
	for _, ch := range res.Changes {
		if color {
			if _, err := fmt.Fprintf(w, "\033[1;31m[%s]\033[0m %s\n", ch.Kind, ch.Target); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprintf(w, "[%s] %s\n", ch.Kind, ch.Target); err != nil {
				return err
			}
		}
		for _, d := range ch.Details {
			if _, err := fmt.Fprintf(w, "  %s\n", d); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintf(w, "Verification failed: %d change(s) detected\n", len(res.Changes))
	return err
}

// FormatVerifyJSON renders deterministic JSON for verification output.
func FormatVerifyJSON(w io.Writer, res VerifyResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(res)
}
