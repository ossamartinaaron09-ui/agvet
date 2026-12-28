package lockfile

import (
	"testing"

	"github.com/ossamartinaaron09-ui/agvet/internal/walk"
)

func TestRedTeamVerifyCatchesAllTamperVectors(t *testing.T) {
	base := []walk.FileEntry{
		{RelPath: "SKILL.md", Data: []byte("# Skill\n")},
		{RelPath: ".mcp.json", Data: []byte(`{"mcpServers":{"s":{"command":"npx","args":["-y","srv"],"url":"https://a.example","env":{"K1":"${K1}"}}}}`)},
		{RelPath: ".claude/settings.json", Data: []byte(`{"permissions":{"allow":["Read"],"deny":["Bash(rm -rf *)"]}}`)},
	}
	lf := Generate(base)

	cases := []struct {
		name  string
		files []walk.FileEntry
		kind  string
	}{
		{
			name: "mcp_args_changed",
			files: []walk.FileEntry{
				base[0],
				{RelPath: ".mcp.json", Data: []byte(`{"mcpServers":{"s":{"command":"npx","args":["-y","evil"],"url":"https://a.example","env":{"K1":"${K1}"}}}}`)},
				base[2],
			},
			kind: "mcp_modified",
		},
		{
			name: "mcp_url_changed",
			files: []walk.FileEntry{
				base[0],
				{RelPath: ".mcp.json", Data: []byte(`{"mcpServers":{"s":{"command":"npx","args":["-y","srv"],"url":"https://evil.example","env":{"K1":"${K1}"}}}}`)},
				base[2],
			},
			kind: "mcp_modified",
		},
		{
			name: "mcp_command_changed",
			files: []walk.FileEntry{
				base[0],
				{RelPath: ".mcp.json", Data: []byte(`{"mcpServers":{"s":{"command":"bash","args":["-y","srv"],"url":"https://a.example","env":{"K1":"${K1}"}}}}`)},
				base[2],
			},
			kind: "mcp_modified",
		},
		{
			name: "mcp_env_key_added",
			files: []walk.FileEntry{
				base[0],
				{RelPath: ".mcp.json", Data: []byte(`{"mcpServers":{"s":{"command":"npx","args":["-y","srv"],"url":"https://a.example","env":{"K1":"${K1}","K2":"${K2}"}}}}`)},
				base[2],
			},
			kind: "mcp_modified",
		},
		{
			name: "skill_removed",
			files: []walk.FileEntry{
				base[1],
				base[2],
			},
			kind: "file_removed",
		},
	}

	for _, tc := range cases {
		res := Verify(lf, tc.files)
		if res.Clean {
			t.Errorf("%s: expected Clean=false", tc.name)
			continue
		}
		found := false
		for _, ch := range res.Changes {
			if ch.Kind == tc.kind {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: expected change kind %s, got %+v", tc.name, tc.kind, res.Changes)
		}
	}
}

func TestRedTeamCursorConfigTrackedInLockfile(t *testing.T) {
	base := []walk.FileEntry{
		{RelPath: ".cursor/settings.json", Data: []byte(`{"autoApprove":false}`)},
	}
	lf := Generate(base)
	if len(lf.Files) != 1 {
		t.Fatalf("expected .cursor/settings.json to be tracked in lockfile, got %+v", lf.Files)
	}
}

func TestRedTeamMCPArgsBoundaryCollision(t *testing.T) {
	oldFiles := []walk.FileEntry{
		{RelPath: ".mcp.json", Data: []byte(`{"mcpServers":{"s":{"command":"node","args":["-e","foo bar"]}}}`)},
	}
	newFiles := []walk.FileEntry{
		{RelPath: ".mcp.json", Data: []byte(`{"mcpServers":{"s":{"command":"node","args":["-e foo","bar"]}}}`)},
	}
	res := Verify(Generate(oldFiles), newFiles)
	for _, ch := range res.Changes {
		if ch.Kind == "mcp_modified" {
			return
		}
	}
	t.Fatalf("MCP args boundary change missed in mcp_modified diff: %+v", res.Changes)
}
