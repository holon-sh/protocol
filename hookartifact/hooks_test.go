package hookartifact

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/holon-sh/protocol"
)

func TestDiscoveryContract(t *testing.T) {
	for _, tc := range []struct {
		name    string
		files   fstest.MapFS
		invalid bool
	}{
		{
			"all events and runtimes",
			fstest.MapFS{
				"hooks/pre-deploy.ts":  {Data: []byte("export {}")},
				"hooks/post-deploy.py": {Data: []byte("pass")},
				"hooks/pre-delete.js":  {Data: []byte("")},
				"hooks/post-delete":    {Data: []byte("#!/bin/sh\n"), Mode: 0o755},
			},
			false,
		},
		{"no hooks directory", fstest.MapFS{}, false},
		{"duplicate event", fstest.MapFS{"hooks/pre-deploy.js": {}, "hooks/pre-deploy.py": {}}, true},
		{"semver subdirectory", fstest.MapFS{"hooks/1.2.0/pre-deploy.py": {}}, true},
		{"empty subdirectory", fstest.MapFS{"hooks/1.2.0": {Mode: fs.ModeDir}}, true},
		{"removed pre-install", fstest.MapFS{"hooks/pre-install.py": {}}, true},
		{"removed post-install", fstest.MapFS{"hooks/post-install.py": {}}, true},
		{"removed pre-upgrade", fstest.MapFS{"hooks/pre-upgrade.py": {}}, true},
		{"removed post-downgrade", fstest.MapFS{"hooks/post-downgrade.py": {}}, true},
		{"unknown event", fstest.MapFS{"hooks/pre-rollback.py": {}}, true},
		{"unsupported extension", fstest.MapFS{"hooks/pre-deploy.sh": {}}, true},
		{"symlink", fstest.MapFS{"hooks/pre-deploy.py": {Mode: fs.ModeSymlink}}, true},
		{"executable permission", fstest.MapFS{"hooks/pre-deploy": {}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := Discover(tc.files)
			if (err != nil) != tc.invalid {
				t.Fatalf("hooks=%v error=%v", found, err)
			}
			if tc.invalid {
				return
			}
			if len(found) != len(tc.files) {
				t.Fatalf("got %d hooks, want %d: %v", len(found), len(tc.files), found)
			}
			for _, h := range found {
				if h.Key() != h.Event || !strings.HasPrefix(h.Checksum, "sha256:") {
					t.Errorf("unexpected hook metadata: %+v", h)
				}
			}
			if len(found) == 4 {
				got := []string{found[0].Event, found[1].Event, found[2].Event, found[3].Event}
				want := []string{"post-delete", "post-deploy", "pre-delete", "pre-deploy"}
				if !slices.Equal(got, want) {
					t.Errorf("events = %v, want %v", got, want)
				}
			}
		})
	}
}

func TestValidateRejectsMismatchedEntry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hooks []protocol.Hook
	}{
		{"mismatched event", []protocol.Hook{{Event: "post-deploy", Path: "hooks/pre-deploy.py", Runtime: "python"}}},
		{"mismatched runtime", []protocol.Hook{{Event: "pre-deploy", Path: "hooks/pre-deploy.py", Runtime: "node"}}},
		{"nested path", []protocol.Hook{{Event: "pre-deploy", Path: "hooks/1.0.0/pre-deploy.py", Runtime: "python"}}},
		{"duplicate key", []protocol.Hook{
			{Event: "pre-deploy", Path: "hooks/pre-deploy.py", Runtime: "python"},
			{Event: "pre-deploy", Path: "hooks/pre-deploy.js", Runtime: "node"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Validate(tc.hooks); err == nil {
				t.Errorf("accepted invalid hook entries: %+v", tc.hooks)
			}
		})
	}
}
