package hookartifact

import (
	"cmp"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/holon-sh/protocol"
)

func TestDiscover(t *testing.T) {
	file := &fstest.MapFile{Data: []byte("abc"), Mode: 0o644}
	const checksum = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	for _, tc := range []struct {
		name    string
		files   fstest.MapFS
		want    []string
		invalid bool
	}{
		{"all events and runtimes", fstest.MapFS{
			"hooks/pre-deploy.ts":  file,
			"hooks/post-deploy.py": file,
			"hooks/pre-delete.js":  file,
			"hooks/post-delete":    {Data: file.Data, Mode: 0o755},
		}, []string{"post-delete", "post-deploy", "pre-delete", "pre-deploy"}, false},
		{"go hooks and tests", fstest.MapFS{
			"hooks/pre-deploy.go":      file,
			"hooks/post-deploy.go":     file,
			"hooks/pre-deploy_test.go": file,
		}, []string{"post-deploy", "pre-deploy"}, false},
		{"no hooks directory", fstest.MapFS{}, nil, false},
		{"python package marker", fstest.MapFS{"hooks/__init__.py": file, "hooks/pre-deploy.py": file}, []string{"pre-deploy"}, false},
		{"unknown event", fstest.MapFS{"hooks/pre-install.py": file}, nil, true},
		{"unknown go file", fstest.MapFS{"hooks/helper.go": file}, nil, true},
		{"duplicate event", fstest.MapFS{"hooks/pre-deploy.js": file, "hooks/pre-deploy.py": file}, nil, true},
		{"duplicate go event", fstest.MapFS{"hooks/pre-deploy.go": file, "hooks/pre-deploy.py": file}, nil, true},
		{"subdirectory", fstest.MapFS{"hooks/1.2.0": {Mode: fs.ModeDir}}, nil, true},
		{"unsupported extension", fstest.MapFS{"hooks/pre-deploy.sh": file}, nil, true},
		{"symlink", fstest.MapFS{"hooks/pre-deploy.py": {Mode: fs.ModeSymlink}}, nil, true},
		{"symlink package marker", fstest.MapFS{"hooks/__init__.py": {Mode: fs.ModeSymlink}}, nil, true},
		{"symlink go test", fstest.MapFS{"hooks/pre-deploy_test.go": {Mode: fs.ModeSymlink}}, nil, true},
		{"no executable permission", fstest.MapFS{"hooks/pre-deploy": file}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := Discover(tc.files)
			if (err != nil) != tc.invalid {
				t.Fatalf("hooks=%v error=%v", found, err)
			}
			var events []string
			for _, h := range found {
				if h.Checksum != checksum {
					t.Errorf("%s checksum = %s, want %s", h.Path, h.Checksum, checksum)
				}
				events = append(events, h.Event)
			}
			if !slices.Equal(events, tc.want) {
				t.Errorf("events = %v, want %v", events, tc.want)
			}
		})
	}
	if _, err := Validate([]protocol.Hook{{Event: "post-deploy", Path: "hooks/pre-deploy.py", Runtime: "python"}}); err == nil {
		t.Error("Validate accepted mismatched hook metadata")
	}
	if got, err := Parse("hooks/pre-deploy.go", false); err != nil || got != (protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.go", Runtime: "go"}) {
		t.Errorf("Parse(hooks/pre-deploy.go) = %+v, %v", got, err)
	}
}

func TestCommand(t *testing.T) {
	const script = "#!/bin/sh\nprintf ran > ran.txt\n"
	for _, tc := range []struct {
		name, event, runtime, path, target, body string
		fails                                    bool
	}{
		{"executable", "pre-deploy", "executable", "hooks/pre-deploy", "", script, false},
		{"absolute executable", "pre-deploy", "executable", filepath.Join(t.TempDir(), "pre-deploy"), "", script, false},
		{"go", "pre-deploy", "go", "hooks/pre-deploy.go", ".holon/hooks/pre-deploy", script, false},
		{"go absolute path", "post-deploy", "go", filepath.Join(t.TempDir(), "hooks/post-deploy.go"), ".holon/hooks/post-deploy", script, false},
		{"go inferred event", "", "go", "hooks/pre-delete.go", ".holon/hooks/pre-delete", script, false},
		{"go failure", "pre-deploy", "go", "hooks/pre-deploy.go", ".holon/hooks/pre-deploy", "#!/bin/sh\nexit 1\n", true},
		{"node", "pre-deploy", "node", "hooks/pre-deploy.js", "", "import {writeFileSync} from 'node:fs';\nexport async function run() { writeFileSync('ran.txt', 'ran'); }\n", false},
		{"node exit code", "pre-deploy", "node", "hooks/pre-deploy.js", "", "export function run() { process.exitCode = 1; }\n", true},
		{"python flushes open files", "pre-deploy", "python", "hooks/pre-deploy.py", "", "f = open('ran.txt', 'w')\nasync def run():\n    f.write('ran')\n", false},
		{"python error", "pre-deploy", "python", "hooks/pre-deploy.py", "", "def run():\n    raise RuntimeError('boom')\n", true},
		{"python without run", "pre-deploy", "python", "hooks/pre-deploy.py", "", "x = 1\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			write := func(name, body string) {
				if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, []byte(body), 0o755)); err != nil {
					t.Fatal(err)
				}
			}
			write(cmp.Or(tc.target, tc.path), tc.body)
			if interpreter := map[string]string{"node": "node", "python": "python3"}[tc.runtime]; interpreter != "" {
				if _, err := exec.LookPath(interpreter); err != nil {
					t.Skip(err)
				}
				write(".venv/bin/python", "#!/bin/sh\nexec python3 \"$@\"\n")
			}
			argv := Command(protocol.Hook{Event: tc.event, Runtime: tc.runtime, Path: tc.path})
			output, err := exec.CommandContext(t.Context(), argv[0], argv[1:]...).CombinedOutput()
			ran, _ := os.ReadFile("ran.txt")
			if (err != nil) != tc.fails || (string(ran) == "ran") == tc.fails {
				t.Errorf("Command() = %q: %v, ran.txt = %q\n%s", argv, err, ran, output)
			}
		})
	}
}
