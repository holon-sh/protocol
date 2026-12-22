package hookartifact

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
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
		{"removed pre-upgrade", fstest.MapFS{"hooks/pre-upgrade.py": {}}, true},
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
			if len(found) == 4 && !slices.Equal([]string{found[0].Event, found[1].Event, found[2].Event, found[3].Event}, []string{"post-delete", "post-deploy", "pre-delete", "pre-deploy"}) {
				t.Errorf("unexpected event order: %v", found)
			}
		})
	}
	if _, err := Validate([]protocol.Hook{{Event: "post-deploy", Path: "hooks/pre-deploy.py", Runtime: "python"}}); err == nil {
		t.Error("Validate accepted mismatched hook metadata")
	}
}

func TestCommand(t *testing.T) {
	if got := Command(protocol.Hook{Runtime: "executable", Path: "hooks/pre-deploy"}); !slices.Equal(got, []string{"./hooks/pre-deploy"}) {
		t.Fatalf("relative executable command = %q", got)
	}
	if got := Command(protocol.Hook{Runtime: "executable", Path: "/app/hooks/pre-deploy"}); !slices.Equal(got, []string{"/app/hooks/pre-deploy"}) {
		t.Fatalf("absolute executable command = %q", got)
	}
	py := Command(protocol.Hook{Runtime: "python", Path: "hooks/pre-deploy.py"})
	if len(py) != 5 || !slices.Equal(py[:3], []string{".venv/bin/python", "-B", "-c"}) || py[4] != "hooks/pre-deploy.py" {
		t.Fatalf("python command = %q", py)
	}
	node := Command(protocol.Hook{Runtime: "node", Path: "hooks/pre-deploy.js"})
	if len(node) != 5 || !slices.Equal(node[:3], []string{"node", "--input-type=module", "--eval"}) || node[4] != "hooks/pre-deploy.js" {
		t.Fatalf("node command = %q", node)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	run := func(argv []string) error {
		cmd := exec.CommandContext(t.Context(), argv[0], argv[1:]...)
		cmd.Dir = dir
		return cmd.Run()
	}

	write("hooks/pre-deploy", "#!/bin/sh\nexit 0\n", 0o755)
	if err := run(Command(protocol.Hook{Runtime: "executable", Path: "hooks/pre-deploy"})); err != nil {
		t.Fatalf("executable hook failed: %v", err)
	}

	if _, err := exec.LookPath("node"); err == nil {
		write("hooks/pre-deploy.js", "export async function run() {}\n", 0o644)
		if err := run(node); err != nil {
			t.Fatalf("node hook failed: %v", err)
		}
		write("hooks/pre-deploy.js", "export function run() { process.exitCode = 1; }\n", 0o644)
		if err := run(node); err == nil {
			t.Fatal("node hook with process.exitCode = 1 exited 0")
		}
	}

	if pyBin, err := exec.LookPath("python3"); err == nil {
		write("hooks/pre-deploy.py", `import atexit
from pathlib import Path

buffered = open("buffered.txt", "w")
atexit.register(lambda: Path("atexit.txt").write_text("ran"))

async def run():
    buffered.write("flushed")
`, 0o644)
		if err := run(append([]string{pyBin}, py[1:]...)); err != nil {
			t.Fatalf("python hook failed: %v", err)
		}
		for name, want := range map[string]string{"atexit.txt": "ran", "buffered.txt": "flushed"} {
			got, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(got) != want {
				t.Fatalf("python shutdown %s = %q (%v), want %q", name, got, err, want)
			}
		}
		write("hooks/pre-deploy.py", "def run():\n    raise RuntimeError('boom')\n", 0o644)
		if err := run(append([]string{pyBin}, py[1:]...)); err == nil {
			t.Fatal("python hook raising an exception exited 0")
		}
		write("hooks/pre-deploy.py", "x = 1\n", 0o644)
		if err := run(append([]string{pyBin}, py[1:]...)); err == nil {
			t.Fatal("python hook without run() exited 0")
		}
	}
}
