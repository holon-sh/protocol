package hookartifact

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	"github.com/holon-sh/protocol"
)

var runtimes = map[string]string{".js": "node", ".ts": "node", ".py": "python", "": "executable"}

var events = []string{"pre-deploy", "post-deploy", "pre-delete", "post-delete"}

const (
	nodeHook = `const {pathToFileURL} = await import('node:url');
const hook = await import(pathToFileURL(process.argv[1]).href);
if (typeof hook.run !== 'function') throw new Error('Hook must export run()');
await hook.run();
await Promise.all([new Promise(resolve => process.stdout.write("", resolve)), new Promise(resolve => process.stderr.write("", resolve))]);
process.exit();
`
	pythonHook = `import asyncio, importlib.util, inspect, os, sys
sys.path.insert(0, os.getcwd())
spec = importlib.util.spec_from_file_location('_holon_hook', sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
handler = getattr(module, 'run', None)
if not callable(handler):
    raise TypeError('Hook must define run()')
result = handler()
if inspect.isawaitable(result):
    async def finish():
        await result
    asyncio.run(finish())
`
)

func Command(h protocol.Hook) []string {
	return CommandWithPython(h, ".venv/bin/python")
}

// CommandWithPython builds the hook invocation using python for Python hooks (for example ".venv/bin/python" for
// Python apps or "python3" when a Go or Node app runs a Python hook without a virtualenv).
func CommandWithPython(h protocol.Hook, python string) []string {
	switch h.Runtime {
	case "python":
		return []string{python, "-B", "-c", pythonHook, h.Path}
	case "node":
		return []string{"node", "--input-type=module", "--eval", nodeHook, h.Path}
	default:
		if path.IsAbs(h.Path) {
			return []string{h.Path}
		}
		return []string{"./" + h.Path}
	}
}

func Parse(name string, executable bool) (protocol.Hook, error) {
	directory, file := path.Split(name)
	ext := path.Ext(file)
	runtime, supported := runtimes[ext]
	if directory != "hooks/" || !supported {
		return protocol.Hook{}, fmt.Errorf("unsupported hook file %s", name)
	}
	if runtime == "executable" && !executable {
		return protocol.Hook{}, fmt.Errorf("%s must be executable", name)
	}
	h := protocol.Hook{Event: strings.TrimSuffix(file, ext), Path: name, Runtime: runtime}
	if !slices.Contains(events, h.Event) {
		return protocol.Hook{}, fmt.Errorf("invalid lifecycle event: %s", name)
	}
	return h, nil
}

func Discover(root fs.FS) ([]protocol.Hook, error) {
	var found []protocol.Hook
	err := fs.WalkDir(root, "hooks", func(name string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && name == "hooks" {
			return nil
		}
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return ValidateDirectory(name)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("hook must be a regular file: %s", name)
		}
		if Ignored(name) {
			return nil
		}
		h, err := Parse(name, info.Mode().Perm()&0o111 != 0)
		if err != nil {
			return err
		}
		file, err := root.Open(name)
		if err != nil {
			return err
		}
		h.Checksum, err = Checksum(file)
		found = append(found, h)
		return errors.Join(err, file.Close())
	})
	if err != nil {
		return nil, err
	}
	return Validate(found)
}

func ValidateDirectory(name string) error {
	if name == "hooks" {
		return nil
	}
	return fmt.Errorf("lifecycle hooks do not support subdirectories: %s", name)
}

func Ignored(name string) bool {
	return name == "hooks/__init__.py"
}

func Checksum(r io.Reader) (string, error) {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func Validate(found []protocol.Hook) ([]protocol.Hook, error) {
	slices.SortFunc(found, func(a, b protocol.Hook) int { return strings.Compare(a.Event, b.Event) })
	for i, h := range found {
		if i > 0 && found[i-1].Event == h.Event {
			return nil, fmt.Errorf("duplicate lifecycle handler: %s", h.Event)
		}
		parsed, err := Parse(h.Path, true)
		parsed.Checksum = h.Checksum
		if err != nil || parsed != h {
			return nil, fmt.Errorf("invalid hook index entry: %s", h.Path)
		}
	}
	return found, nil
}
