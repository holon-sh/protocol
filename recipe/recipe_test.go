package recipe_test

import (
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/hookartifact"
	"github.com/holon-sh/protocol/recipe"
)

func TestRead(t *testing.T) {
	fnm := []string{"fnm", "use", "--install-if-missing"}
	python := []string{".venv/bin/python", "-m", "holon.serve", "server.py"}
	node := []string{"node_modules/.bin/holon-serve", "src/server.ts"}
	page := `{"scripts":{"build":"vite build"}}`
	compile := [][]string{{"go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", ".holon/server", "."}}
	pnpmState := []string{"rm", "-f", "node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"}
	for _, test := range []struct {
		name        string
		files       map[string]string
		development recipe.Recipe
		deployment  recipe.Recipe
	}{
		{
			name:  "npm, with what the caller keeps under .holon left out",
			files: map[string]string{"package.json": "{}", "src/server.ts": "", ".nvmrc": "24", ".node-version": "24", ".holon/tooling/vendor/node_modules/x/package.json": "{}"},
			development: recipe.Recipe{
				Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
			deployment: recipe.Recipe{
				Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
		},
		{
			name:  "pnpm by its lockfile, which a deployment holds it to",
			files: map[string]string{"package.json": page, "pnpm-lock.yaml": "", "src/server.ts": ""},
			development: recipe.Recipe{
				Install: [][]string{fnm, {"pnpm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Start: node,
			},
			deployment: recipe.Recipe{
				Install: [][]string{fnm, {"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Prune: [][]string{pnpmState}, Start: node,
			},
		},
		{
			name:  "a page that holon-ui builds, which a development pod can serve instead",
			files: map[string]string{"package.json": page, "src/server.ts": "", "vite.config.ts": "import { holon } from \"holon-ui/vite\";\n", "ui/index.html": ""},
			development: recipe.Recipe{
				Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Serve: []string{"node_modules/.bin/holon-ui-dev"}, Page: []string{"ui", "generated/holon-ui", "vite.config.ts"}, Start: node,
			},
			deployment: recipe.Recipe{
				Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: node,
			},
		},
		{
			name:  "a page that something else builds",
			files: map[string]string{"package.json": page, "src/server.ts": "", "vite.config.js": "export default {};\n"},
			development: recipe.Recipe{
				Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: node,
			},
			deployment: recipe.Recipe{
				Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: node,
			},
		},
		{
			name:  "uv with a page that holon-ui builds, whose tooling a deployment prunes",
			files: map[string]string{".python-version": "3.13\n", "pyproject.toml": "", "requirements-dev.txt": "", "uv.lock": "", "server.py": "", "package.json": page, "vite.config.mts": "import { holon } from 'holon-ui/vite';\n"},
			development: recipe.Recipe{
				Install: [][]string{fnm, {"uv", "sync"}, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Serve: []string{"node_modules/.bin/holon-ui-dev"}, Page: []string{"ui", "generated/holon-ui", "vite.config.mts"}, Start: python,
			},
			deployment: recipe.Recipe{
				Install: [][]string{fnm, {"uv", "sync", "--locked", "--no-dev"}, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Prune: [][]string{{"rm", "-rf", "node_modules"}}, Start: python,
			},
		},
		{
			name: "uv with a Node hook, which keeps the modules it runs on",
			files: map[string]string{
				"pyproject.toml": "", "uv.lock": "", "server.py": "", "package.json": page, "hooks/pre-deploy.ts": "",
			},
			development: recipe.Recipe{
				Install:      [][]string{fnm, {"uv", "sync"}, {"npm", "install"}},
				Dependencies: []string{".venv", "node_modules"}, Build: [][]string{{"npm", "run", "build"}}, Start: python,
				Hook: hookartifact.Command(protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.ts", Runtime: "node"}),
			},
			deployment: recipe.Recipe{
				Install:      [][]string{fnm, {"uv", "sync", "--locked", "--no-dev"}, {"npm", "install"}},
				Dependencies: []string{".venv", "node_modules"}, Build: [][]string{{"npm", "run", "build"}}, Start: python,
				Hook: hookartifact.Command(protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.ts", Runtime: "node"}),
			},
		},
		{
			name: "go with a page, by its entry and not the python tooling beside it",
			files: map[string]string{
				"go.mod": "", "go.sum": "", "server.go": "", "package.json": page, "pnpm-lock.yaml": "", "pyproject.toml": "", "uv.lock": "",
			},
			development: recipe.Recipe{
				Install: [][]string{fnm, {"pnpm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Compile: compile, Start: []string{".holon/server"},
			},
			deployment: recipe.Recipe{
				Install: [][]string{fnm, {"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Compile: compile, Prune: [][]string{pnpmState, {"rm", "-rf", "node_modules"}}, Start: []string{".holon/server"},
			},
		},
		{
			name:        "go alone, which installs nothing",
			files:       map[string]string{"go.mod": "", "server.go": ""},
			development: recipe.Recipe{Install: [][]string{fnm}, Compile: compile, Start: []string{".holon/server"}},
			deployment:  recipe.Recipe{Install: [][]string{fnm}, Compile: compile, Start: []string{".holon/server"}},
		},
		{
			name:  "npm by its entry, beside python and go tooling",
			files: map[string]string{"package.json": "{}", "src/server.ts": "", "pyproject.toml": "", "uv.lock": "", "go.mod": "", "web/.nvmrc": "20"},
			development: recipe.Recipe{
				Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
			deployment: recipe.Recipe{
				Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := sourceOf(test.files)
			for profile, want := range map[recipe.Profile]recipe.Recipe{recipe.Development: test.development, recipe.Deployment: test.deployment} {
				if got, err := recipe.Read(source, profile); err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("profile %d:\n got %+v, %v\nwant %+v", profile, got, err, want)
				}
			}
		})
	}
}

func TestReadRefuses(t *testing.T) {
	for name, files := range map[string][]string{
		"a Python project unlocked": {"pyproject.toml", "server.py"},
		"yarn":                      {"package.json", "yarn.lock", "src/server.ts"},
		"bun":                       {"package.json", "bun.lock", "src/server.ts"},
		"bun by its older lockfile": {"package.json", "bun.lockb", "src/server.ts"},
		"bun by its version":        {"package.json", ".bun-version", "src/server.ts"},
		"no server entry":           {"package.json"},
		"two server entries":        {"package.json", "server.ts", "src/server.ts"},
		"a Python server alone":     {"package.json", "server.py"},
		"a Go server alone":         {"package.json", "server.go"},
	} {
		source := fstest.MapFS{}
		for _, file := range files {
			source[file] = &fstest.MapFile{Data: []byte("{}")}
		}
		if got, err := recipe.Read(source, recipe.Development); err == nil {
			t.Errorf("%s: read as %+v", name, got)
		}
	}
}

// TestProject is the projects a machine with its own toolchains installs, which need not be apps: their manifests pick
// the toolchain, and no step selects a Node.
func TestProject(t *testing.T) {
	for name, test := range map[string]struct {
		files   map[string]string
		install [][]string
	}{
		"python before go and node": {
			files:   map[string]string{"pyproject.toml": "", "uv.lock": "", "go.mod": "", "package.json": "{}", ".nvmrc": "24"},
			install: [][]string{{"uv", "sync"}, {"npm", "install"}},
		},
		"go beside node":     {files: map[string]string{"go.mod": "", "package.json": "{}"}, install: [][]string{{"npm", "install"}}},
		"go alone":           {files: map[string]string{"go.mod": ""}},
		"two server entries": {files: map[string]string{"package.json": "{}", "server.ts": "", "server.py": ""}, install: [][]string{{"npm", "install"}}},
	} {
		if got, err := recipe.Project(sourceOf(test.files), recipe.Development); err != nil || !reflect.DeepEqual(got.Install, test.install) {
			t.Errorf("%s: installs with %v, %v; want %v", name, got.Install, err, test.install)
		}
	}
	if got, err := recipe.Project(sourceOf(map[string]string{"server.ts": ""}), recipe.Development); err == nil {
		t.Errorf("no manifest: read as %+v", got)
	}
}

func TestPackageManager(t *testing.T) {
	const lock = "pnpm-lock.yaml"
	for _, test := range []struct{ manifest, lock, want string }{
		{manifest: `{}`, lock: "pnpm-workspace.yaml", want: "pnpm"},
		{manifest: `{"packageManager":"pnpm@11.25.0"}`, want: "pnpm"},
		{manifest: `{"engines":{"pnpm":">=10"}}`, want: "pnpm"},
		{manifest: `{"engines":{"node":">=22","npm":">=10"}}`, lock: lock, want: "npm"},
		{manifest: `{"devEngines":{"packageManager":{"name":"pnpm"}}}`, want: "pnpm"},
		{manifest: `{"devEngines":{"packageManager":[{"name":"npm"}]}}`, lock: lock, want: "npm"},
		{manifest: `{"packageManager":"yarn@4.5.0"}`},
		{manifest: `{"engines":{"yarn":">=4"}}`},
		{manifest: `{"engines":{"bun":">=1"}}`},
		{manifest: `{"packageManager":"pnpm@11.25.0","engines":{"npm":">=10"}}`},
	} {
		files := map[string]string{"package.json": test.manifest}
		if test.lock != "" {
			files[test.lock] = ""
		}
		got, err := recipe.Project(sourceOf(files), recipe.Development)
		if test.want == "" {
			if err == nil {
				t.Errorf("%s: read as %+v", test.manifest, got)
			}
		} else if err != nil || !reflect.DeepEqual(got.Install, [][]string{{test.want, "install"}}) {
			t.Errorf("%s with lockfile %q: installs with %v, %v; want %s", test.manifest, test.lock, got.Install, err, test.want)
		}
	}
}

func sourceOf(files map[string]string) fstest.MapFS {
	source := fstest.MapFS{}
	for name, content := range files {
		source[name] = &fstest.MapFile{Data: []byte(content), Mode: 0o644}
	}
	return source
}
