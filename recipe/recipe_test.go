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
	python := []string{".venv/bin/python", "-m", "holon.serve", "server.py"}
	node := []string{"node_modules/.bin/holon-serve", "src/server.ts"}
	page := `{"scripts":{"build":"vite build"}}`
	compile := [][]string{{"go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", ".holon/server", "."}}
	pnpmPrune := []string{"node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"}
	uvDev := []string{"uv", "sync", "--locked", "--no-dev", "--no-install-workspace"}
	uvDeploy := []string{"uv", "sync", "--locked", "--no-dev"}
	nodePreDeploy := protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.ts", Runtime: "node", Checksum: emptySHA256}
	pyPreDeploy := protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.py", Runtime: "python", Checksum: emptySHA256}

	for _, test := range []struct {
		name        string
		files       map[string]string
		development recipe.Recipe
		deployment  recipe.Recipe
	}{
		{
			name:  "locked npm with ignored .holon",
			files: map[string]string{"package.json": "{}", "package-lock.json": "{}", "src/server.ts": "", ".holon/tooling/vendor/node_modules/x/package.json": "{}"},
			development: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm", NodeLocked: true,
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm", NodeLocked: true,
				Install: [][]string{{"npm", "ci"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
		},
		{
			name:  "pnpm by lockfile",
			files: map[string]string{"package.json": page, "pnpm-lock.yaml": "", "src/server.ts": ""},
			development: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "pnpm", NodeLocked: true,
				Install: [][]string{{"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Start: node,
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "pnpm", NodeLocked: true,
				Install: [][]string{{"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, PrunePaths: pnpmPrune, Start: node,
			},
		},
		{
			name:  "holon-ui page served in dev",
			files: map[string]string{"package.json": page, "src/server.ts": "", "vite.config.ts": "import { holon } from \"holon-ui/vite\";\n", "ui/index.html": ""},
			development: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Serve: []string{"node_modules/.bin/holon-ui-dev"},
				Page: []string{"ui", "generated/holon-ui", "vite.config.ts"}, Start: node,
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: node,
			},
		},
		{
			name:  "uv with holon-ui page prunes node_modules on deploy",
			files: map[string]string{"pyproject.toml": "", "uv.lock": "", "server.py": "", "package.json": page, "vite.config.mts": "import { holon } from 'holon-ui/vite';\n"},
			development: recipe.Recipe{
				Language: recipe.LanguagePython, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{uvDev, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Serve: []string{"node_modules/.bin/holon-ui-dev"},
				Page: []string{"ui", "generated/holon-ui", "vite.config.mts"}, Start: python,
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguagePython, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{uvDeploy, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, PrunePaths: []string{"node_modules"}, Start: python,
			},
		},
		{
			name:  "uv with node hook keeps node_modules",
			files: map[string]string{"pyproject.toml": "", "uv.lock": "", "server.py": "", "package.json": page, "hooks/pre-deploy.ts": ""},
			development: recipe.Recipe{
				Language: recipe.LanguagePython, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{uvDev, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: python,
				Hooks: []protocol.Hook{nodePreDeploy}, Hook: hookartifact.Command(nodePreDeploy),
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguagePython, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{uvDeploy, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: python,
				Hooks: []protocol.Hook{nodePreDeploy}, Hook: hookartifact.Command(nodePreDeploy),
			},
		},
		{
			name:  "node with python hook installs uv",
			files: map[string]string{"package.json": "{}", "src/server.ts": "", "pyproject.toml": "", "uv.lock": "", "hooks/pre-deploy.py": ""},
			development: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{{"npm", "install"}, uvDev}, Dependencies: []string{"node_modules", ".venv"},
				Start: node, Hooks: []protocol.Hook{pyPreDeploy}, Hook: hookartifact.Command(pyPreDeploy),
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{{"npm", "install"}, uvDeploy}, Dependencies: []string{"node_modules", ".venv"},
				Start: node, Hooks: []protocol.Hook{pyPreDeploy}, Hook: hookartifact.Command(pyPreDeploy),
			},
		},
		{
			name:  "go with page",
			files: map[string]string{"go.mod": "", "server.go": "", "package.json": page},
			development: recipe.Recipe{
				Language: recipe.LanguageGo, Toolchain: protocol.ToolchainGo, NodeManager: "npm",
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Compile: compile, Start: []string{".holon/server"},
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguageGo, Toolchain: protocol.ToolchainGo, NodeManager: "npm",
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Compile: compile, PrunePaths: []string{"node_modules"}, Start: []string{".holon/server"},
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := sourceOf(test.files)
			if got, err := recipe.Read(source, recipe.Development); err != nil || !reflect.DeepEqual(got, test.development) {
				t.Errorf("Development:\n got %+v, %v\nwant %+v", got, err, test.development)
			}
			if got, err := recipe.Read(source, recipe.Deployment); err != nil || !reflect.DeepEqual(got, test.deployment) {
				t.Errorf("Deployment:\n got %+v, %v\nwant %+v", got, err, test.deployment)
			}
		})
	}
}

func TestReadRefuses(t *testing.T) {
	for name, files := range map[string][]string{
		"unlocked python":       {"pyproject.toml", "server.py"},
		"yarn":                  {"package.json", "yarn.lock", "src/server.ts"},
		"bun":                   {"package.json", "bun.lock", "src/server.ts"},
		"bun lockb":             {"package.json", "bun.lockb", "src/server.ts"},
		"bun version":           {"package.json", ".bun-version", "src/server.ts"},
		"no server entry":       {"package.json"},
		"two server entries":    {"package.json", "server.ts", "src/server.ts"},
		"python entry alone":    {"package.json", "server.py"},
		"go entry alone":        {"package.json", "server.go"},
		"go with python hook":   {"go.mod", "server.go", "hooks/pre-deploy.py"},
		"node python hook lock": {"package.json", "src/server.ts", "pyproject.toml", "hooks/pre-deploy.py"},
	} {
		source := fstest.MapFS{}
		for _, file := range files {
			source[file] = &fstest.MapFile{Data: []byte("{}"), Mode: 0o644}
		}
		if got, err := recipe.Read(source, recipe.Development); err == nil {
			t.Errorf("%s: read as %+v", name, got)
		}
	}
}

func TestProject(t *testing.T) {
	for name, test := range map[string]struct {
		files   map[string]string
		install [][]string
	}{
		"python before go and node": {
			files:   map[string]string{"pyproject.toml": "", "uv.lock": "", "go.mod": "", "package.json": "{}"},
			install: [][]string{{"uv", "sync", "--locked", "--no-dev"}, {"npm", "install"}},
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
	for _, test := range []struct {
		manifest, lock string
		want           []string
	}{
		{manifest: `{}`, lock: "pnpm-workspace.yaml", want: []string{"pnpm", "install"}},
		{manifest: `{"packageManager":"pnpm@11.25.0"}`, want: []string{"pnpm", "install"}},
		{manifest: `{"engines":{"pnpm":">=10"}}`, want: []string{"pnpm", "install"}},
		{manifest: `{"engines":{"node":">=22","npm":">=10"}}`, lock: lock, want: []string{"npm", "install"}},
		{manifest: `{"devEngines":{"packageManager":{"name":"pnpm"}}}`, want: []string{"pnpm", "install"}},
		{manifest: `{"devEngines":{"packageManager":[{"name":"npm"}]}}`, lock: lock, want: []string{"npm", "install"}},
		{manifest: `{}`, lock: lock, want: []string{"pnpm", "install", "--frozen-lockfile"}},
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
		if test.want == nil {
			if err == nil {
				t.Errorf("%s: read as %+v", test.manifest, got)
			}
		} else if err != nil || !reflect.DeepEqual(got.Install, [][]string{test.want}) {
			t.Errorf("%s with lockfile %q: installs with %v, %v; want %v", test.manifest, test.lock, got.Install, err, test.want)
		}
	}
}

const emptySHA256 = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func sourceOf(files map[string]string) fstest.MapFS {
	source := fstest.MapFS{}
	for name, content := range files {
		source[name] = &fstest.MapFile{Data: []byte(content), Mode: 0o644}
	}
	return source
}
