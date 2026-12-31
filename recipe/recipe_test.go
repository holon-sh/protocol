package recipe_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/hookartifact"
	"github.com/holon-sh/protocol/recipe"
)

func TestRead(t *testing.T) {
	python := []string{".venv/bin/python", "-m", "holon.serve", "app.py"}
	node := []string{"node_modules/.bin/holon-serve", "src/server.ts"}
	page := `{"scripts":{"build":"vite build"}}`
	compile := [][]string{{"go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", ".holon/server", "."}}
	pnpmPrune := []string{"node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"}
	uvDev := []string{"uv", "sync", "--locked", "--no-dev", "--no-install-workspace"}
	uvDeploy := []string{"uv", "sync", "--locked", "--no-dev"}
	nodeHook := hookartifact.Command(protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.ts", Runtime: "node"})
	pyHook := hookartifact.Command(protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.py", Runtime: "python"})

	for _, test := range []struct {
		name                    string
		files                   map[string]string
		development, deployment recipe.Recipe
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
			name:  "uv with holon-ui page and regular src file",
			files: map[string]string{"pyproject.toml": "", "uv.lock": "", "app.py": "", "src": "", "package.json": page, "vite.config.mts": "import { holon } from 'holon-ui/vite';\n"},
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
			files: map[string]string{"pyproject.toml": "", "uv.lock": "", "app.py": "", "package.json": page, "hooks/pre-deploy.ts": ""},
			development: recipe.Recipe{
				Language: recipe.LanguagePython, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{uvDev, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: python, Hook: nodeHook,
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguagePython, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{uvDeploy, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: python, Hook: nodeHook,
			},
		},
		{
			name:  "node with python hook installs uv",
			files: map[string]string{"package.json": "{}", "src/server.ts": "", "pyproject.toml": "", "uv.lock": "", "hooks/pre-deploy.py": ""},
			development: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{{"npm", "install"}, uvDev}, Dependencies: []string{"node_modules", ".venv"},
				Start: node, Hook: pyHook,
			},
			deployment: recipe.Recipe{
				Language: recipe.LanguageNode, Toolchain: protocol.ToolchainPyNode, NodeManager: "npm",
				Install: [][]string{{"npm", "install"}, uvDeploy}, Dependencies: []string{"node_modules", ".venv"},
				Start: node, Hook: pyHook,
			},
		},
		{
			name:  "go with page",
			files: map[string]string{"go.mod": "", "app.go": "", "package.json": page},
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
			if got, err := recipe.Read(source, "", recipe.Development); err != nil || !reflect.DeepEqual(got, test.development) {
				t.Errorf("Development:\n got %+v, %v\nwant %+v", got, err, test.development)
			}
			if got, err := recipe.Read(source, "", recipe.Deployment); err != nil || !reflect.DeepEqual(got, test.deployment) {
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
		"python entry alone":    {"package.json", "server.py"},
		"go entry alone":        {"package.json", "server.go"},
		"go with python hook":   {"go.mod", "server.go", "hooks/pre-deploy.py"},
		"node python hook lock": {"package.json", "src/server.ts", "pyproject.toml", "hooks/pre-deploy.py"},
	} {
		source := fstest.MapFS{}
		for _, file := range files {
			source[file] = &fstest.MapFile{Data: []byte("{}"), Mode: 0o644}
		}
		if got, err := recipe.Read(source, "", recipe.Development); err == nil {
			t.Errorf("%s: read as %+v", name, got)
		}
	}
}

func TestReadStartsTheNamedEntry(t *testing.T) {
	source := sourceOf(map[string]string{
		"pyproject.toml": "", "uv.lock": "", "server.py": "", "app.py": "", "tools/main.py": "", "package.json": "{}", "src/index.ts": "",
		"go.mod": "", "main.go": "", "cmd/gateway/main.go": "", "notes.txt": "", "other.go/main.go": "",
	})
	const build = "go build -buildvcs=false -trimpath -ldflags=-s -w -o .holon/server "
	for entry, want := range map[string]string{
		"server.py":           ".venv/bin/python -m holon.serve server.py",
		"tools/main.py":       ".venv/bin/python -m holon.serve tools/main.py",
		"src/index.ts":        "node_modules/.bin/holon-serve src/index.ts",
		"main.go":             build + ". .holon/server",
		"cmd/gateway/main.go": build + "./cmd/gateway .holon/server",
	} {
		got, err := recipe.Read(source, entry, recipe.Deployment)
		if ran := strings.Join(slices.Concat(slices.Concat(got.Compile...), got.Start), " "); err != nil || ran != want {
			t.Errorf("%s: runs %q, %v; want %q", entry, ran, err, want)
		}
	}
	for entry, want := range map[string]string{
		"main.py": "has no main.py", "../main.py": "has no ../main.py", "notes.txt": "name a .py, .ts, .js or .go file", "other.go": "has no other.go",
	} {
		if got, err := recipe.Read(source, entry, recipe.Deployment); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: read as %+v, %v; want %q", entry, got, err, want)
		}
	}
}

func TestReadNamesTheEntriesItFinds(t *testing.T) {
	for want, files := range map[string]map[string]string{
		"(found app.py and server.py)": {"pyproject.toml": "", "uv.lock": "", "server.py": "", "app.py": ""},
		"(found none)":                 {"package.json": "{}", "index.js": "", "tools/app.js": ""},
	} {
		if _, err := recipe.Read(sourceOf(files), "", recipe.Development); err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("err = %v, want %q", err, want)
		}
	}
}

func TestProjectAndPackageManager(t *testing.T) {
	for name, test := range map[string]struct {
		files   map[string]string
		install [][]string
	}{
		"python before go and node": {map[string]string{"pyproject.toml": "", "uv.lock": "", "go.mod": "", "package.json": "{}"}, [][]string{{"uv", "sync", "--locked", "--no-dev"}, {"npm", "install"}}},
		"go alone":                  {map[string]string{"go.mod": ""}, nil},
		"pnpm workspace":            {map[string]string{"package.json": "{}", "pnpm-workspace.yaml": ""}, [][]string{{"pnpm", "install"}}},
		"pnpm lockfile":             {map[string]string{"package.json": "{}", "pnpm-lock.yaml": ""}, [][]string{{"pnpm", "install", "--frozen-lockfile"}}},
		"packageManager pnpm":       {map[string]string{"package.json": `{"packageManager":"pnpm@11.25.0"}`}, [][]string{{"pnpm", "install"}}},
		"devEngines pnpm":           {map[string]string{"package.json": `{"devEngines":{"packageManager":{"name":"pnpm"}}}`}, [][]string{{"pnpm", "install"}}},
		"engines npm over lock":     {map[string]string{"package.json": `{"engines":{"npm":">=10"}}`, "pnpm-lock.yaml": ""}, [][]string{{"npm", "install"}}},
	} {
		if got, err := recipe.Project(sourceOf(test.files), recipe.Development); err != nil || !reflect.DeepEqual(got.Install, test.install) {
			t.Errorf("%s: got %v, %v; want %v", name, got.Install, err, test.install)
		}
	}
	for _, files := range []map[string]string{
		{"server.ts": ""},
		{"package.json": `{"packageManager":"yarn@4.5.0"}`},
		{"package.json": `{"engines":{"bun":">=1"}}`},
		{"package.json": `{"packageManager":"pnpm@11.25.0","engines":{"npm":">=10"}}`},
	} {
		if got, err := recipe.Project(sourceOf(files), recipe.Development); err == nil {
			t.Errorf("%v: expected error, got %+v", files, got)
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
