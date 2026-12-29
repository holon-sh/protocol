package recipe_test

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/bases"
	"github.com/holon-sh/protocol/hookartifact"
	"github.com/holon-sh/protocol/recipe"
	"github.com/holon-sh/protocol/runtimecontract"
)

func TestRead(t *testing.T) {
	pythonDev313 := []string{"uv", "sync", "--locked", "--no-dev", "--no-install-workspace", "--python", "/usr/local/bin/python3.13"}
	pythonDeploy313 := []string{"uv", "sync", "--locked", "--no-dev", "--python", "/usr/local/bin/python3.13"}
	pythonDev314 := []string{"uv", "sync", "--locked", "--no-dev", "--no-install-workspace", "--python", "/usr/local/bin/python3.14"}
	pythonDeploy314 := []string{"uv", "sync", "--locked", "--no-dev", "--python", "/usr/local/bin/python3.14"}
	pythonStart := []string{".venv/bin/python", "-m", "holon.serve", "server.py"}
	nodeStart := []string{"node_modules/.bin/holon-serve", "src/server.ts"}
	page := `{"scripts":{"build":"vite build"}}`
	compile := [][]string{{"go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", ".holon/server", "."}}
	pnpmPrune := []string{"node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"}

	for _, test := range []struct {
		name        string
		files       map[string]string
		development recipe.Recipe
		deployment  recipe.Recipe
	}{
		{
			name:  "npm without lockfile, with .holon left out and no fnm",
			files: map[string]string{"package.json": "{}", "src/server.ts": "", ".nvmrc": "24", ".node-version": "24", ".holon/tooling/vendor/node_modules/x/package.json": "{}"},
			development: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: nodeStart,
			},
			deployment: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: nodeStart,
			},
		},
		{
			name:  "npm with package-lock.json uses npm ci in deployment",
			files: map[string]string{"package.json": "{}", "package-lock.json": "{}", "src/server.ts": ""},
			development: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: nodeStart,
			},
			deployment: recipe.Recipe{
				Install: [][]string{{"npm", "ci"}}, Dependencies: []string{"node_modules"}, Start: nodeStart,
			},
		},
		{
			name:  "pnpm with lockfile uses --frozen-lockfile in both profiles",
			files: map[string]string{"package.json": page, "pnpm-lock.yaml": "", "src/server.ts": ""},
			development: recipe.Recipe{
				Install: [][]string{{"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Start: nodeStart,
			},
			deployment: recipe.Recipe{
				Install: [][]string{{"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, PrunePaths: pnpmPrune, Start: nodeStart,
			},
		},
		{
			name:  "a page that holon-ui builds, which a development pod can serve instead",
			files: map[string]string{"package.json": page, "src/server.ts": "", "vite.config.ts": "import { holon } from \"holon-ui/vite\";\n", "ui/index.html": ""},
			development: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Serve: []string{"node_modules/.bin/holon-ui-dev"}, Page: []string{"ui", "generated/holon-ui", "vite.config.ts"}, Start: nodeStart,
			},
			deployment: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: nodeStart,
			},
		},
		{
			name:  "a page that something else builds",
			files: map[string]string{"package.json": page, "src/server.ts": "", "vite.config.js": "export default {};\n"},
			development: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: nodeStart,
			},
			deployment: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: nodeStart,
			},
		},
		{
			name:  "uv 3.13 with a page that holon-ui builds, whose node_modules a deployment prunes",
			files: map[string]string{".python-version": "3.13\n", "pyproject.toml": "", "requirements-dev.txt": "", "uv.lock": "", "server.py": "", "package.json": page, "vite.config.mts": "import { holon } from 'holon-ui/vite';\n"},
			development: recipe.Recipe{
				Install: [][]string{pythonDev313, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Serve: []string{"node_modules/.bin/holon-ui-dev"}, Page: []string{"ui", "generated/holon-ui", "vite.config.mts"}, Start: pythonStart,
			},
			deployment: recipe.Recipe{
				Install: [][]string{pythonDeploy313, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, PrunePaths: []string{"node_modules"}, Start: pythonStart,
			},
		},
		{
			name: "uv with a Node hook keeps node_modules",
			files: map[string]string{
				"pyproject.toml": "", "uv.lock": "", "server.py": "", "package.json": page, "hooks/pre-deploy.ts": "",
			},
			development: recipe.Recipe{
				Install:      [][]string{pythonDev314, {"npm", "install"}},
				Dependencies: []string{".venv", "node_modules"}, Build: [][]string{{"npm", "run", "build"}}, Start: pythonStart,
				Hook: hookartifact.Command(protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.ts", Runtime: "node"}),
			},
			deployment: recipe.Recipe{
				Install:      [][]string{pythonDeploy314, {"npm", "install"}},
				Dependencies: []string{".venv", "node_modules"}, Build: [][]string{{"npm", "run", "build"}}, Start: pythonStart,
				Hook: hookartifact.Command(protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.ts", Runtime: "node"}),
			},
		},
		{
			name: "go with a page, by its entry and not the python tooling beside it",
			files: map[string]string{
				"go.mod": "", "go.sum": "", "server.go": "", "package.json": page, "pnpm-lock.yaml": "", "pyproject.toml": "", "uv.lock": "",
			},
			development: recipe.Recipe{
				Install: [][]string{{"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Compile: compile, Start: []string{".holon/server"},
			},
			deployment: recipe.Recipe{
				Install: [][]string{{"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Compile: compile, PrunePaths: []string{"node_modules"}, Start: []string{".holon/server"},
			},
		},
		{
			name:        "go alone installs nothing (no fnm)",
			files:       map[string]string{"go.mod": "", "server.go": ""},
			development: recipe.Recipe{Compile: compile, Start: []string{".holon/server"}},
			deployment:  recipe.Recipe{Compile: compile, Start: []string{".holon/server"}},
		},
		{
			name:  "npm by its entry, beside python and go tooling",
			files: map[string]string{"package.json": "{}", "src/server.ts": "", "pyproject.toml": "", "uv.lock": "", "go.mod": "", "web/.nvmrc": "20"},
			development: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: nodeStart,
			},
			deployment: recipe.Recipe{
				Install: [][]string{{"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: nodeStart,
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
	for name, files := range map[string]map[string]string{
		"a Python project unlocked":     {"pyproject.toml": "", "server.py": ""},
		"yarn":                          {"package.json": "{}", "yarn.lock": "", "src/server.ts": ""},
		"bun":                           {"package.json": "{}", "bun.lock": "", "src/server.ts": ""},
		"bun by its older lockfile":     {"package.json": "{}", "bun.lockb": "", "src/server.ts": ""},
		"bun by its version":            {"package.json": "{}", ".bun-version": "", "src/server.ts": ""},
		"no server entry":               {"package.json": "{}"},
		"two server entries":            {"package.json": "{}", "server.ts": "", "src/server.ts": ""},
		"a Python server alone":         {"package.json": "{}", "server.py": ""},
		"a Go server alone":             {"package.json": "{}", "server.go": ""},
		"unsupported .python-version":   {".python-version": "3.12\n", "pyproject.toml": "", "uv.lock": "", "server.py": ""},
		"conflicting .python-version":   {".python-version": "3.13\n", "pyproject.toml": "[project]\nrequires-python = \">=3.14\"\n", "uv.lock": "", "server.py": ""},
		"unsupported requires-python":   {"pyproject.toml": "[project]\nrequires-python = \"<3.13\"\n", "uv.lock": "", "server.py": ""},
		"invalid pyproject.toml syntax": {"pyproject.toml": "[project\nrequires-python = \">=3.14\"\n", "uv.lock": "", "server.py": ""},
	} {
		if got, err := recipe.Read(sourceOf(files), recipe.Development); err == nil {
			t.Errorf("%s: read as %+v, want error", name, got)
		}
	}
}

func TestProject(t *testing.T) {
	for name, test := range map[string]struct {
		files      map[string]string
		devInstall [][]string
		depInstall [][]string
	}{
		"python before go and node omits hardcoded container python path": {
			files:      map[string]string{"pyproject.toml": "", "uv.lock": "", "go.mod": "", "package.json": "{}", ".nvmrc": "24"},
			devInstall: [][]string{{"uv", "sync", "--locked", "--no-dev"}, {"npm", "install"}},
			depInstall: [][]string{{"uv", "sync", "--locked", "--no-dev"}, {"npm", "install"}},
		},
		"go beside node": {
			files:      map[string]string{"go.mod": "", "package.json": "{}", "package-lock.json": "{}"},
			devInstall: [][]string{{"npm", "install"}},
			depInstall: [][]string{{"npm", "ci"}},
		},
		"go alone": {
			files: map[string]string{"go.mod": ""},
		},
		"two server entries": {
			files:      map[string]string{"package.json": "{}", "server.ts": "", "server.py": ""},
			devInstall: [][]string{{"npm", "install"}},
			depInstall: [][]string{{"npm", "install"}},
		},
	} {
		if got, err := recipe.Project(sourceOf(test.files), recipe.Development); err != nil || !reflect.DeepEqual(got.Install, test.devInstall) {
			t.Errorf("%s (dev): installs with %v, %v; want %v", name, got.Install, err, test.devInstall)
		}
		if got, err := recipe.Project(sourceOf(test.files), recipe.Deployment); err != nil || !reflect.DeepEqual(got.Install, test.depInstall) {
			t.Errorf("%s (deploy): installs with %v, %v; want %v", name, got.Install, err, test.depInstall)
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
		{manifest: `{"packageManager":"pnpm@11.25.0"}`, lock: lock, want: []string{"pnpm", "install", "--frozen-lockfile"}},
		{manifest: `{"engines":{"pnpm":">=10"}}`, want: []string{"pnpm", "install"}},
		{manifest: `{"engines":{"node":">=22","npm":">=10"}}`, lock: lock, want: []string{"npm", "install"}},
		{manifest: `{"devEngines":{"packageManager":{"name":"pnpm"}}}`, want: []string{"pnpm", "install"}},
		{manifest: `{"devEngines":{"packageManager":[{"name":"npm"}]}}`, lock: lock, want: []string{"npm", "install"}},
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

func TestSelectPythonVersion(t *testing.T) {
	validCases := []struct {
		name       string
		versionPin string
		requires   string
		want       string
	}{
		{"unspecified defaults to 3.14", "", "", "3.14"},
		{"open >=3.13 picks 3.14", "", ">=3.13", "3.14"},
		{"open >=3.12 picks 3.14", "", ">=3.12", "3.14"},
		{"open >=3.14 picks 3.14", "", ">=3.14", "3.14"},
		{"range >=3.13,<3.14 picks 3.13", "", ">=3.13,<3.14", "3.13"},
		{"patch floor >=3.13.2,<3.14 picks 3.13", "", ">=3.13.2, <3.14", "3.13"},
		{"wildcard ==3.13.* picks 3.13", "", "==3.13.*", "3.13"},
		{"compatible ~=3.13.0 picks 3.13", "", "~=3.13.0", "3.13"},
		{"compatible ~=3.13 picks 3.14", "", "~=3.13", "3.14"},
		{"exclude !=3.14.* picks 3.13", "", ">=3.13,!=3.14.*", "3.13"},
		{"single patch exclude !=3.14.0 keeps 3.14", "", ">=3.13,!=3.14.0", "3.14"},
		{"floor >=3.15 picks 3.15", "", ">=3.15", "3.15"},
		{"range >=3.15,<3.16 picks 3.15", "", ">=3.15,<3.16", "3.15"},
		{"wildcard ==3.15.* picks 3.15", "", "==3.15.*", "3.15"},
		{"compatible ~=3.15.0 picks 3.15", "", "~=3.15.0", "3.15"},
		{"strict >3.14 picks 3.15", "", ">3.14", "3.15"},
		{"prerelease floor >=3.15.0a1 picks 3.15", "", ">=3.15.0a1", "3.15"},
		{"pin 3.13 with open requires", "3.13\n", ">=3.13", "3.13"},
		{"pin 3.13.7 with requires", "# comment\n3.13.7\n", ">=3.13,<3.14", "3.13"},
		{"pin 3.13.* accepted", "3.13.*", "", "3.13"},
		{"pin 3.14.2 accepted", "3.14.2", ">=3.14", "3.14"},
		{"pin 3.15.0rc1 accepted", "3.15.0rc1", ">=3.15", "3.15"},
		{"pin cpython-3.15.1 accepted", "cpython-3.15.1", "", "3.15"},
		{"v prefix lowercase >=v3.13", "", ">=v3.13", "3.14"},
		{"v prefix uppercase >=V3.15", "", ">=V3.15", "3.15"},
		{"epoch 0 >=0!3.15", "", ">=0!3.15", "3.15"},
		{"epoch 0 wildcard ==0!3.13.*", "", "==0!3.13.*", "3.13"},
		{"v prefix with epoch >=v0!3.15", "", ">=v0!3.15", "3.15"},
		{"epoch 1 upper bound <1!0.0 allows 3.14", "", "<1!0.0", "3.14"},
		{"epoch 1 exclusion !=1!3.14.* allows 3.14", "", ">=3.13,!=1!3.14.*", "3.14"},
	}
	for _, tc := range validCases {
		got, err := recipe.SelectPythonVersion(tc.versionPin, tc.requires)
		if err != nil || got != tc.want {
			t.Errorf("%s: SelectPythonVersion(%q, %q) = (%q, %v), want (%q, nil)", tc.name, tc.versionPin, tc.requires, got, err, tc.want)
		}
	}

	invalidCases := []struct {
		name       string
		versionPin string
		requires   string
	}{
		{"unsupported pin 3.11", "3.11", ""},
		{"unsupported pin 3.12", "3.12.4", ""},
		{"unsupported pin 3.16", "3.16", ""},
		{"pin 3.130 does not match 3.13", "3.130", ""},
		{"pin trailing dot", "3.14.", ""},
		{"pin garbage", "pypy3.10", ""},
		{"pin conflicts with requires", "3.13", ">=3.14"},
		{"pin 3.15 conflicts with <3.15", "3.15", ">=3.13,<3.15"},
		{"requires <3.13", "", "<3.13"},
		{"requires ==3.12.*", "", "==3.12.*"},
		{"requires ~=3.12.0", "", "~=3.12.0"},
		{"requires >=3.16", "", ">=3.16"},
		{"requires contradictory", "", ">=3.15,<3.14"},
		{"malformed specifier", "", "~3.14"},
		{"wildcard with >=", "", ">=3.14.*"},
		{"single-segment ~=", "", "~=3"},
		{"epoch 1 floor >=1!3.13 unsupported", "", ">=1!3.13"},
		{"epoch 1 exact ==1!3.14.* unsupported", "", "==1!3.14.*"},
		{"epoch 1 compatible ~=1!3.13 unsupported", "", "~=1!3.13"},
		{"empty epoch >=!3.14", "", ">=!3.14"},
		{"non-numeric epoch >=abc!3.14", "", ">=abc!3.14"},
		{"negative epoch >=-1!3.14", "", ">=-1!3.14"},
		{"multiple epochs >=0!1!3.14", "", ">=0!1!3.14"},
		{"missing version after epoch >=0!", "", ">=0!"},
		{"bare v prefix >=v", "", ">=v"},
	}
	for _, tc := range invalidCases {
		if got, err := recipe.SelectPythonVersion(tc.versionPin, tc.requires); err == nil {
			t.Errorf("%s: SelectPythonVersion(%q, %q) = %q, want error", tc.name, tc.versionPin, tc.requires, got)
		}
	}
}

func TestPlanTreePolyglotAndFSParity(t *testing.T) {
	cases := []struct {
		name          string
		files         map[string]string
		profile       recipe.Profile
		wantLang      recipe.Language
		wantToolchain string
		wantBases     []string
		wantPyVer     string
		wantPrune     []string
	}{
		{
			name:          "python alone defaults to 3.14",
			files:         map[string]string{"pyproject.toml": "[project]\nrequires-python = \">=3.13\"\n", "uv.lock": "v1", "server.py": ""},
			profile:       recipe.Deployment,
			wantLang:      recipe.LanguagePython,
			wantToolchain: bases.ToolchainPyNode,
			wantBases:     []string{bases.RuntimePython314},
			wantPyVer:     "3.14",
		},
		{
			name:          "python 3.15 alone",
			files:         map[string]string{"pyproject.toml": "[project]\nrequires-python = \">=3.15\"\n", "uv.lock": "v1", "server.py": ""},
			profile:       recipe.Deployment,
			wantLang:      recipe.LanguagePython,
			wantToolchain: bases.ToolchainPyNode,
			wantBases:     []string{bases.RuntimePython315},
			wantPyVer:     "3.15",
		},
		{
			name: "python + vite page without node hook",
			files: map[string]string{
				"pyproject.toml": "",
				"uv.lock":        "v1",
				"server.py":      "",
				"package.json":   `{"scripts":{"build":"vite build"}}`,
				"vite.config.ts": `import { holon } from "holon-ui/vite";`,
			},
			profile:       recipe.Deployment,
			wantLang:      recipe.LanguagePython,
			wantToolchain: bases.ToolchainPyNode,
			wantBases:     []string{bases.RuntimePython314},
			wantPyVer:     "3.14",
			wantPrune:     []string{"node_modules"},
		},
		{
			name: "python + node hook gets polyglot runtime bases",
			files: map[string]string{
				"pyproject.toml":      "",
				"uv.lock":             "v1",
				"server.py":           "",
				"package.json":        `{"scripts":{"build":"vite build"}}`,
				"pnpm-lock.yaml":      "lockfileVersion: '9.0'",
				"hooks/pre-deploy.ts": "export async function run() {}",
			},
			profile:       recipe.Deployment,
			wantLang:      recipe.LanguagePython,
			wantToolchain: bases.ToolchainPyNode,
			wantBases:     []string{bases.RuntimePython314, bases.RuntimeNode24},
			wantPyVer:     "3.14",
			wantPrune:     []string{"node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"},
		},
		{
			name:          "go alone",
			files:         map[string]string{"go.mod": "module example.com/app\n", "server.go": "package main\n"},
			profile:       recipe.Deployment,
			wantLang:      recipe.LanguageGo,
			wantToolchain: bases.ToolchainGo,
			wantBases:     []string{bases.RuntimeGo},
		},
		{
			name: "go + node hook uses runtime-node24 superset base",
			files: map[string]string{
				"go.mod":              "module example.com/app\n",
				"server.go":           "package main\n",
				"package.json":        `{}`,
				"hooks/pre-deploy.ts": "export async function run() {}",
			},
			profile:       recipe.Deployment,
			wantLang:      recipe.LanguageGo,
			wantToolchain: bases.ToolchainGo,
			wantBases:     []string{bases.RuntimeNode24},
		},
		{
			name:          "node alone",
			files:         map[string]string{"package.json": `{}`, "src/server.ts": ""},
			profile:       recipe.Deployment,
			wantLang:      recipe.LanguageNode,
			wantToolchain: bases.ToolchainPyNode,
			wantBases:     []string{bases.RuntimeNode24},
		},
		{
			name: "node + python hook populates python env and selects matching runtime base",
			files: map[string]string{
				"package.json":        `{}`,
				"src/server.ts":       "",
				"hooks/pre-deploy.py": "def run(): pass\n",
				"pyproject.toml":      "[project]\nname = 'hooks'\nrequires-python = '==3.13.*'\n",
				"uv.lock":             "version = 1\n",
			},
			profile:       recipe.Deployment,
			wantLang:      recipe.LanguageNode,
			wantToolchain: bases.ToolchainPyNode,
			wantBases:     []string{bases.RuntimeNode24, bases.RuntimePython313},
			wantPyVer:     "3.13",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, openBlob := makeTree(tc.files, nil, nil)
			planTree, err := recipe.PlanTree(tree, openBlob, tc.profile)
			if err != nil {
				t.Fatalf("PlanTree: %v", err)
			}
			planFS, err := recipe.PlanFS(sourceOf(tc.files), tc.profile)
			if err != nil {
				t.Fatalf("PlanFS: %v", err)
			}
			if !reflect.DeepEqual(planTree, planFS) {
				t.Fatalf("PlanTree != PlanFS:\nTree: %+v\nFS:   %+v", planTree, planFS)
			}
			if planTree.Language != tc.wantLang {
				t.Errorf("Language = %q, want %q", planTree.Language, tc.wantLang)
			}
			if planTree.Toolchain != tc.wantToolchain {
				t.Errorf("Toolchain = %q, want %q", planTree.Toolchain, tc.wantToolchain)
			}
			if !reflect.DeepEqual(planTree.RuntimeBases, tc.wantBases) {
				t.Errorf("RuntimeBases = %v, want %v", planTree.RuntimeBases, tc.wantBases)
			}
			if planTree.PythonVersion != tc.wantPyVer {
				t.Errorf("PythonVersion = %q, want %q", planTree.PythonVersion, tc.wantPyVer)
			}
			if !reflect.DeepEqual(planTree.PrunePaths, tc.wantPrune) {
				t.Errorf("PrunePaths = %v, want %v", planTree.PrunePaths, tc.wantPrune)
			}
		})
	}
}

func TestPythonLifecycleHooksInNodeAndGoApps(t *testing.T) {
	// Node app with Python hook must preserve Node language/start while populating Python env.
	nodeHookFiles := map[string]string{
		"package.json":        `{"name":"node-app"}`,
		"server.ts":           "export default {}\n",
		"hooks/pre-deploy.py": "def run(): pass\n",
		"pyproject.toml":      "[project]\nname = 'hooks'\nrequires-python = '==3.13.*'\n",
		"uv.lock":             "version = 1\n",
	}
	tree, openBlob := makeTree(nodeHookFiles, nil, nil)
	devPlan, err := recipe.PlanTree(tree, openBlob, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree dev node+py hook: %v", err)
	}
	if devPlan.Language != recipe.LanguageNode {
		t.Errorf("Language = %q, want %q", devPlan.Language, recipe.LanguageNode)
	}
	wantStart := []string{"node_modules/.bin/holon-serve", "server.ts"}
	if !reflect.DeepEqual(devPlan.Start, wantStart) {
		t.Errorf("Start = %v, want %v", devPlan.Start, wantStart)
	}
	if devPlan.PythonVersion != "3.13" {
		t.Errorf("PythonVersion = %q, want 3.13", devPlan.PythonVersion)
	}
	if !protocol.ValidDigest(devPlan.PythonDepKey) {
		t.Errorf("PythonDepKey invalid: %q", devPlan.PythonDepKey)
	}
	wantDevPyInstall := []string{"uv", "sync", "--locked", "--no-dev", "--no-install-workspace", "--python", "/usr/local/bin/python3.13"}
	if !reflect.DeepEqual(devPlan.PythonInstall, wantDevPyInstall) {
		t.Errorf("dev PythonInstall = %v, want %v", devPlan.PythonInstall, wantDevPyInstall)
	}
	if !reflect.DeepEqual(devPlan.PythonPaths, []string{"."}) {
		t.Errorf("PythonPaths = %v, want [.]", devPlan.PythonPaths)
	}
	if !reflect.DeepEqual(devPlan.RuntimeBases, []string{bases.RuntimeNode24, bases.RuntimePython313}) {
		t.Errorf("RuntimeBases = %v, want [%s %s]", devPlan.RuntimeBases, bases.RuntimeNode24, bases.RuntimePython313)
	}
	if len(devPlan.PreDeployHook) == 0 || devPlan.PreDeployHook[0] != ".venv/bin/python" {
		t.Errorf("PreDeployHook = %v, want .venv/bin/python command", devPlan.PreDeployHook)
	}

	depPlan, err := recipe.PlanTree(tree, openBlob, recipe.Deployment)
	if err != nil {
		t.Fatalf("PlanTree deploy node+py hook: %v", err)
	}
	wantDepPyInstall := []string{"uv", "sync", "--locked", "--no-dev", "--python", "/usr/local/bin/python3.13"}
	if !reflect.DeepEqual(depPlan.PythonInstall, wantDepPyInstall) {
		t.Errorf("deploy PythonInstall = %v, want %v", depPlan.PythonInstall, wantDepPyInstall)
	}

	// Node app with Python hook missing pyproject.toml or uv.lock must fail.
	for name, files := range map[string]map[string]string{
		"node + py hook without pyproject.toml and uv.lock": {
			"package.json":        `{}`,
			"server.ts":           "",
			"hooks/pre-deploy.py": "def run(): pass\n",
		},
		"node + py hook without uv.lock": {
			"package.json":        `{}`,
			"server.ts":           "",
			"hooks/pre-deploy.py": "def run(): pass\n",
			"pyproject.toml":      "[project]\nname = 'hooks'\n",
		},
		"node + py hook without pyproject.toml": {
			"package.json":        `{}`,
			"server.ts":           "",
			"hooks/pre-deploy.py": "def run(): pass\n",
			"uv.lock":             "version = 1\n",
		},
		"go + py hook without python manifest": {
			"go.mod":              "module example.com/app\n",
			"server.go":           "package main\n",
			"hooks/pre-deploy.py": "def run(): pass\n",
		},
		"go + py hook with python manifest": {
			"go.mod":              "module example.com/app\n",
			"server.go":           "package main\n",
			"hooks/pre-deploy.py": "def run(): pass\n",
			"pyproject.toml":      "[project]\nname = 'hooks'\n",
			"uv.lock":             "version = 1\n",
		},
	} {
		tr, op := makeTree(files, nil, nil)
		if got, err := recipe.PlanTree(tr, op, recipe.Deployment); err == nil {
			t.Errorf("%s: PlanTree succeeded with %+v, want error", name, got)
		}
	}
}

func TestPythonDepKeyDeterminism(t *testing.T) {
	pyproject := `
[project]
name = "demo"
requires-python = ">=3.13"

[tool.uv.workspace]
members = ["packages/*"]
exclude = ["packages/ignored"]

[tool.uv.sources]
shared = { path = "libs/shared", editable = true }
platform-lib = [
  { path = "libs/plat-a", marker = "sys_platform == 'linux'" },
]

[tool.uv.sources.extra]
path = "libs/extra"
`
	baseFiles := map[string]string{
		"pyproject.toml":                     pyproject,
		"uv.lock":                            "version = 1\n",
		"server.py":                          "print('v1')\n",
		"README.md":                          "# hello\n",
		"packages/a/pyproject.toml":          "[project]\nname = 'a'\n",
		"packages/a/a.py":                    "X = 1\n",
		"packages/ignored/pyproject.toml":    "[project]\nname = 'ignored'\n",
		"libs/shared/pyproject.toml":         "[project]\nname = 'shared'\n",
		"libs/shared/src/shared/__init__.py": "VERSION = 1\n",
		"libs/plat-a/pyproject.toml":         "[project]\nname = 'plat-a'\n",
		"libs/extra/pyproject.toml":          "[project]\nname = 'extra'\n",
	}

	tree1, open1 := makeTree(baseFiles, nil, nil)
	plan1, err := recipe.PlanTree(tree1, open1, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree base: %v", err)
	}
	if !protocol.ValidDigest(plan1.PythonDepKey) {
		t.Fatalf("PythonDepKey invalid: %q", plan1.PythonDepKey)
	}
	wantPaths := []string{".", "libs/extra", "libs/plat-a", "libs/shared", "libs/shared/src", "packages/a"}
	if !reflect.DeepEqual(plan1.PythonPaths, wantPaths) {
		t.Fatalf("PythonPaths = %v, want %v", plan1.PythonPaths, wantPaths)
	}

	// Non-dependency edits (README.md, server.py, workspace member code, excluded workspace, ignored dirs under source path, sibling prefix dir, Generated) MUST NOT change PythonDepKey.
	nonDepFiles := cloneMap(baseFiles)
	nonDepFiles["README.md"] = "# changed\n"
	nonDepFiles["server.py"] = "print('v2')\n"
	nonDepFiles["packages/a/a.py"] = "X = 2\n"
	nonDepFiles["packages/ignored/pyproject.toml"] = "[project]\nname = 'ignored-changed'\n"
	nonDepFiles["libs/shared/.venv/lib/site.py"] = "IGNORED = True\n"
	nonDepFiles["libs/shared-other/mod.py"] = "SIBLING = True\n"
	nonDepFiles["holon/user_config.py"] = "USER_OWNED = True\n"
	generated := map[string]string{
		"holon_apps/peer.py":      "def call(): pass\n",
		".holon/manifest.json":    "{}",
		"generated/holon-sh/x.py": "",
	}
	treeNonDep, openNonDep := makeTree(nonDepFiles, generated, nil)
	planNonDep, err := recipe.PlanTree(treeNonDep, openNonDep, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree non-dep: %v", err)
	}
	if planNonDep.PythonDepKey != plan1.PythonDepKey {
		t.Fatalf("non-dep changes mutated PythonDepKey: %q != %q", planNonDep.PythonDepKey, plan1.PythonDepKey)
	}

	// Each dependency-relevant change MUST change PythonDepKey.
	depChanges := []struct {
		name   string
		mutate func(files map[string]string, dirs *[]string)
	}{
		{"edit uv.lock", func(f map[string]string, _ *[]string) { f["uv.lock"] = "version = 2\n" }},
		{"add .python-version", func(f map[string]string, _ *[]string) { f[".python-version"] = "3.13\n" }},
		{"add uv.toml", func(f map[string]string, _ *[]string) { f["uv.toml"] = "offline = true\n" }},
		{"edit workspace member pyproject.toml", func(f map[string]string, _ *[]string) { f["packages/a/pyproject.toml"] = "[project]\nname = 'a2'\n" }},
		{"add empty workspace member dir", func(_ map[string]string, dirs *[]string) { *dirs = append(*dirs, "packages/b") }},
		{"remove workspace member dir", func(f map[string]string, _ *[]string) {
			delete(f, "packages/a/pyproject.toml")
			delete(f, "packages/a/a.py")
		}},
		{"edit local uv source inline path", func(f map[string]string, _ *[]string) {
			f["libs/shared/pyproject.toml"] = "[project]\nname = 'shared-v2'\n"
		}},
		{"edit local uv source python module file", func(f map[string]string, _ *[]string) {
			f["libs/shared/src/shared/__init__.py"] = "VERSION = 2\n"
		}},
		{"edit local uv source array path", func(f map[string]string, _ *[]string) {
			f["libs/plat-a/pyproject.toml"] = "[project]\nname = 'plat-a-v2'\n"
		}},
		{"edit local uv source subtable path", func(f map[string]string, _ *[]string) {
			f["libs/extra/pyproject.toml"] = "[project]\nname = 'extra-v2'\n"
		}},
	}
	for _, tc := range depChanges {
		f := cloneMap(baseFiles)
		var dirs []string
		tc.mutate(f, &dirs)
		tr, op := makeTree(f, nil, dirs)
		pl, err := recipe.PlanTree(tr, op, recipe.Development)
		if err != nil {
			t.Fatalf("%s: PlanTree failed: %v", tc.name, err)
		}
		if pl.PythonDepKey == plan1.PythonDepKey {
			t.Errorf("%s did not change PythonDepKey", tc.name)
		}
	}
}

func TestNodeDepKeyDeterminism(t *testing.T) {
	baseFiles := map[string]string{
		"package.json":                  `{"dependencies":{"local-lib":"file:./vendor/local-lib"}}`,
		"pnpm-lock.yaml":                "lockfileVersion: '9.0'\n",
		"pnpm-workspace.yaml":           "packages:\n  - 'packages/*'\n  - '!packages/ignored'\n",
		"src/server.ts":                 "console.log('v1');\n",
		"README.md":                     "# app\n",
		"packages/web/package.json":     `{"name":"@app/web"}`,
		"packages/web/src/index.ts":     "export const x = 1;\n",
		"packages/ignored/package.json": `{"name":"@app/ignored"}`,
		"vendor/local-lib/package.json": `{"name":"local-lib"}`,
		"vendor/local-lib/index.js":     "export default 1;\n",
	}

	tree1, open1 := makeTree(baseFiles, nil, nil)
	plan1, err := recipe.PlanTree(tree1, open1, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree base: %v", err)
	}
	if !protocol.ValidDigest(plan1.NodeDepKey) {
		t.Fatalf("NodeDepKey invalid: %q", plan1.NodeDepKey)
	}
	if !reflect.DeepEqual(plan1.NodeMembers, []string{"packages/web"}) {
		t.Fatalf("NodeMembers = %v, want [packages/web]", plan1.NodeMembers)
	}
	if !plan1.NodeLocked {
		t.Error("NodeLocked = false, want true")
	}

	// Non-dep edits and Generated files MUST NOT change NodeDepKey.
	nonDep := cloneMap(baseFiles)
	nonDep["README.md"] = "# changed\n"
	nonDep["src/server.ts"] = "console.log('v2');\n"
	nonDep["packages/web/src/index.ts"] = "export const x = 2;\n"
	nonDep["packages/ignored/package.json"] = `{"name":"@app/ignored-v2"}`
	gen := map[string]string{
		"generated/holon-ui/client.ts": "export const gen = 1;\n",
		"generated/holon-sh/client.ts": "export const gen = 2;\n",
	}
	treeNonDep, openNonDep := makeTree(nonDep, gen, nil)
	planNonDep, err := recipe.PlanTree(treeNonDep, openNonDep, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree non-dep: %v", err)
	}
	if planNonDep.NodeDepKey != plan1.NodeDepKey {
		t.Fatalf("non-dep changes mutated NodeDepKey: %q != %q", planNonDep.NodeDepKey, plan1.NodeDepKey)
	}

	depChanges := []struct {
		name   string
		mutate func(files map[string]string, dirs *[]string)
	}{
		{"edit pnpm-lock.yaml", func(f map[string]string, _ *[]string) { f["pnpm-lock.yaml"] = "lockfileVersion: '9.1'\n" }},
		{"add .npmrc", func(f map[string]string, _ *[]string) { f[".npmrc"] = "shamefully-hoist=true\n" }},
		{"edit member package.json", func(f map[string]string, _ *[]string) {
			f["packages/web/package.json"] = `{"name":"@app/web","version":"2.0.0"}`
		}},
		{"add empty workspace member dir", func(_ map[string]string, dirs *[]string) { *dirs = append(*dirs, "packages/new-member") }},
		{"delete workspace member dir", func(f map[string]string, _ *[]string) {
			delete(f, "packages/web/package.json")
			delete(f, "packages/web/src/index.ts")
		}},
		{"edit file: dependency source", func(f map[string]string, _ *[]string) { f["vendor/local-lib/index.js"] = "export default 2;\n" }},
	}
	for _, tc := range depChanges {
		f := cloneMap(baseFiles)
		var dirs []string
		tc.mutate(f, &dirs)
		tr, op := makeTree(f, nil, dirs)
		pl, err := recipe.PlanTree(tr, op, recipe.Development)
		if err != nil {
			t.Fatalf("%s: PlanTree failed: %v", tc.name, err)
		}
		if pl.NodeDepKey == plan1.NodeDepKey {
			t.Errorf("%s did not change NodeDepKey", tc.name)
		}
	}
}

func TestIsPageOnlyChange(t *testing.T) {
	baseFiles := map[string]string{
		"package.json":   `{"scripts":{"build":"vite build"}}`,
		"src/server.ts":  "export {};\n",
		"vite.config.ts": "import { holon } from 'holon-ui/vite';\n",
		"ui/index.html":  "<html></html>",
		"ui/src/App.tsx": "export function App() { return 1; }",
	}
	baseGen := map[string]string{
		"generated/holon-ui/client.ts": "export const ui = 1;",
		"generated/holon-sh/client.ts": "export const sh = 1;",
	}

	prev, openPrev := makeTree(baseFiles, baseGen, nil)
	devPlan, err := recipe.PlanTree(prev, openPrev, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree dev: %v", err)
	}
	deployPlan, err := recipe.PlanTree(prev, openPrev, recipe.Deployment)
	if err != nil {
		t.Fatalf("PlanTree deploy: %v", err)
	}

	// Deployment plan has empty Serve -> always false.
	nextUIEditFiles := cloneMap(baseFiles)
	nextUIEditFiles["ui/src/App.tsx"] = "export function App() { return 2; }"
	nextUIEdit, _ := makeTree(nextUIEditFiles, baseGen, nil)
	if recipe.IsPageOnlyChange(deployPlan, prev, nextUIEdit) {
		t.Error("IsPageOnlyChange returned true when plan.Serve is empty")
	}

	// Empty prev or next -> false.
	if recipe.IsPageOnlyChange(devPlan, runtimecontract.TreeManifest{}, nextUIEdit) {
		t.Error("IsPageOnlyChange returned true for empty prev")
	}
	if recipe.IsPageOnlyChange(devPlan, prev, runtimecontract.TreeManifest{}) {
		t.Error("IsPageOnlyChange returned true for empty next")
	}

	// Page-only edits -> true.
	if !recipe.IsPageOnlyChange(devPlan, prev, nextUIEdit) {
		t.Error("editing ui/src/App.tsx should be a page-only change")
	}

	nextAddUIFile := cloneMap(baseFiles)
	nextAddUIFile["ui/src/style.css"] = "body {}"
	nextAddUI, _ := makeTree(nextAddUIFile, baseGen, nil)
	if !recipe.IsPageOnlyChange(devPlan, prev, nextAddUI) {
		t.Error("adding ui/src/style.css should be a page-only change")
	}

	nextDelUIFile := cloneMap(baseFiles)
	delete(nextDelUIFile, "ui/src/App.tsx")
	nextDelUI, _ := makeTree(nextDelUIFile, baseGen, nil)
	if !recipe.IsPageOnlyChange(devPlan, prev, nextDelUI) {
		t.Error("deleting ui/src/App.tsx should be a page-only change")
	}

	nextViteCfg := cloneMap(baseFiles)
	nextViteCfg["vite.config.ts"] = "import { holon } from 'holon-ui/vite';\n// tweaked\n"
	nextVite, _ := makeTree(nextViteCfg, baseGen, nil)
	if !recipe.IsPageOnlyChange(devPlan, prev, nextVite) {
		t.Error("editing vite.config.ts should be a page-only change")
	}

	nextGenUI := cloneMap(baseGen)
	nextGenUI["generated/holon-ui/client.ts"] = "export const ui = 2;"
	nextGenUITree, _ := makeTree(baseFiles, nextGenUI, nil)
	if !recipe.IsPageOnlyChange(devPlan, prev, nextGenUITree) {
		t.Error("editing generated/holon-ui/client.ts should be a page-only change")
	}

	// Non-page edits -> false.
	nonPageCases := []struct {
		name string
		next runtimecontract.TreeManifest
	}{
		{
			name: "edit src/server.ts",
			next: func() runtimecontract.TreeManifest {
				f := cloneMap(baseFiles)
				f["src/server.ts"] = "export const v = 2;\n"
				t, _ := makeTree(f, baseGen, nil)
				return t
			}(),
		},
		{
			name: "add ui-other/foo.ts (prefix trap)",
			next: func() runtimecontract.TreeManifest {
				f := cloneMap(baseFiles)
				f["ui-other/foo.ts"] = ""
				t, _ := makeTree(f, baseGen, nil)
				return t
			}(),
		},
		{
			name: "edit generated/holon-sh/client.ts",
			next: func() runtimecontract.TreeManifest {
				g := cloneMap(baseGen)
				g["generated/holon-sh/client.ts"] = "export const sh = 2;"
				t, _ := makeTree(baseFiles, g, nil)
				return t
			}(),
		},
		{
			name: "add ui/package.json dependency manifest",
			next: func() runtimecontract.TreeManifest {
				f := cloneMap(baseFiles)
				f["ui/package.json"] = `{"name":"ui"}`
				t, _ := makeTree(f, baseGen, nil)
				return t
			}(),
		},
		{
			name: "mixed ui edit + server edit",
			next: func() runtimecontract.TreeManifest {
				f := cloneMap(baseFiles)
				f["ui/src/App.tsx"] = "export function App() { return 3; }"
				f["src/server.ts"] = "export const v = 3;\n"
				t, _ := makeTree(f, baseGen, nil)
				return t
			}(),
		},
	}
	for _, tc := range nonPageCases {
		if recipe.IsPageOnlyChange(devPlan, prev, tc.next) {
			t.Errorf("%s: IsPageOnlyChange = true, want false", tc.name)
		}
	}
}

func TestWorkspacesAndTOMLAndYAMLVariants(t *testing.T) {
	// Test complex pyproject.toml syntax: [[array-of-tables]], multiline arrays/strings, comments,
	// dotted keys, and quoted source table keys.
	pyproject := `
[project]
name = "complex-app"
description = """
Multiline description
with "quotes" inside
"""
requires-python = ">=3.15" # inline comment

[[tool.uv.index]]
name = "corp"
url = "https://pypi.example.com/simple"

[tool.uv]
workspace.members = [
  "packages/**", # recursive glob
]
workspace.exclude = ["packages/skip"]

[tool.uv.sources."my-local-pkg"]
path = "vendor/my-local-pkg"
`
	pyFiles := map[string]string{
		"pyproject.toml":                     pyproject,
		"uv.lock":                            "version = 1\n",
		"server.py":                          "print('ok')\n",
		"README.md":                          "# unread\n",
		"packages/a/pyproject.toml":          "[project]\nname = 'a'\n",
		"packages/a/sub/pyproject.toml":      "[project]\nname = 'sub'\n",
		"packages/skip/pyproject.toml":       "[project]\nname = 'skip'\n",
		"vendor/my-local-pkg/pyproject.toml": "[project]\nname = 'local'\n",
	}
	pyTree, pyOpen := makeTree(pyFiles, map[string]string{"holon_apps/gen.py": "x=1"}, nil)
	openedDigests := map[string]int{}
	countingOpen := func(d string) (io.ReadCloser, error) {
		openedDigests[d]++
		return pyOpen(d)
	}
	plan, err := recipe.PlanTree(pyTree, countingOpen, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree complex pyproject: %v", err)
	}
	if plan.PythonVersion != "3.15" {
		t.Fatalf("PythonVersion = %q, want 3.15", plan.PythonVersion)
	}
	wantPyPaths := []string{".", "packages/a", "packages/a/sub", "vendor/my-local-pkg"}
	if !reflect.DeepEqual(plan.PythonPaths, wantPyPaths) {
		t.Fatalf("PythonPaths = %v, want %v", plan.PythonPaths, wantPyPaths)
	}
	// PlanTree must not read non-manifest source files or Generated entries.
	if openedDigests[pyTree.Files["README.md"].Digest] != 0 {
		t.Error("PlanTree unnecessarily opened README.md")
	}
	if openedDigests[pyTree.Files["server.py"].Digest] != 0 {
		t.Error("PlanTree unnecessarily opened server.py")
	}
	if openedDigests[pyTree.Generated["holon_apps/gen.py"].Digest] != 0 {
		t.Error("PlanTree unnecessarily opened generated file")
	}

	// Test pnpm-workspace.yaml flow list + trailing top-level sections.
	pnpmFiles := map[string]string{
		"package.json":              `{}`,
		"pnpm-lock.yaml":            "lockfileVersion: '9.0'\n",
		"pnpm-workspace.yaml":       "packages: ['apps/*', \"libs/**\", '!libs/ignored'] # comment\nonlyBuiltDependencies:\n  - esbuild\n",
		"src/server.ts":             "",
		"apps/api/package.json":     `{"name":"api"}`,
		"libs/core/ui/package.json": `{"name":"ui"}`,
		"libs/ignored/package.json": `{"name":"ignored"}`,
		"esbuild/package.json":      `{"name":"not-a-workspace-member"}`,
	}
	pnpmTree, pnpmOpen := makeTree(pnpmFiles, nil, nil)
	pnpmPlan, err := recipe.PlanTree(pnpmTree, pnpmOpen, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree pnpm flow: %v", err)
	}
	wantMembers := []string{"apps/api", "libs/core/ui"}
	if !reflect.DeepEqual(pnpmPlan.NodeMembers, wantMembers) {
		t.Fatalf("NodeMembers = %v, want %v", pnpmPlan.NodeMembers, wantMembers)
	}

	// Test pnpm-workspace.yaml edge cases: multiline flow with ] in comments, [a-z] glob character
	// classes inside single- and multi-line flow lists, and quoted 'packages' / "packages" keys.
	pnpmEdgeCases := []struct {
		name        string
		yaml        string
		wantMembers []string
	}{
		{
			name:        "multiline flow list with ] in inline comment",
			yaml:        "packages: [\n  'packages/*', # note [something]\n  'apps/*', # another ]\n]\n",
			wantMembers: []string{"apps/web", "packages/ui"},
		},
		{
			name:        "single-line flow list with [a-z] glob class",
			yaml:        "packages: [\"packages/[a-z]*\", \"apps/*\"] # trailing [comment]\n",
			wantMembers: []string{"apps/web", "packages/ui"},
		},
		{
			name:        "multiline flow list with [a-z] glob class",
			yaml:        "packages: [\n  \"packages/[a-z]*\",\n  \"apps/*\"\n]\n",
			wantMembers: []string{"apps/web", "packages/ui"},
		},
		{
			name:        "single-quoted packages key",
			yaml:        "'packages':\n  - 'packages/*'\n",
			wantMembers: []string{"packages/ui"},
		},
		{
			name:        "double-quoted packages key with flow list",
			yaml:        "\"packages\": ['packages/[a-z]*', 'apps/*']\n",
			wantMembers: []string{"apps/web", "packages/ui"},
		},
	}
	for _, tc := range pnpmEdgeCases {
		t.Run("pnpm/"+tc.name, func(t *testing.T) {
			files := map[string]string{
				"package.json":             `{}`,
				"pnpm-lock.yaml":           "lockfileVersion: '9.0'\n",
				"pnpm-workspace.yaml":      tc.yaml,
				"src/server.ts":            "",
				"apps/web/package.json":    `{"name":"web"}`,
				"packages/ui/package.json": `{"name":"ui"}`,
			}
			tr, op := makeTree(files, nil, nil)
			pl, err := recipe.PlanTree(tr, op, recipe.Development)
			if err != nil {
				t.Fatalf("PlanTree: %v", err)
			}
			if !reflect.DeepEqual(pl.NodeMembers, tc.wantMembers) {
				t.Errorf("NodeMembers = %v, want %v", pl.NodeMembers, tc.wantMembers)
			}
		})
	}

	// Test package.json workspaces object form with npm.
	npmFiles := map[string]string{
		"package.json":        `{"workspaces":{"packages":["pkgs/*"]}}`,
		"package-lock.json":   `{}`,
		"src/server.ts":       "",
		"pkgs/a/package.json": `{"name":"a"}`,
	}
	npmTree, npmOpen := makeTree(npmFiles, nil, nil)
	npmPlan, err := recipe.PlanTree(npmTree, npmOpen, recipe.Deployment)
	if err != nil {
		t.Fatalf("PlanTree npm workspaces: %v", err)
	}
	if !reflect.DeepEqual(npmPlan.NodeMembers, []string{"pkgs/a"}) {
		t.Fatalf("npm NodeMembers = %v, want [pkgs/a]", npmPlan.NodeMembers)
	}
	if !reflect.DeepEqual(npmPlan.NodeInstall, []string{"npm", "ci"}) {
		t.Fatalf("npm Deployment NodeInstall = %v, want [npm ci]", npmPlan.NodeInstall)
	}
}

func makeTree(files, generated map[string]string, emptyDirs []string) (runtimecontract.TreeManifest, func(string) (io.ReadCloser, error)) {
	blobs := map[string]string{}
	addMap := func(src map[string]string) map[string]runtimecontract.FileEntry {
		if len(src) == 0 {
			return nil
		}
		out := make(map[string]runtimecontract.FileEntry, len(src))
		for p, body := range src {
			sum := sha256.Sum256([]byte(body))
			d := "sha256:" + hex.EncodeToString(sum[:])
			blobs[d] = body
			out[p] = runtimecontract.FileEntry{
				Kind:   runtimecontract.KindFile,
				Mode:   0o644,
				Digest: d,
				Size:   int64(len(body)),
			}
		}
		return out
	}
	m := runtimecontract.TreeManifest{
		Files:     addMap(files),
		Generated: addMap(generated),
	}
	if len(emptyDirs) > 0 {
		if m.Files == nil {
			m.Files = map[string]runtimecontract.FileEntry{}
		}
		for _, d := range emptyDirs {
			m.Files[d] = runtimecontract.FileEntry{Kind: runtimecontract.KindDir, Mode: 0o755}
		}
	}
	openBlob := func(d string) (io.ReadCloser, error) {
		body, ok := blobs[d]
		if !ok {
			return nil, fs.ErrNotExist
		}
		return io.NopCloser(strings.NewReader(body)), nil
	}
	return m, openBlob
}

func cloneMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sourceOf(files map[string]string) fstest.MapFS {
	source := fstest.MapFS{}
	for name, content := range files {
		source[name] = &fstest.MapFile{Data: []byte(content), Mode: 0o644}
	}
	return source
}

func TestHardenedBoundsAndDepKeyInvariants(t *testing.T) {
	// 1. Truncated trailing CR in pyproject.toml returns parse error instead of panicking.
	crTree, crOpen := makeTree(map[string]string{
		"pyproject.toml": "[project]\nname='x'\r",
		"uv.lock":        "version = 1\n",
		"server.py":      "",
	}, nil, nil)
	if _, err := recipe.PlanTree(crTree, crOpen, recipe.Development); err == nil {
		t.Error("expected parse error for trailing bare CR in pyproject.toml")
	}

	// 2. Out-of-range \U unicode escape (> utf8.MaxRune) rejected cleanly.
	uTree, uOpen := makeTree(map[string]string{
		"pyproject.toml": "[project]\nname=\"\\U00110000\"\n",
		"uv.lock":        "version = 1\n",
		"server.py":      "",
	}, nil, nil)
	if _, err := recipe.PlanTree(uTree, uOpen, recipe.Development); err == nil {
		t.Error("expected parse error for unicode escape > MaxRune")
	}

	// 3. Unsatisfiable PEP 440 patch bounds rejected by SelectPythonVersion.
	if v, err := recipe.SelectPythonVersion("", ">=3.14.5,<=3.14.4"); err == nil {
		t.Errorf("SelectPythonVersion(>=3.14.5,<=3.14.4) = %q, want error", v)
	}
	if v, err := recipe.SelectPythonVersion("", "==3.14.2,!=3.14.2"); err == nil {
		t.Errorf("SelectPythonVersion(==3.14.2,!=3.14.2) = %q, want error", v)
	}

	// 4. Shrinkwrap-locked npm deployment uses npm ci, and explicit npm ignores pnpm-workspace.yaml.
	swFiles := map[string]string{
		"package.json":         `{"packageManager":"npm@10.9.0","workspaces":["packages/*"]}`,
		"npm-shrinkwrap.json":  `{}`,
		"pnpm-workspace.yaml":  "onlyBuiltDependencies:\n  - esbuild\n",
		"src/server.ts":        "",
		"packages/a/package.json": `{"name":"@app/a"}`,
	}
	swTree, swOpen := makeTree(swFiles, nil, nil)
	swPlan, err := recipe.PlanTree(swTree, swOpen, recipe.Deployment)
	if err != nil {
		t.Fatalf("PlanTree shrinkwrap npm: %v", err)
	}
	if !reflect.DeepEqual(swPlan.NodeInstall, []string{"npm", "ci"}) {
		t.Errorf("shrinkwrap NodeInstall = %v, want [npm ci]", swPlan.NodeInstall)
	}
	if !reflect.DeepEqual(swPlan.NodeMembers, []string{"packages/a"}) {
		t.Errorf("explicit npm NodeMembers = %v, want [packages/a]", swPlan.NodeMembers)
	}

	// 5. openBlob read errors on dependency manifests propagate instead of producing partial DepKeys.
	errOpen := func(string) (io.ReadCloser, error) {
		return nil, fs.ErrPermission
	}
	if _, err := recipe.PlanTree(swTree, errOpen, recipe.Development); err == nil {
		t.Error("expected PlanTree to propagate openBlob error")
	}

	// 6. PlanFS and file-only PlanTree produce identical DepKeys for local path dependencies.
	localPy := map[string]string{
		"pyproject.toml":             "[project]\nname='app'\nrequires-python='>=3.14'\n[tool.uv.sources.lib]\npath='libs/x'\n",
		"uv.lock":                    "version = 1\n",
		"server.py":                  "",
		"libs/x/pyproject.toml":      "[project]\nname='x'\n",
		"libs/x/x/__init__.py":       "V = 1\n",
	}
	fsPlan, err := recipe.PlanFS(sourceOf(localPy), recipe.Development)
	if err != nil {
		t.Fatalf("PlanFS localPy: %v", err)
	}
	trPy, opPy := makeTree(localPy, nil, nil)
	treePlan, err := recipe.PlanTree(trPy, opPy, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree localPy: %v", err)
	}
	if fsPlan.PythonDepKey != treePlan.PythonDepKey {
		t.Errorf("PlanFS PythonDepKey %s != PlanTree PythonDepKey %s", fsPlan.PythonDepKey, treePlan.PythonDepKey)
	}

	// 7. Symlinked dependency input (.npmrc -> shared/npmrc) changes NodeDepKey when target changes.
	symTree1, symOpen1 := makeTree(map[string]string{
		"package.json":      `{}`,
		"package-lock.json": `{}`,
		"src/server.ts":     "",
		"shared/npmrc":      "registry=https://one.example/\n",
	}, nil, nil)
	symTree1.Files[".npmrc"] = runtimecontract.FileEntry{Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "shared/npmrc"}
	symTree2, symOpen2 := makeTree(map[string]string{
		"package.json":      `{}`,
		"package-lock.json": `{}`,
		"src/server.ts":     "",
		"shared/npmrc":      "registry=https://two.example/\n",
	}, nil, nil)
	symTree2.Files[".npmrc"] = runtimecontract.FileEntry{Kind: runtimecontract.KindSymlink, Mode: 0o777, Target: "shared/npmrc"}
	p1, err := recipe.PlanTree(symTree1, symOpen1, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree sym1: %v", err)
	}
	p2, err := recipe.PlanTree(symTree2, symOpen2, recipe.Development)
	if err != nil {
		t.Fatalf("PlanTree sym2: %v", err)
	}
	if p1.NodeDepKey == p2.NodeDepKey {
		t.Errorf("changing symlinked .npmrc target did not change NodeDepKey: %s", p1.NodeDepKey)
	}
}
