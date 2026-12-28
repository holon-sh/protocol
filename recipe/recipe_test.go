package recipe_test

import (
	"reflect"
	"strings"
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
				Inputs: []string{".node-version", ".nvmrc", "package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
			deployment: recipe.Recipe{
				Inputs: []string{".node-version", ".nvmrc", "package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
		},
		{
			name:  "pnpm by its lockfile, which a deployment holds it to",
			files: map[string]string{"package.json": page, "pnpm-lock.yaml": "", "src/server.ts": ""},
			development: recipe.Recipe{
				Inputs: []string{"package.json", "pnpm-lock.yaml"}, Install: [][]string{fnm, {"pnpm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Start: node,
			},
			deployment: recipe.Recipe{
				Inputs: []string{"package.json", "pnpm-lock.yaml"}, Install: [][]string{fnm, {"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Prune: [][]string{pnpmState}, Start: node,
			},
		},
		{
			name:  "a page that holon-ui builds, which a development pod can serve instead",
			files: map[string]string{"package.json": page, "src/server.ts": "", "vite.config.ts": "import { holon } from \"holon-ui/vite\";\n", "ui/index.html": ""},
			development: recipe.Recipe{
				Inputs: []string{"package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Serve: []string{"node_modules/.bin/holon-ui-dev"}, Page: []string{"ui", "generated/holon-ui", "vite.config.ts"}, Start: node,
			},
			deployment: recipe.Recipe{
				Inputs: []string{"package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: node,
			},
		},
		{
			name:  "a page that something else builds",
			files: map[string]string{"package.json": page, "src/server.ts": "", "vite.config.js": "export default {};\n"},
			development: recipe.Recipe{
				Inputs: []string{"package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: node,
			},
			deployment: recipe.Recipe{
				Inputs: []string{"package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: node,
			},
		},
		{
			name:  "uv with a page that holon-ui builds, whose tooling a deployment prunes",
			files: map[string]string{".python-version": "3.13\n", "pyproject.toml": "", "requirements-dev.txt": "", "uv.lock": "", "server.py": "", "package.json": page, "vite.config.mts": "import { holon } from 'holon-ui/vite';\n"},
			development: recipe.Recipe{
				Inputs: []string{".python-version", "pyproject.toml", "requirements-dev.txt", "uv.lock", "package.json"}, Install: [][]string{fnm, {"uv", "sync"}, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Serve: []string{"node_modules/.bin/holon-ui-dev"}, Page: []string{"ui", "generated/holon-ui", "vite.config.mts"}, Start: python,
			},
			deployment: recipe.Recipe{
				Inputs: []string{".python-version", "pyproject.toml", "requirements-dev.txt", "uv.lock", "package.json"}, Install: [][]string{fnm, {"uv", "sync", "--locked", "--no-dev"}, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Prune: [][]string{{"rm", "-rf", "node_modules"}}, Start: python,
			},
		},
		{
			name: "uv with a Node hook, which keeps the modules it runs on",
			files: map[string]string{
				"pyproject.toml": "", "uv.lock": "", "server.py": "", "package.json": page, "hooks/pre-deploy.ts": "",
			},
			development: recipe.Recipe{
				Inputs: []string{"pyproject.toml", "uv.lock", "package.json"}, Install: [][]string{fnm, {"uv", "sync"}, {"npm", "install"}},
				Dependencies: []string{".venv", "node_modules"}, Build: [][]string{{"npm", "run", "build"}}, Start: python,
				Hook: hookartifact.Command(protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.ts", Runtime: "node"}),
			},
			deployment: recipe.Recipe{
				Inputs: []string{"pyproject.toml", "uv.lock", "package.json"}, Install: [][]string{fnm, {"uv", "sync", "--locked", "--no-dev"}, {"npm", "install"}},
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
				Inputs: []string{"package.json", "pnpm-lock.yaml"}, Install: [][]string{fnm, {"pnpm", "install"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Compile: compile, Start: []string{".holon/server"},
			},
			deployment: recipe.Recipe{
				Inputs: []string{"package.json", "pnpm-lock.yaml"}, Install: [][]string{fnm, {"pnpm", "install", "--frozen-lockfile"}}, Dependencies: []string{"node_modules"},
				Build: [][]string{{"pnpm", "run", "build"}}, Compile: compile, Prune: [][]string{pnpmState, {"rm", "-rf", "node_modules"}}, Start: []string{".holon/server"},
			},
		},
		{
			name:        "go alone, which installs nothing",
			files:       map[string]string{"go.mod": "", "server.go": ""},
			development: recipe.Recipe{Inputs: []string{}, Install: [][]string{fnm}, Compile: compile, Start: []string{".holon/server"}},
			deployment:  recipe.Recipe{Inputs: []string{}, Install: [][]string{fnm}, Compile: compile, Start: []string{".holon/server"}},
		},
		{
			name:  "npm by its entry, beside python and go tooling",
			files: map[string]string{"package.json": "{}", "src/server.ts": "", "pyproject.toml": "", "uv.lock": "", "go.mod": "", "web/.nvmrc": "20"},
			development: recipe.Recipe{
				Inputs: []string{"package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
			deployment: recipe.Recipe{
				Inputs: []string{"package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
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

// TestReadOpen is what an install reads beside the files that name its dependencies, so that a development pod has to run
// it on every save.
func TestReadOpen(t *testing.T) {
	const project = "[project]\nname = \"orders\"\nversion = \"0.1.0\"\n"
	type row struct {
		files map[string]string
		open  bool
	}
	rows := map[string]row{
		"an addon of the project's own":  {map[string]string{"package.json": "{}", "binding.gyp": "{}"}, true},
		"npm workspaces":                 {map[string]string{"package.json": `{"workspaces":["packages/*"]}`}, true},
		"a pnpm workspace":               {map[string]string{"package.json": "{}", "pnpm-workspace.yaml": ""}, true},
		"a package below pnpm settings":  {map[string]string{"package.json": "{}", "pnpm-workspace.yaml": "nodeLinker: hoisted\n", "greeter/package.json": "{}"}, true},
		"a YAML one below pnpm settings": {map[string]string{"package.json": "{}", "pnpm-workspace.yaml": "nodeLinker: hoisted\n", "greeter/package.yaml": ""}, true},
		"a link beside pnpm settings":    {map[string]string{"package.json": `{"dependencies":{"ms":"link:ms"}}`, "pnpm-workspace.yaml": "nodeLinker: hoisted\n"}, true},
		"code beside pnpm settings":      {map[string]string{"package.json": "{}", "pnpm-workspace.yaml": "nodeLinker: hoisted\n", ".pnpmfile.cjs": ""}, true},
		"code that changes packages":     {map[string]string{"package.json": "{}", "pnpm-lock.yaml": "", ".pnpmfile.cjs": ""}, true},
		"a module that changes packages": {map[string]string{"package.json": "{}", "pnpm-lock.yaml": "", ".pnpmfile.mjs": ""}, true},
		"an npm override":                {map[string]string{"package.json": `{"overrides":{"ms":"2.1.3","greeter":{"ms":"file:ms"}}}`}, true},
		"a resolution":                   {map[string]string{"package.json": `{"resolutions":{"ms":"link:ms"}}`}, true},
		"a pnpm override":                {map[string]string{"package.json": `{"pnpm":{"overrides":{"ms":"link:ms"}}}`, "pnpm-lock.yaml": ""}, true},
		"a pnpm patch among the source":  {map[string]string{"package.json": `{"pnpm":{"patchedDependencies":{"ms":"src/patches/ms.patch"}}}`, "pnpm-lock.yaml": ""}, true},
		"other pnpm settings": {map[string]string{
			"package.json": `{"pnpm":{"overrides":{"ms":"$ms","node":"$@types/node"},"onlyBuiltDependencies":["@swc/core"],"patchedDependencies":{"ms":"patches/ms.patch"}}}`, "pnpm-lock.yaml": "",
		}, false},
		"scripts an install does not run": {map[string]string{"package.json": `{"scripts":{"build":"vite build","test":"vitest"}}`}, false},
	}
	for _, script := range []string{
		"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare",
		"predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall",
	} {
		rows["the project's script "+script] = row{map[string]string{"package.json": `{"scripts":{"` + script + `":"node generate.js"}}`}, true}
	}
	for version, open := range map[string]bool{
		"file:greeter": true, "FILE:greeter": true, "link:greeter": true, "workspace:*": true, "portal:greeter": true,
		"./greeter": true, "../greeter": true, "/greeter": true, "~/greeter": true, "vendor/greeter/dist": true, "vendor/greeter/": true, "@acme/greeter": true,
		"./greeter:1": true, "greeter@1/dist": true, "vendor/greeter@1": true,
		"greeter.TGZ": true, "vendor/greeter.tar.gz": true, "greeter.tar": true, "greeter.tar.bz2": true, "greeter.tbz": true,
		"": false, "*": false, "latest": false, "1.0.0-rc.tar.1": false, "^1.0.0 || >=2 <3": false, "~4.17.21": false, "npm:@acme/greeter@^1": false,
		"acme/greeter": false, "acme/greeter#feature/x": false, "github:acme/greeter": false, "git+ssh://git@github.com/acme/greeter.git": false, "HTTPS://example.com/greeter.tgz": false,
	} {
		for _, kind := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
			rows[kind+" at "+version] = row{map[string]string{"package.json": `{"` + kind + `":{"ms":"2.1.3","greeter":"` + version + `"}}`}, open}
		}
	}
	for _, setting := range []string{
		"minimumReleaseAge", "minimumReleaseAgeExclude", "minimumReleaseAgeIgnoreMissingTime", "minimumReleaseAgeStrict",
		"trustPolicy", "trustPolicyExclude", "trustPolicyIgnoreAfter",
		"allowBuilds", "dangerouslyAllowAllBuilds", "ignoredBuiltDependencies", "neverBuiltDependencies", "onlyBuiltDependencies", "strictDepBuilds",
		"autoInstallPeers", "dedupePeerDependents", "ignoredOptionalDependencies", "peerDependencyRules", "strictPeerDependencies", "supportedArchitectures",
		"hoist", "hoistPattern", "nodeLinker", "publicHoistPattern", "shamefullyHoist", "engineStrict", "saveExact", "savePrefix",
	} {
		rows["pnpm's setting "+setting] = row{map[string]string{"package.json": "{}", "pnpm-workspace.yaml": setting + ": x\n"}, false}
	}
	for workspace, open := range map[string]bool{
		"minimumReleaseAgeExclude:\n  - \"@acme/ui\"\n  - greeter@0.0.1\n":                                                   false,
		"# reviewed\r\nallowBuilds:\r\n  esbuild: true\r\n\r\nhoistPattern:\r\n- \"*\"\r\n# flat\r\nnodeLinker: hoisted\r\n": false,
		"# no settings\n":                                                        true,
		"packages:\n  - packages/*\n":                                            true,
		"nodeLinker: hoisted\npackages:\n  - packages/*\n":                       true,
		"nodeLinker: hoisted\rpackages:\r  - packages/*\r":                       true,
		"nodeLinker: hoisted\n\"packages\":\n  - packages/*\n":                   true,
		"nodeLinker: hoisted\npackages : [packages/*]\n":                         true,
		"nodeLinker: hoisted\n? packages\n: - packages/*\n":                      true,
		"nodeLinker: hoisted\n<<: { packages: [packages/*] }\n":                  true,
		"{ nodeLinker: hoisted, packages: [packages/*] }\n":                      true,
		"  nodeLinker: hoisted\n  packages: [packages/*]\n":                      true,
		"# indented\n  packages:\n    - packages/*\n":                            true,
		"--- { packages: [packages/*] }\n":                                       true,
		"nodeLinker: hoisted\n---\n  packages: [packages/*]\n":                   true,
		"overrides:\n  ms: link:ms\n":                                            true,
		"catalog:\n  ms: 2.1.3\n":                                                true,
		"catalogs:\n  old:\n    ms: 2.0.0\n":                                     true,
		"packageExtensions:\n  greeter:\n    dependencies:\n      ms: file:ms\n": true,
		"patchedDependencies:\n  ms: src/ms.patch\n":                             true,
		"pnpmfile: src/pnpmfile.cjs\n":                                           true,
		"configDependencies:\n  pnpm-plugin-acme: 1.0.0\n":                       true,
		"onlyBuiltDependenciesFile: built.json\n":                                true,
		"blockExoticSubdeps: false\n":                                            true,
		"include:\n  ./settings.yaml: \"*\"\n":                                   true,
		"nodeLinker: hoisted\nsomeLaterSetting: true\n":                          true,
	} {
		rows["pnpm-workspace.yaml with "+workspace] = row{map[string]string{"package.json": "{}", "pnpm-workspace.yaml": workspace}, open}
	}
	for manifest, open := range map[string]bool{
		"[tool.uv.sources]\ngreeter = { path = \"greeter\" }\n":            true,
		"[tool.uv.sources.greeter]\npath = \"greeter\"\n":                  true,
		"[tool.uv]\nsources = { greeter = { path = \"greeter\" } }\n":      true,
		"[tool.uv]\nsources.greeter = { path = \"greeter\" }\n":            true,
		"[tool]\nuv.\"sources\".greeter.path = \"greeter\"\n":              true,
		"[ tool . \"uv\" . 'workspace' ]\nmembers = [\"packages/*\"]\n":    true,
		"[tool.uv]\nworkspace = { members = [\"packages/*\"] }\n":          true,
		"dependencies = [\"greeter @ file:///${PROJECT_ROOT}/greeter\"]\n": true,
		"dependencies = [\"greeter@file:///${PROJECT_ROOT}/greeter\"]\n":   true,
		"":                             false,
		"[tool.uv]\npackage = false\n": false,
		"dependencies = [\"greeter @ https://example.com/greeter.whl\"]\n":                             false,
		"[tool.hatch.build.targets.wheel]\nsources = [\"src\"]\n":                                      false,
		"[tool.uv]\npackage = false\n[tool.orders]\nresources = [\"src\"]\n":                           false,
		"[build-system]\nrequires = [\"uv_build\"]\n[tool.orders]\nsources = [\"src\"]\n":              false,
		"[build-system]\nrequires = [\"setuptools>=77\"]\nbuild-backend = \"setuptools.build_meta\"\n": false,
	} {
		rows["pyproject.toml with "+manifest] = row{map[string]string{"pyproject.toml": project + manifest, "uv.lock": ""}, open}
	}
	for name, test := range rows {
		for _, profile := range []recipe.Profile{recipe.Development, recipe.Deployment} {
			if got, err := recipe.Project(sourceOf(test.files), profile); err != nil || got.Open != test.open {
				t.Errorf("%s, profile %d: Open = %v, %v; want %v", name, profile, got.Open, err, test.open)
			}
		}
	}
}

// TestInputs is the files that decide what an install brings, so that a change of one makes a pod install again. Nothing
// the CLI adds is one of them, whether it is a folder or, as a link is, a file.
func TestInputs(t *testing.T) {
	want := []string{
		".python-version", "packages/a/pyproject.toml", "packages/a/setup.cfg", "packages/a/setup.py", "pyproject.toml", "requirements-dev.txt", "uv.lock", "uv.toml",
		".npmrc", ".pnpmfile.cjs", ".pnpmfile.mjs", "binding.gyp", "npm-shrinkwrap.json", "package-lock.json", "package.json", "packages/b/package.json",
		"patches/ms.patch", "pnpm-lock.yaml", "pnpm-workspace.yaml", "pnpmfile.cjs",
	}
	generated := []string{".holon", "generated/holon-sh", "generated/holon-ui", "holon", "holon_apps"}
	if !reflect.DeepEqual(recipe.Generated, generated) {
		t.Errorf("Generated = %q; want %q", recipe.Generated, generated)
	}
	for _, below := range []string{"", "/package.json", "/requirements.txt"} {
		files := map[string]string{"README.md": "", "notes.txt": "", "requirements.md": "", "src/index.ts": ""}
		for _, input := range want {
			files[input] = ""
			if strings.HasSuffix(input, ".json") {
				files[input] = "{}"
			}
		}
		for _, dir := range generated {
			files[dir+below] = "{}"
		}
		if got, err := recipe.Project(sourceOf(files), recipe.Development); err != nil || !reflect.DeepEqual(got.Inputs, want) {
			t.Errorf("Inputs beside generated files at %q = %q, %v; want %q", below, got.Inputs, err, want)
		}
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
