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
				Open:   true,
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
			name:  "uv with a page, whose tooling a deployment prunes",
			files: map[string]string{"pyproject.toml": "", "uv.lock": "", "server.py": "", "package.json": page, ".python-version": "3.13\n", "requirements-dev.txt": ""},
			development: recipe.Recipe{
				Inputs:  []string{".python-version", "pyproject.toml", "requirements-dev.txt", "uv.lock", "package.json"},
				Install: [][]string{fnm, {"uv", "sync"}, {"npm", "install"}}, Dependencies: []string{".venv", "node_modules"},
				Build: [][]string{{"npm", "run", "build"}}, Start: python,
			},
			deployment: recipe.Recipe{
				Open:    true,
				Inputs:  []string{".python-version", "pyproject.toml", "requirements-dev.txt", "uv.lock", "package.json"},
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
				Inputs: []string{"pyproject.toml", "uv.lock", "package.json"}, Install: [][]string{fnm, {"uv", "sync"}, {"npm", "install"}},
				Dependencies: []string{".venv", "node_modules"}, Build: [][]string{{"npm", "run", "build"}}, Start: python,
				Hook: hookartifact.Command(protocol.Hook{Event: "pre-deploy", Path: "hooks/pre-deploy.ts", Runtime: "node"}),
			},
			deployment: recipe.Recipe{
				Open:   true,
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
				Open:   true,
				Inputs: []string{"package.json"}, Install: [][]string{fnm, {"npm", "install"}}, Dependencies: []string{"node_modules"}, Start: node,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			source := fstest.MapFS{}
			for name, content := range test.files {
				source[name] = &fstest.MapFile{Data: []byte(content), Mode: 0o644}
			}
			for profile, want := range map[recipe.Profile]recipe.Recipe{recipe.Development: test.development, recipe.Deployment: test.deployment} {
				if got, err := recipe.Read(source, profile); err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("profile %d:\n got %+v, %v\nwant %+v", profile, got, err, want)
				}
			}
		})
	}
}

// TestReadOpen is what makes an install open. For a development pod it is that the install reads more of a project than
// the files that name its dependencies, so it runs on every save. For a deployment it is also that the install may run a
// script of a dependency, or a build that may see what a caller adds beside the project.
func TestReadOpen(t *testing.T) {
	const neither, deployment, both = 0, 1, 2
	lock := func(root, packages string) string {
		return `{"lockfileVersion":3,"packages":{"":` + root + packages + `}}`
	}
	wants := `{"dependencies":{"esbuild":"0.25.0"}}`
	python := func(manifest string, others ...string) map[string]string {
		files := map[string]string{"pyproject.toml": manifest, "uv.lock": ""}
		for _, other := range others {
			files[other] = ""
		}
		return files
	}
	const (
		project = "[project]\nname = \"orders\"\nversion = \"0.1.0\"\n\n"
		build   = "[build-system]\nrequires = [\"setuptools>=77\"]\nbuild-backend = \"setuptools.build_meta\"\n\n"
		list    = "[tool.setuptools]\npackages = [\n  \"orders\",\n  \"holonic\",\n]\n"
	)
	type row struct {
		files map[string]string
		open  int
	}
	rows := map[string]row{
		"an addon of the project's own": {map[string]string{"package.json": "{}", "binding.gyp": "{}"}, both},
		"npm workspaces":                {map[string]string{"package.json": `{"workspaces":["packages/*"]}`}, both},
		"a pnpm workspace":              {map[string]string{"package.json": "{}", "pnpm-workspace.yaml": ""}, both},
		"a uv source":                   {map[string]string{"pyproject.toml": "[tool.uv.sources]\ngreeter = { path = \"greeter\" }\n", "uv.lock": ""}, both},
		"a uv workspace":                {map[string]string{"pyproject.toml": "[tool.uv.workspace]\nmembers = [\"packages/*\"]\n", "uv.lock": ""}, both},

		"uv, no build":                          {python(project), neither},
		"uv, a build turned off":                {python(build + project + "[tool.setuptools.packages.find]\n\n[tool.uv]\npackage = false\n"), neither},
		"uv, a new app":                         {python(build + project + "[tool.setuptools]\npackages = []\n"), neither},
		"uv, listed packages":                   {python(build + list + project), neither},
		"uv, a build turned on":                 {python(project + "[tool.uv]\npackage = true\n"), deployment},
		"uv, a build turned off in a text":      {python(build + project + "description = \"\"\"\n[tool.uv]\npackage = false\n\"\"\"\n"), deployment},
		"uv, packages found by a pattern":       {python(build + project + "[tool.setuptools.packages.find]\nwhere = [\".\"]\n"), deployment},
		"uv, packages found with no setting":    {python(build + project), deployment},
		"uv, listed packages and data patterns": {python(build + list + "\n[tool.setuptools.package-data]\norders = [\"*\"]\n"), deployment},
		"uv, listed packages and a setting":     {python(build + list + "zip-safe = false\n"), deployment},
		"uv, a setuptools plugin":               {python(strings.ReplaceAll(build, `77"`, `77", "setuptools-scm"`) + list), deployment},
		"uv, a plugin of another name":          {python(strings.ReplaceAll(build, `77"`, `77", "cffi"`) + list), deployment},
		"uv, a setting for its builds":          {python(build + list + "\n[tool.uv]\nno-build-isolation = true\n"), deployment},
		"uv, another backend":                   {python("[build-system]\nrequires = [\"hatchling\"]\nbuild-backend = \"hatchling.build\"\n" + project), deployment},

		"npm, every package locked":             {map[string]string{"package.json": wants, "package-lock.json": lock(wants, `,"node_modules/esbuild":{"resolved":"https://registry.npmjs.org/esbuild"}`)}, neither},
		"npm, a script on another system":       {map[string]string{"package.json": wants, "package-lock.json": lock(wants, `,"node_modules/fsevents":{"hasInstallScript":true,"os":["aix"]}`)}, neither},
		"npm, a dependency with a script":       {map[string]string{"package.json": wants, "package-lock.json": lock(wants, `,"node_modules/esbuild":{"hasInstallScript":true}`)}, deployment},
		"npm, a script on all systems but one":  {map[string]string{"package.json": wants, "package-lock.json": lock(wants, `,"node_modules/esbuild":{"hasInstallScript":true,"os":["!win32"]}`)}, deployment},
		"npm, a script on any system":           {map[string]string{"package.json": wants, "package-lock.json": lock(wants, `,"node_modules/esbuild":{"hasInstallScript":true,"os":["any"]}`)}, deployment},
		"npm, a script the shrinkwrap names":    {map[string]string{"package.json": wants, "npm-shrinkwrap.json": lock(wants, `,"node_modules/esbuild":{"hasInstallScript":true}`), "package-lock.json": lock(wants, "")}, deployment},
		"npm, a package from Git":               {map[string]string{"package.json": wants, "package-lock.json": lock(wants, `,"node_modules/esbuild":{"resolved":"git+ssh://git@github.com/evanw/esbuild.git#0"}`)}, deployment},
		"npm, a lockfile that marks no scripts": {map[string]string{"package.json": wants, "package-lock.json": `{"lockfileVersion":1,"dependencies":{"esbuild":{"version":"0.25.0"}}}`}, deployment},
		"npm, no lockfile":                      {map[string]string{"package.json": wants}, deployment},

		"pnpm, every package locked":        {map[string]string{"package.json": `{"packageManager":"pnpm@10.34.9"}`, "pnpm-lock.yaml": ""}, neither},
		"pnpm, a setting in package.json":   {map[string]string{"package.json": `{"pnpm":{"onlyBuiltDependencies":["esbuild"]}}`, "pnpm-lock.yaml": ""}, deployment},
		"pnpm, a setting in .npmrc":         {map[string]string{"package.json": "{}", "pnpm-lock.yaml": "", ".npmrc": "dangerously-allow-all-builds=true\n"}, deployment},
		"pnpm, code that changes packages":  {map[string]string{"package.json": "{}", "pnpm-lock.yaml": "", ".pnpmfile.cjs": ""}, deployment},
		"pnpm, a version that runs scripts": {map[string]string{"package.json": `{"packageManager":"pnpm@9.15.9"}`, "pnpm-lock.yaml": ""}, deployment},
		"pnpm, no lockfile":                 {map[string]string{"package.json": `{"packageManager":"pnpm@10.34.9"}`}, deployment},
	}
	for _, script := range []string{
		"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare",
		"predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall",
	} {
		rows["the project's script "+script] = row{map[string]string{"package.json": `{"scripts":{"` + script + `":"node generate.js"}}`}, both}
	}
	for _, at := range []string{"file:greeter", "link:greeter", "workspace:*", "portal:greeter", "./greeter", "/greeter", "~/greeter"} {
		rows["a package at "+at] = row{map[string]string{"package.json": `{"dependencies":{"greeter":"` + at + `"}}`}, both}
	}
	for _, kind := range []string{"devDependencies", "optionalDependencies"} {
		rows["a package in a folder, among the "+kind] = row{map[string]string{"package.json": `{"` + kind + `":{"greeter":"file:greeter"}}`}, both}
	}
	for _, kind := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"} {
		rows["npm, a lockfile without the "+kind] = row{map[string]string{"package.json": `{"` + kind + `":{"ms":"2.1.3"}}`, "package-lock.json": lock("{}", "")}, deployment}
	}
	for _, file := range []string{"setup.py", "setup.cfg", "MANIFEST.in", "uv.toml"} {
		rows["uv, listed packages and "+file] = row{python(build+list, file), deployment}
	}
	for _, dir := range recipe.Generated {
		for _, name := range []string{dir, strings.ReplaceAll(dir, "/", ".") + ".apps"} {
			rows["uv, the listed package "+name] = row{python(build + "[tool.setuptools]\npackages = [\"orders\", \"" + name + "\"]\n"), deployment}
		}
	}
	for name, test := range rows {
		for profile, want := range map[recipe.Profile]bool{recipe.Development: test.open == both, recipe.Deployment: test.open != neither} {
			if got, err := recipe.Project(sourceOf(test.files), profile); err != nil || got.Open != want {
				t.Errorf("%s, profile %d: Open = %v, %v; want %v", name, profile, got.Open, err, want)
			}
		}
	}
}

// TestInputs is the files that decide what an install brings, so that a change of one makes a pod install again.
func TestInputs(t *testing.T) {
	want := []string{
		".python-version", "packages/a/pyproject.toml", "packages/a/setup.cfg", "packages/a/setup.py", "pyproject.toml", "requirements-dev.txt", "uv.lock", "uv.toml",
		".npmrc", ".pnpmfile.cjs", "binding.gyp", "npm-shrinkwrap.json", "package-lock.json", "package.json", "packages/b/package.json",
		"patches/ms.patch", "pnpm-lock.yaml", "pnpm-workspace.yaml", "pnpmfile.cjs",
	}
	files := map[string]string{"README.md": "", "notes.txt": "", "requirements.md": "", "src/index.ts": ""}
	for _, input := range want {
		files[input] = ""
		if strings.HasSuffix(input, ".json") {
			files[input] = "{}"
		}
	}
	if got, err := recipe.Project(sourceOf(files), recipe.Development); err != nil || !reflect.DeepEqual(got.Inputs, want) {
		t.Errorf("Inputs = %q, %v; want %q", got.Inputs, err, want)
	}
}

func TestReadRefuses(t *testing.T) {
	for name, files := range map[string][]string{
		"no manifest":               {"server.py"},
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
		if file, isManifest := source["pyproject.toml"]; isManifest {
			file.Data = nil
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
		"go before node":     {files: map[string]string{"go.mod": "", "package.json": "{}"}, install: [][]string{{"npm", "install"}}},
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
		{manifest: `{}`, want: "npm"},
		{manifest: `{}`, lock: lock, want: "pnpm"},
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
