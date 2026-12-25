// Package recipe says how an app's source becomes a running app: what to install, how to build its page, and how to
// start it. The pod that holds the toolchains reads it from the source, so no caller sends commands.
package recipe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/hookartifact"
)

// A Profile is what the app is prepared for.
type Profile int

const (
	// Development installs what the project declares, development dependencies included.
	Development Profile = iota
	// Deployment installs exactly what the lockfile names and leaves out what only a build needs.
	Deployment
)

type Recipe struct {
	// Inputs are the files whose bytes decide what Install produces.
	Inputs []string
	// Open reports that Install reads more of the project than Inputs name: it runs scripts of the project's own, or
	// installs packages from the project's folders. Only running it tells whether what it produced is current. For a
	// deployment it also reports that Install may run a script of a package the project depends on, or a build of the
	// project that may see what a caller adds beside it.
	Open    bool
	Install [][]string
	// Dependencies are the directories Install fills. They change less often than the rest of a project, so a
	// frozen image keeps them in a layer of their own.
	Dependencies []string
	// Build builds the app's page.
	Build [][]string
	// Compile builds the server of an app that starts from a binary. It runs on every reload and every build, after
	// Build, because a server may embed the page.
	Compile [][]string
	// Prune removes what a deployment does not run. It is the last thing done to a source directory before it is
	// frozen, so what it removes is still there for every step before.
	Prune [][]string
	// Start starts the app.
	Start []string
	// Hook is the app's pre-deploy hook, if it has one.
	Hook []string
}

// Generated are the directories that the CLI adds to a source overlay: its tooling with what it read from the app, the
// clients of a TypeScript server and of a page, and those of a Go server, or of a Python server in holon/apps. What they
// hold is no part of the project, and none of it is one of a recipe's Inputs.
var Generated = []string{".holon", "generated/holon-sh", "generated/holon-ui", "holon"}

var entries = []string{"server.py", "src/server.py", "server.ts", "src/server.ts", "server.js", "src/server.js", "server.go"}

// Read returns the recipe of the app in source: its project's, after the step that selects the project's Node, and with
// the start of its one server entry. The entry's language picks the toolchain, whatever manifests are beside it.
func Read(source fs.FS, profile Profile) (Recipe, error) {
	files, err := list(source)
	if err != nil {
		return Recipe{}, err
	}
	found := keep(entries, func(n string) bool { return slices.Contains(files, n) })
	language := ""
	if len(found) == 1 {
		language = path.Ext(found[0])
	}
	r, err := project(source, files, language, profile)
	if err != nil {
		return Recipe{}, err
	}
	if len(found) != 1 {
		return Recipe{}, fmt.Errorf("keep exactly one server entry among %s (found %d)", strings.Join(entries, ", "), len(found))
	}
	if len(r.Compile) == 0 {
		r.Start = append(r.Start, found[0])
	}
	// fnm selects the Node the project names before anything runs on it.
	r.Install = append([][]string{{"fnm", "use", "--install-if-missing"}}, r.Install...)
	r.Inputs = append(keep(files, func(n string) bool { return slices.Contains([]string{".nvmrc", ".node-version"}, n) }), r.Inputs...)
	return r, nil
}

// Project returns the recipe of the project in source, which need not be an app, on a machine that has its toolchains.
// The project's manifests pick the toolchain. Start lacks the server entry to start.
func Project(source fs.FS, profile Profile) (Recipe, error) {
	files, err := list(source)
	if err != nil {
		return Recipe{}, err
	}
	return project(source, files, "", profile)
}

func list(source fs.FS) (files []string, err error) {
	err = fs.WalkDir(source, ".", func(name string, entry fs.DirEntry, err error) error {
		// .holon holds tooling of the caller's, which is not the project's.
		if err == nil && name == ".holon" {
			return fs.SkipDir
		}
		if err == nil && !entry.IsDir() {
			files = append(files, name)
		}
		return err
	})
	return files, err
}

// project reads the recipe of a project whose server is written in language, a file extension, or is not known.
func project(source fs.FS, files []string, language string, profile Profile) (Recipe, error) {
	hooks, err := hookartifact.Discover(source)
	if err != nil {
		return Recipe{}, err
	}
	var r Recipe
	python := keep([]string{"pyproject.toml", "requirements.txt", "poetry.lock", "pdm.lock", "uv.lock"}, func(n string) bool { return slices.Contains(files, n) })
	switch {
	case len(python) > 0 && (language == ".py" || language == ""):
		r, err = uv(source, files, python, profile)
	case slices.Contains(files, "go.mod") && (language == ".go" || language == ""):
		// The build fetches the modules it needs, so there is nothing to install.
		const server = ".holon/server"
		r = Recipe{Compile: [][]string{{"go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", server, "."}}, Start: []string{server}}
	case language == ".py", language == ".go", !slices.Contains(files, "package.json"):
		return Recipe{}, errors.New("found neither go.mod, package.json nor pyproject.toml")
	}
	if err != nil {
		return Recipe{}, err
	}
	if slices.Contains(files, "package.json") {
		page, err := node(source, files, profile)
		if err != nil {
			return Recipe{}, err
		}
		if r.Start == nil {
			r.Start = page.Start
		} else if profile == Deployment && !slices.ContainsFunc(hooks, func(h protocol.Hook) bool { return h.Runtime == "node" }) {
			page.Prune = append(page.Prune, []string{"rm", "-rf", "node_modules"})
		}
		r.Inputs, r.Open, r.Install = append(r.Inputs, page.Inputs...), r.Open || page.Open, append(r.Install, page.Install...)
		r.Dependencies, r.Build, r.Prune = append(r.Dependencies, page.Dependencies...), page.Build, page.Prune
	}
	if i := slices.IndexFunc(hooks, func(h protocol.Hook) bool { return h.Event == "pre-deploy" }); i >= 0 {
		r.Hook = hookartifact.Command(hooks[i])
	}
	return r, nil
}

func uv(source fs.FS, files, found []string, profile Profile) (Recipe, error) {
	if !slices.Contains(files, "uv.lock") {
		return Recipe{}, fmt.Errorf("found %s but no uv.lock: Python projects install with uv from a pyproject.toml and its uv.lock", strings.Join(found, ", "))
	}
	sync := []string{"uv", "sync"}
	if profile == Deployment {
		sync = append(sync, "--locked", "--no-dev")
	}
	// uv installs what [its sources] name from the project's folders, and builds the project with its own backend.
	//
	// [its sources]: https://docs.astral.sh/uv/concepts/projects/dependencies/#dependency-sources
	manifest, err := fs.ReadFile(source, "pyproject.toml")
	if err != nil {
		return Recipe{}, err
	}
	return Recipe{
		Inputs: keep(files, func(n string) bool {
			return slices.Contains([]string{"pyproject.toml", "setup.py", "setup.cfg"}, path.Base(n)) || path.Ext(n) == ".txt" && strings.HasPrefix(path.Base(n), "requirements") ||
				slices.Contains([]string{"uv.lock", "uv.toml", ".python-version"}, n)
		}),
		Open: bytes.Contains(manifest, []byte("tool.uv.sources")) || bytes.Contains(manifest, []byte("tool.uv.workspace")) ||
			profile == Deployment && uvBuildLooksAround(string(manifest), files),
		Install: [][]string{sync}, Dependencies: []string{".venv"}, Start: []string{".venv/bin/python", "-m", "holon.serve"},
	}, nil
}

var (
	uvPackage    = regexp.MustCompile(`\bpackage["']?\s*=\s*true\b`)
	uvNoPackage  = regexp.MustCompile(`(?m)^\[tool\.uv\][^\[]*^package\s*=\s*false\b`)
	uvMentioned  = regexp.MustCompile(`\buv\b`)
	setuptools   = regexp.MustCompile(`(?m)^\[build-system\]\s*^requires\s*=\s*\["setuptools([<>=!~ ][^"@]*)?"\]\s*^build-backend\s*=\s*"setuptools\.build_meta"\s*(^\[|\z)`)
	listPackages = regexp.MustCompile(`(?m)^\[tool\.setuptools\]\s*^packages\s*=\s*\[([^\[\]#\\]*)\]\s*(^\[|\z)`)
)

// uvBuildLooksAround reports whether uv [builds the project] in a way that may depend on which folders are beside it. The
// one build known not to is that of setuptools alone, with a list of [packages] that names none of Generated and no other
// setting, as in a new app. Anything written in another way counts as looking around.
//
// [builds the project]: https://docs.astral.sh/uv/concepts/projects/config/#build-systems
// [packages]: https://setuptools.pypa.io/en/latest/userguide/package_discovery.html
func uvBuildLooksAround(manifest string, files []string) bool {
	switch {
	case !strings.Contains(manifest, "build-system"):
		return uvPackage.MatchString(manifest)
	case strings.Contains(manifest, `"""`), strings.Contains(manifest, "'''"): // may quote what the patterns look for
		return true
	case uvNoPackage.MatchString(manifest):
		return false
	}
	listed := listPackages.FindStringSubmatch(manifest)
	if listed == nil {
		return true
	}
	names := strings.FieldsFunc(strings.ReplaceAll(listed[1], "/", "."), func(r rune) bool { return strings.ContainsRune("\"', \t\r\n", r) })
	generated := slices.ContainsFunc(Generated, func(dir string) bool {
		dir = strings.ReplaceAll(dir, "/", ".")
		return slices.ContainsFunc(names, func(name string) bool { return name == dir || strings.HasPrefix(name, dir+".") })
	})
	configured := slices.ContainsFunc([]string{"setup.py", "setup.cfg", "MANIFEST.in", "uv.toml"}, func(n string) bool { return slices.Contains(files, n) })
	// The two tables name setuptools three times. Once more is another setting or a plugin.
	return generated || configured || uvMentioned.MatchString(manifest) || strings.Count(manifest, "setuptools") != 3 || !setuptools.MatchString(manifest)
}

// packages are the packages that a package.json, or its copy in a lockfile, asks for.
type packages struct {
	Dependencies, DevDependencies, OptionalDependencies, PeerDependencies map[string]string
}

func node(source fs.FS, files []string, profile Profile) (Recipe, error) {
	if other := keep([]string{"bun.lock", "bun.lockb", ".bun-version", "yarn.lock"}, func(n string) bool { return slices.Contains(files, n) }); len(other) > 0 {
		return Recipe{}, fmt.Errorf("found %s: Node.js projects install with npm or pnpm", other[0])
	}
	data, err := fs.ReadFile(source, "package.json")
	if err != nil {
		return Recipe{}, err
	}
	var manifest struct {
		packages
		PackageManager string            `json:"packageManager"`
		Engines        map[string]string `json:"engines"`
		Scripts        map[string]string `json:"scripts"`
		Workspaces     json.RawMessage   `json:"workspaces"`
		PNPM           json.RawMessage   `json:"pnpm"`
		DevEngines     struct {
			PackageManager json.RawMessage `json:"packageManager"`
		} `json:"devEngines"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return Recipe{}, fmt.Errorf("package.json: %w", err)
	}
	var declared []string
	if raw := bytes.TrimSpace(manifest.DevEngines.PackageManager); len(raw) > 0 {
		if raw[0] == '{' {
			raw = slices.Concat([]byte("["), raw, []byte("]"))
		}
		var many []struct{ Name string }
		if err := json.Unmarshal(raw, &many); err != nil {
			return Recipe{}, fmt.Errorf("package.json: %w", err)
		}
		for _, d := range many {
			declared = append(declared, d.Name)
		}
	}
	if manifest.PackageManager != "" {
		name, _, _ := strings.Cut(manifest.PackageManager, "@")
		declared = append(declared, name)
	}
	for _, name := range []string{"npm", "pnpm", "yarn", "bun"} {
		if _, ok := manifest.Engines[name]; ok {
			declared = append(declared, name)
		}
	}
	slices.Sort(declared)
	if declared = slices.Compact(declared); len(declared) > 1 {
		return Recipe{}, fmt.Errorf("package.json declares the package managers %s", strings.Join(declared, " and "))
	}
	manager := "npm"
	if slices.Contains(files, "pnpm-lock.yaml") || slices.Contains(files, "pnpm-workspace.yaml") {
		manager = "pnpm"
	}
	if len(declared) == 1 {
		manager = declared[0]
	}
	if manager != "npm" && manager != "pnpm" {
		return Recipe{}, fmt.Errorf("package.json declares the package manager %s: Node.js projects install with npm or pnpm", manager)
	}
	r := Recipe{
		Inputs: keep(files, func(n string) bool {
			return strings.HasPrefix(n, "patches/") ||
				slices.Contains([]string{"package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "binding.gyp", ".npmrc", ".pnpmfile.cjs", "pnpmfile.cjs"}, path.Base(n))
		}),
		Install: [][]string{{manager, "install"}}, Dependencies: []string{"node_modules"}, Start: []string{"node_modules/.bin/holon-serve"},
	}
	if manifest.Scripts["build"] != "" {
		r.Build = [][]string{{manager, "run", "build"}}
	}
	// npm and pnpm run [these scripts] of the project on an install, compile its binding.gyp if it has one, and install
	// a [local path] as it is then.
	//
	// [these scripts]: https://docs.npmjs.com/cli/v11/using-npm/scripts#npm-install
	// [local path]: https://docs.npmjs.com/cli/v11/configuring-npm/package-json#local-paths
	local := func(versions map[string]string) bool {
		for _, version := range versions {
			if slices.ContainsFunc([]string{"file:", "link:", "workspace:", "portal:", ".", "/", "~"}, func(prefix string) bool { return strings.HasPrefix(version, prefix) }) {
				return true
			}
		}
		return false
	}
	scripts := []string{
		"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare",
		"predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall",
	}
	r.Open = len(manifest.Workspaces) != 0 || slices.Contains(files, "pnpm-workspace.yaml") || slices.Contains(files, "binding.gyp") ||
		local(manifest.Dependencies) || local(manifest.DevDependencies) || local(manifest.OptionalDependencies) ||
		slices.ContainsFunc(scripts, func(script string) bool { return manifest.Scripts[script] != "" })
	if profile == Development {
		return r, nil
	}
	if manager == "npm" {
		// npm reads the shrinkwrap if a project has both.
		lock, err := fs.ReadFile(source, "npm-shrinkwrap.json")
		if err != nil {
			lock, _ = fs.ReadFile(source, "package-lock.json")
		}
		r.Open = r.Open || npmRunsScripts(lock, manifest.packages)
		return r, nil
	}
	// pnpm stamps these two with the time of the install, and a frozen image is the same for the same source.
	r.Prune = [][]string{{"rm", "-f", "node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"}}
	locked := slices.Contains(files, "pnpm-lock.yaml")
	if locked {
		r.Install = [][]string{{"pnpm", "install", "--frozen-lockfile"}}
	}
	// Since version 10, pnpm runs a dependency's script only if [a setting] allows it. package.json and .npmrc hold
	// settings, and pnpm runs as the version that packageManager names.
	//
	// [a setting]: https://pnpm.io/10.x/settings#build-settings
	_, version, pinned := strings.Cut(manifest.PackageManager, "@")
	major, _, _ := strings.Cut(version, ".")
	number, _ := strconv.Atoi(major)
	r.Open = r.Open || !locked || len(manifest.PNPM) != 0 || pinned && number < 10 ||
		slices.ContainsFunc([]string{".npmrc", ".pnpmfile.cjs"}, func(n string) bool { return slices.Contains(files, n) })
	return r, nil
}

// npmRunsScripts reports whether npm may run a script of a package it installs from lock for a project that wants these
// packages. No lockfile, or one that names other packages than the project wants, does not say what npm installs.
func npmRunsScripts(lock []byte, wants packages) bool {
	var locked struct {
		Packages map[string]struct {
			packages
			HasInstallScript bool
			Resolved         string
			OS               []string
		}
	}
	if err := json.Unmarshal(lock, &locked); err != nil {
		return true
	}
	has := locked.Packages[""]
	if !maps.Equal(has.Dependencies, wants.Dependencies) || !maps.Equal(has.DevDependencies, wants.DevDependencies) ||
		!maps.Equal(has.OptionalDependencies, wants.OptionalDependencies) || !maps.Equal(has.PeerDependencies, wants.PeerDependencies) {
		return true
	}
	for _, p := range locked.Packages {
		// npm prepares a package from Git with the package's own scripts, which the lockfile does not mark. It leaves out
		// a package for other systems, as fsevents is on Linux. One for other processors counts as installed.
		installs := len(p.OS) == 0 || slices.ContainsFunc(p.OS, func(os string) bool { return os == runtime.GOOS || os == "any" || strings.HasPrefix(os, "!") })
		if installs && (p.HasInstallScript || strings.HasPrefix(p.Resolved, "git")) {
			return true
		}
	}
	return false
}

func keep(names []string, wanted func(string) bool) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !wanted(n) })
}
