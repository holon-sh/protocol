// Package recipe says how an app's source becomes a running app: what to install, how to build its page, and how to
// start it. The pod that holds the toolchains reads it from the source, so no caller sends commands.
package recipe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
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
	// installs packages from the project's folders. Only running it tells whether what it produced is current.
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
		Open:    bytes.Contains(manifest, []byte("tool.uv.sources")) || bytes.Contains(manifest, []byte("tool.uv.workspace")),
		Install: [][]string{sync}, Dependencies: []string{".venv"}, Start: []string{".venv/bin/python", "-m", "holon.serve"},
	}, nil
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
		PackageManager                                      string            `json:"packageManager"`
		Engines                                             map[string]string `json:"engines"`
		Scripts                                             map[string]string `json:"scripts"`
		Workspaces                                          json.RawMessage   `json:"workspaces"`
		Dependencies, DevDependencies, OptionalDependencies map[string]string
		DevEngines                                          struct {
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
	// npm and pnpm run [these scripts] of the project on every install, and install a [local path] as it is then.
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
	r.Open = len(manifest.Workspaces) != 0 || slices.Contains(files, "pnpm-workspace.yaml") ||
		local(manifest.Dependencies) || local(manifest.DevDependencies) || local(manifest.OptionalDependencies) ||
		slices.ContainsFunc([]string{"preinstall", "install", "postinstall", "prepare"}, func(script string) bool { return manifest.Scripts[script] != "" })
	if profile == Deployment && manager == "pnpm" {
		// pnpm stamps these two with the time of the install, and a frozen image is the same for the same source.
		r.Prune = [][]string{{"rm", "-f", "node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"}}
		if slices.Contains(files, "pnpm-lock.yaml") {
			r.Install = [][]string{{"pnpm", "install", "--frozen-lockfile"}}
		}
	}
	return r, nil
}

func keep(names []string, wanted func(string) bool) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !wanted(n) })
}
