// Package recipe says how an app's source becomes a running app: what to install, how to build its page, and how to
// start it. The pod that holds the toolchains reads it from the source, so no caller sends commands.
package recipe

import (
	"bytes"
	"cmp"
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
	// Development prepares an app inside a live dev pod or local checkout.
	Development Profile = iota
	// Deployment prepares an app for an immutable production image.
	Deployment
)

type Language string

const (
	LanguagePython Language = "python"
	LanguageNode   Language = "node"
	LanguageGo     Language = "go"
)

type Recipe struct {
	Language     Language
	Toolchain    string
	NodeManager  string
	NodeLocked   bool
	Install      [][]string
	Dependencies []string
	Build        [][]string
	Serve        []string
	Page         []string
	Compile      [][]string
	PrunePaths   []string
	Start        []string
	Hook         []string
}

// Entries are the files that an app starts from without naming one.
var Entries = []string{
	"app.py", "src/app.py", "app.ts", "src/app.ts", "app.js", "src/app.js", "app.go",
	"server.py", "src/server.py", "server.ts", "src/server.ts", "server.js", "src/server.js", "server.go",
}

// Read returns the recipe of the app in source, with the start of entry or, if it is empty, of the one that source has among
// Entries. The entry's language picks the toolchain, whatever manifests are beside it.
func Read(source fs.FS, entry string, profile Profile) (Recipe, error) {
	files, err := list(source)
	if err != nil {
		return Recipe{}, err
	}
	if entry == "" {
		found := keep(Entries, func(n string) bool { return slices.Contains(files, n) })
		if len(found) != 1 {
			return Recipe{}, fmt.Errorf("keep exactly one server entry among %s, or name the entry in the app's path (found %s)", strings.Join(Entries, ", "), cmp.Or(strings.Join(found, " and "), "none"))
		}
		entry = found[0]
	} else if !slices.ContainsFunc(Entries, func(n string) bool { return path.Ext(n) == path.Ext(entry) }) {
		return Recipe{}, fmt.Errorf("%s cannot be an app's entry: name a .py, .ts, .js or .go file", entry)
	} else if info, err := fs.Stat(source, entry); err != nil || info.IsDir() {
		return Recipe{}, fmt.Errorf("the app's source has no %s, which .gitignore or .dockerignore can leave out", entry)
	}
	r, err := project(source, files, entry, profile, profile == Development)
	if err != nil {
		return Recipe{}, err
	}
	if len(r.Compile) == 0 {
		r.Start = append(r.Start, entry)
	}
	return r, nil
}

// Project returns the recipe of the project in source, which need not be an app, on a machine that has its toolchains.
// The project's manifests pick the toolchain. Start lacks the server entry to start.
func Project(source fs.FS, profile Profile) (Recipe, error) {
	files, err := list(source)
	if err != nil {
		return Recipe{}, err
	}
	return project(source, files, "", profile, false)
}

func list(source fs.FS) ([]string, error) {
	rootEntries, err := fs.ReadDir(source, ".")
	if err != nil {
		return nil, err
	}
	var files []string
	hasSrcDir := false
	for _, entry := range rootEntries {
		if entry.IsDir() {
			hasSrcDir = hasSrcDir || entry.Name() == "src"
			continue
		}
		files = append(files, entry.Name())
	}
	if !hasSrcDir {
		return files, nil
	}
	srcEntries, err := fs.ReadDir(source, "src")
	if err != nil {
		return nil, err
	}
	for _, entry := range srcEntries {
		if !entry.IsDir() {
			files = append(files, "src/"+entry.Name())
		}
	}
	return files, nil
}

// project reads the recipe of a project whose server starts from entry, or is not known.
func project(source fs.FS, files []string, entry string, profile Profile, devPod bool) (Recipe, error) {
	language := path.Ext(entry)
	hooks, err := hookartifact.Discover(source)
	if err != nil {
		return Recipe{}, err
	}
	hasNodeHook := slices.ContainsFunc(hooks, func(h protocol.Hook) bool { return h.Runtime == "node" })
	hasPythonHook := slices.ContainsFunc(hooks, func(h protocol.Hook) bool { return h.Runtime == "python" })

	var r Recipe
	python := keep([]string{"pyproject.toml", "requirements.txt", "poetry.lock", "pdm.lock", "uv.lock"}, func(n string) bool { return slices.Contains(files, n) })
	switch {
	case len(python) > 0 && (language == ".py" || language == ""):
		r, err = uv(source, files, python, devPod)
	case slices.Contains(files, "go.mod") && (language == ".go" || language == ""):
		const server = ".holon/server"
		r = Recipe{
			Language:  LanguageGo,
			Toolchain: protocol.ToolchainGo,
			Compile:   [][]string{{"go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", server, strings.TrimSuffix("./"+path.Dir(entry), "/.")}},
			Start:     []string{server},
		}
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
		if r.Language == "" {
			r.Language, r.Toolchain, r.Start = LanguageNode, protocol.ToolchainPyNode, page.Start
		} else if profile == Deployment && !hasNodeHook {
			page.PrunePaths = []string{"node_modules"}
		}
		r.NodeManager, r.NodeLocked = page.NodeManager, page.NodeLocked
		r.Install, r.Dependencies = append(r.Install, page.Install...), append(r.Dependencies, page.Dependencies...)
		r.Build, r.PrunePaths, r.Serve, r.Page = page.Build, page.PrunePaths, page.Serve, page.Page
	}
	if hasPythonHook {
		switch r.Language {
		case LanguageGo:
			return Recipe{}, errors.New("Go apps cannot run Python lifecycle hooks")
		case LanguageNode:
			if !slices.Contains(files, "pyproject.toml") || !slices.Contains(files, "uv.lock") {
				return Recipe{}, errors.New("Python lifecycle hooks require pyproject.toml and uv.lock")
			}
			py, err := uv(source, files, python, devPod)
			if err != nil {
				return Recipe{}, err
			}
			r.Install = append(r.Install, py.Install...)
			r.Dependencies = append(r.Dependencies, py.Dependencies...)
		}
	}
	if i := slices.IndexFunc(hooks, func(h protocol.Hook) bool { return h.Event == "pre-deploy" }); i >= 0 {
		r.Hook = hookartifact.Command(hooks[i])
	}
	return r, nil
}

func uv(source fs.FS, files, found []string, devPod bool) (Recipe, error) {
	if !slices.Contains(files, "uv.lock") {
		return Recipe{}, fmt.Errorf("found %s but no uv.lock: Python projects install with uv from a pyproject.toml and its uv.lock", strings.Join(found, ", "))
	}
	if _, err := fs.Stat(source, "pyproject.toml"); err != nil {
		return Recipe{}, err
	}
	sync := []string{"uv", "sync", "--locked", "--no-dev"}
	if devPod {
		sync = append(sync, "--no-install-workspace")
	}
	return Recipe{
		Language:     LanguagePython,
		Toolchain:    protocol.ToolchainPyNode,
		Install:      [][]string{sync},
		Dependencies: []string{".venv"},
		Start:        []string{".venv/bin/python", "-m", "holon.serve"},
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
		PackageManager string            `json:"packageManager"`
		Engines        map[string]string `json:"engines"`
		Scripts        map[string]string `json:"scripts"`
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
	var locked bool
	var install []string
	switch manager {
	case "pnpm":
		locked = slices.Contains(files, "pnpm-lock.yaml")
		if locked {
			install = []string{"pnpm", "install", "--frozen-lockfile"}
		} else {
			install = []string{"pnpm", "install"}
		}
	default:
		locked = slices.Contains(files, "package-lock.json") || slices.Contains(files, "npm-shrinkwrap.json")
		if profile == Deployment && locked {
			install = []string{"npm", "ci"}
		} else {
			install = []string{"npm", "install"}
		}
	}
	r := Recipe{
		NodeManager:  manager,
		NodeLocked:   locked,
		Install:      [][]string{install},
		Dependencies: []string{"node_modules"},
		Start:        []string{"node_modules/.bin/holon-serve"},
	}
	if manifest.Scripts["build"] != "" {
		r.Build = [][]string{{manager, "run", "build"}}
		configs := keep(files, func(n string) bool { return strings.HasPrefix(n, "vite.config.") })
		if profile == Development && slices.ContainsFunc(configs, func(n string) bool {
			config, _ := fs.ReadFile(source, n)
			return bytes.Contains(config, []byte("holon-ui/vite"))
		}) {
			r.Serve, r.Page = []string{"node_modules/.bin/holon-ui-dev"}, append([]string{"ui", "generated/holon-ui"}, configs...)
		}
	}
	if profile == Deployment && manager == "pnpm" {
		r.PrunePaths = []string{"node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"}
	}
	return r, nil
}

func keep(names []string, wanted func(string) bool) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !wanted(n) })
}
