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
	// Deployment holds uv and pnpm to the project's lockfile, which npm may still go beyond, and has Prune remove what only
	// a build needs.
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
	// Serve serves the app's page from its development server while the app is developed, in place of Build. The
	// command is there only once Install has run, and only if the holon-ui that the project installs has one.
	Serve []string
	// Page are the files and directories that only the page is made from. An app runs on through a change to them.
	Page []string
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
// clients of a TypeScript server and of a page, and those of a Go server in holon or of a Python server in holon_apps.
// What they hold is no part of the project, and none of it is one of a recipe's Inputs.
var Generated = []string{".holon", "generated/holon-sh", "generated/holon-ui", "holon", "holon_apps"}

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
		switch {
		case err != nil:
			return err
		case slices.Contains(Generated, name):
			if entry.IsDir() {
				return fs.SkipDir
			}
		case !entry.IsDir():
			files = append(files, name)
		}
		return nil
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
		r.Serve, r.Page = page.Serve, page.Page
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
	manifest, err := fs.ReadFile(source, "pyproject.toml")
	if err != nil {
		return Recipe{}, err
	}
	return Recipe{
		Inputs: keep(files, func(n string) bool {
			return slices.Contains([]string{"pyproject.toml", "setup.py", "setup.cfg"}, path.Base(n)) || path.Ext(n) == ".txt" && strings.HasPrefix(path.Base(n), "requirements") ||
				slices.Contains([]string{"uv.lock", "uv.toml", ".python-version"}, n)
		}),
		Open:    uvLocal.Match(stripTOMLComments(manifest)),
		Install: [][]string{sync}, Dependencies: []string{".venv"}, Start: []string{".venv/bin/python", "-m", "holon.serve"},
	}, nil
}

// uvLocal finds what may install a package from the project's folders: a key for [uv's sources or workspace], in each of
// the ways that TOML can write one, or a dependency on a file.
//
// [uv's sources or workspace]: https://docs.astral.sh/uv/concepts/projects/dependencies/#dependency-sources
var uvLocal = regexp.MustCompile(`(?s)uv\b.*\b(sources|workspace)["']?\s*[\].=]|(?i)@\s*file:`)

// stripTOMLComments removes unquoted # comments from TOML 1.0 input (including single-line and multiline basic/literal
// strings) so commented-out [tool.uv.sources] stanzas do not mark a project as Open.
func stripTOMLComments(src []byte) []byte {
	out := make([]byte, 0, len(src))
	const (
		stateNormal = iota
		stateBasic
		stateLiteral
		stateMLBasic
		stateMLLiteral
		stateComment
	)
	state := stateNormal
	for i := 0; i < len(src); i++ {
		c := src[i]
		switch state {
		case stateComment:
			if c == '\n' {
				state = stateNormal
				out = append(out, c)
			}
		case stateBasic:
			out = append(out, c)
			if c == '\\' && i+1 < len(src) {
				i++
				out = append(out, src[i])
			} else if c == '"' || c == '\n' {
				state = stateNormal
			}
		case stateLiteral:
			out = append(out, c)
			if c == '\'' || c == '\n' {
				state = stateNormal
			}
		case stateMLBasic:
			if c == '\\' && i+1 < len(src) {
				out = append(out, c, src[i+1])
				i++
				continue
			}
			if c == '"' && i+2 < len(src) && src[i+1] == '"' && src[i+2] == '"' {
				// Consume any 1-2 extra quotes belonging to the string content before the closing """.
				j := i + 3
				for j < len(src) && j < i+5 && src[j] == '"' {
					j++
				}
				out = append(out, src[i:j]...)
				i = j - 1
				state = stateNormal
				continue
			}
			out = append(out, c)
		case stateMLLiteral:
			if c == '\'' && i+2 < len(src) && src[i+1] == '\'' && src[i+2] == '\'' {
				j := i + 3
				for j < len(src) && j < i+5 && src[j] == '\'' {
					j++
				}
				out = append(out, src[i:j]...)
				i = j - 1
				state = stateNormal
				continue
			}
			out = append(out, c)
		case stateNormal:
			switch c {
			case '#':
				state = stateComment
			case '"':
				if i+2 < len(src) && src[i+1] == '"' && src[i+2] == '"' {
					out = append(out, '"', '"', '"')
					i += 2
					state = stateMLBasic
				} else {
					out = append(out, c)
					state = stateBasic
				}
			case '\'':
				if i+2 < len(src) && src[i+1] == '\'' && src[i+2] == '\'' {
					out = append(out, '\'', '\'', '\'')
					i += 2
					state = stateMLLiteral
				} else {
					out = append(out, c)
					state = stateLiteral
				}
			default:
				out = append(out, c)
			}
		}
	}
	return out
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
		Dependencies, DevDependencies, OptionalDependencies, PeerDependencies, Overrides, Resolutions any
		PNPM                                                                                          json.RawMessage `json:"pnpm"`

		PackageManager string            `json:"packageManager"`
		Engines        map[string]string `json:"engines"`
		Scripts        map[string]string `json:"scripts"`
		Workspaces     json.RawMessage   `json:"workspaces"`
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
	var extraInputs []string
	var pnpmRest any
	pnpmOpen := false
	if raw := bytes.TrimSpace(manifest.PNPM); len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		var structured struct {
			PatchedDependencies       map[string]string `json:"patchedDependencies"`
			OnlyBuiltDependenciesFile string            `json:"onlyBuiltDependenciesFile"`
		}
		_ = json.Unmarshal(raw, &structured)
		for _, p := range structured.PatchedDependencies {
			cleaned := path.Clean(strings.TrimPrefix(p, "./"))
			extraInputs = append(extraInputs, cleaned)
			if !strings.HasPrefix(cleaned, "patches/") {
				pnpmOpen = true
			}
		}
		if structured.OnlyBuiltDependenciesFile != "" {
			cleaned := path.Clean(strings.TrimPrefix(structured.OnlyBuiltDependenciesFile, "./"))
			extraInputs = append(extraInputs, cleaned)
			pnpmOpen = true
		}
		var rawMap map[string]any
		if json.Unmarshal(raw, &rawMap) == nil {
			delete(rawMap, "patchedDependencies")
			delete(rawMap, "onlyBuiltDependenciesFile")
			pnpmRest = rawMap
		} else {
			pnpmOpen = true
		}
	}
	r := Recipe{
		Inputs: keep(files, func(n string) bool {
			return strings.HasPrefix(n, "patches/") ||
				slices.Contains(extraInputs, n) ||
				slices.Contains([]string{"package.json", "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "pnpm-workspace.yaml", "binding.gyp", ".npmrc", ".pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.cjs"}, path.Base(n))
		}),
		Install:      [][]string{{manager, "install"}},
		Dependencies: []string{"node_modules"},
		Start:        []string{"node_modules/.bin/holon-serve"},
	}
	if manifest.Scripts["build"] != "" {
		r.Build = [][]string{{manager, "run", "build"}}
		// holon-ui's Vite plugin builds the page from ui, with the client the CLI generates for it.
		configs := keep(files, func(n string) bool { return strings.HasPrefix(n, "vite.config.") })
		if profile == Development && slices.ContainsFunc(configs, func(n string) bool {
			config, _ := fs.ReadFile(source, n)
			return bytes.Contains(config, []byte("holon-ui/vite"))
		}) {
			r.Serve, r.Page = []string{"node_modules/.bin/holon-ui-dev"}, append([]string{"ui", "generated/holon-ui"}, configs...)
		}
	}
	// npm and pnpm run [these scripts] of the project on an install and compile its binding.gyp if it has one, and pnpm runs
	// its .pnpmfile.
	//
	// [these scripts]: https://docs.npmjs.com/cli/v11/using-npm/scripts#npm-install
	scripts := []string{
		"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare",
		"predependencies", "dependencies", "postdependencies", "pnpm:devPreinstall",
	}
	r.Open = hasWorkspaces(manifest.Workspaces) ||
		pnpmOpen ||
		slices.ContainsFunc([]string{"pnpm-workspace.yaml", "binding.gyp", ".pnpmfile.cjs", ".pnpmfile.mjs"}, func(n string) bool { return slices.Contains(files, n) }) ||
		slices.ContainsFunc(scripts, func(script string) bool { return manifest.Scripts[script] != "" }) ||
		slices.ContainsFunc([]any{
			manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies, manifest.PeerDependencies,
			manifest.Overrides, manifest.Resolutions, pnpmRest,
		}, local)
	if profile == Deployment && manager == "pnpm" {
		// pnpm stamps these two with the time of the install, and a frozen image is the same for the same source.
		r.Prune = [][]string{{"rm", "-f", "node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json"}}
		if slices.Contains(files, "pnpm-lock.yaml") {
			r.Install = [][]string{{"pnpm", "install", "--frozen-lockfile"}}
		}
	}
	return r, nil
}

func hasWorkspaces(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return false
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return len(list) > 0
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return len(obj.Packages) > 0
	}
	return true
}

var (
	localURL = regexp.MustCompile(`(?i)^(git\+file|file|link|workspace|portal|[a-z]):`)
	anyURL   = regexp.MustCompile(`(?i)^(git\+)?[a-z]+:`)
	archive  = regexp.MustCompile(`(?i)\.(tgz|tar|tar\.gz|tar\.bz2|tbz2?)$`)
	// notPath is a range, a tag or an override's $name, user/repo on GitHub, or an override's $@scope/name.
	notPath = regexp.MustCompile(`^(([^./][^/]*)?|[^\s./@:~][^\s/@:]*/[^\s/@:#]+(#.*)?|\$@[^/]+/[^/]+)$`)
)

// local reports whether one of versions, a value of package.json, may be [a local path].
//
// [a local path]: https://docs.npmjs.com/cli/v11/configuring-npm/package-json#local-paths
func local(versions any) bool {
	switch v := versions.(type) {
	case string:
		if len(v) >= 4 && strings.EqualFold(v[:4], "npm:") {
			rest := v[4:]
			search, offset := rest, 0
			if strings.HasPrefix(search, "@") {
				search, offset = search[1:], 1
			}
			if i := strings.IndexByte(search, '@'); i > 0 {
				return local(rest[offset+i+1:])
			}
			return false
		}
		return localURL.MatchString(v) || !anyURL.MatchString(v) && (archive.MatchString(v) || !notPath.MatchString(v))
	case map[string]any:
		return slices.ContainsFunc(slices.Collect(maps.Values(v)), local)
	}
	return false
}

func keep(names []string, wanted func(string) bool) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !wanted(n) })
}
