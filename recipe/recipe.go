// Package recipe says how an app's source becomes a running app: what to install, how to build its page, and how to
// start it. Planning is purely declarative over TreeManifest.Files so builds and dev reloads are deterministic.
package recipe

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/bases"
	"github.com/holon-sh/protocol/hookartifact"
	"github.com/holon-sh/protocol/runtimecontract"
)

// A Profile is what the app is prepared for.
type Profile int

const (
	// Development prepares an app inside a live dev pod.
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

type Plan struct {
	Language      Language
	Entry         string
	Toolchain     string
	RuntimeBases  []string
	PythonVersion string
	NodeManager   string
	NodeLocked    bool

	PythonDepKey  string
	PythonInstall []string
	PythonPaths   []string

	NodeDepKey  string
	NodeInstall []string
	NodeMembers []string

	Build         [][]string
	Serve         []string
	PageInputs    []string
	Compile       [][]string
	PrunePaths    []string
	Start         []string
	Hooks         []protocol.Hook
	PreDeployHook []string
}

type Recipe struct {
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

var entries = []string{"server.py", "src/server.py", "server.ts", "src/server.ts", "server.js", "src/server.js", "server.go"}

func PlanTree(tree runtimecontract.TreeManifest, openBlob func(digest string) (io.ReadCloser, error), profile Profile) (Plan, error) {
	return planTree(tree, openBlob, profile, true)
}

func PlanFS(source fs.FS, profile Profile) (Plan, error) {
	tree, openBlob, err := treeFromFS(source)
	if err != nil {
		return Plan{}, err
	}
	return PlanTree(tree, openBlob, profile)
}

func Read(source fs.FS, profile Profile) (Recipe, error) {
	plan, err := PlanFS(source, profile)
	if err != nil {
		return Recipe{}, err
	}
	return recipeFromPlan(plan, false), nil
}

// Project returns the recipe of the project in source, which need not be an app, on a local developer machine.
func Project(source fs.FS, profile Profile) (Recipe, error) {
	tree, openBlob, err := treeFromFS(source)
	if err != nil {
		return Recipe{}, err
	}
	plan, err := planTree(tree, openBlob, profile, false)
	if err != nil {
		return Recipe{}, err
	}
	return recipeFromPlan(plan, true), nil
}

func recipeFromPlan(plan Plan, localMachine bool) Recipe {
	var r Recipe
	if len(plan.PythonInstall) > 0 {
		if localMachine {
			r.Install = append(r.Install, []string{"uv", "sync", "--locked", "--no-dev"})
		} else {
			r.Install = append(r.Install, slices.Clone(plan.PythonInstall))
		}
		r.Dependencies = append(r.Dependencies, ".venv")
	}
	if len(plan.NodeInstall) > 0 {
		r.Install = append(r.Install, slices.Clone(plan.NodeInstall))
		r.Dependencies = append(r.Dependencies, "node_modules")
	}
	r.Build = plan.Build
	r.Serve = plan.Serve
	r.Page = plan.PageInputs
	r.Compile = plan.Compile
	r.PrunePaths = plan.PrunePaths
	r.Start = plan.Start
	r.Hook = plan.PreDeployHook
	return r
}

func planTree(tree runtimecontract.TreeManifest, openBlob func(digest string) (io.ReadCloser, error), profile Profile, requireEntry bool) (Plan, error) {
	if err := tree.Validate(); err != nil {
		return Plan{}, err
	}
	userFS := tree.UserFS(openBlob)

	var foundEntries []string
	for _, candidate := range entries {
		if e, ok := tree.Files[candidate]; ok && e.Kind != runtimecontract.KindDir {
			foundEntries = append(foundEntries, candidate)
		}
	}
	if requireEntry && len(foundEntries) != 1 {
		return Plan{}, fmt.Errorf("keep exactly one server entry among %s (found %d)", strings.Join(entries, ", "), len(foundEntries))
	}

	var entry string
	var entryExt string
	if requireEntry {
		entry = foundEntries[0]
		entryExt = path.Ext(entry)
	}

	hooks, err := hookartifact.Discover(userFS)
	if err != nil {
		return Plan{}, err
	}
	hasNodeHook := slices.ContainsFunc(hooks, func(h protocol.Hook) bool { return h.Runtime == "node" })
	hasPythonHook := slices.ContainsFunc(hooks, func(h protocol.Hook) bool { return h.Runtime == "python" })

	allDirs := collectTreeDirs(tree.Files)
	hasFile := func(name string) bool {
		e, ok := tree.Files[name]
		return ok && e.Kind != runtimecontract.KindDir
	}

	pythonFiles := keep([]string{"pyproject.toml", "requirements.txt", "poetry.lock", "pdm.lock", "uv.lock"}, hasFile)

	var plan Plan
	plan.Entry = entry
	plan.Hooks = hooks
	if i := slices.IndexFunc(hooks, func(h protocol.Hook) bool { return h.Event == "pre-deploy" }); i >= 0 {
		plan.PreDeployHook = hookartifact.Command(hooks[i])
	}

	switch {
	case len(pythonFiles) > 0 && (entryExt == ".py" || entryExt == ""):
		if err := planPython(&plan, tree, userFS, allDirs, pythonFiles, profile); err != nil {
			return Plan{}, err
		}
	case hasFile("go.mod") && (entryExt == ".go" || entryExt == ""):
		const server = ".holon/server"
		plan.Language = LanguageGo
		plan.Toolchain = bases.ToolchainGo
		plan.Compile = [][]string{{"go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", server, "."}}
		plan.Start = []string{server}
	case entryExt == ".py", entryExt == ".go", !hasFile("package.json"):
		return Plan{}, errors.New("found neither go.mod, package.json nor pyproject.toml")
	}

	if hasFile("package.json") {
		if err := planNode(&plan, tree, userFS, allDirs, profile, hasNodeHook); err != nil {
			return Plan{}, err
		}
	}

	if hasPythonHook {
		switch plan.Language {
		case LanguageGo:
			return Plan{}, errors.New("Go apps cannot run Python lifecycle hooks")
		case LanguageNode:
			if err := planPythonHook(&plan, tree, userFS, allDirs, profile); err != nil {
				return Plan{}, err
			}
		}
	}

	if requireEntry && len(plan.Compile) == 0 {
		plan.Start = append(plan.Start, entry)
	}

	plan.RuntimeBases = selectRuntimeBases(plan.Language, plan.PythonVersion, hasNodeHook, hasPythonHook)
	return plan, nil
}

func selectRuntimeBases(lang Language, pyVer string, hasNodeHook, hasPythonHook bool) []string {
	var out []string
	add := func(b string) {
		if !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	switch lang {
	case LanguagePython:
		add(pythonRuntimeBase(pyVer))
		if hasNodeHook {
			add(bases.RuntimeNode24)
		}
	case LanguageNode:
		add(bases.RuntimeNode24)
		if hasPythonHook {
			add(pythonRuntimeBase(pyVer))
		}
	case LanguageGo:
		if hasNodeHook {
			add(bases.RuntimeNode24)
		} else {
			add(bases.RuntimeGo)
		}
	}
	return out
}

func planPython(plan *Plan, tree runtimecontract.TreeManifest, userFS fs.FS, allDirs, found []string, profile Profile) error {
	if e, ok := tree.Files["uv.lock"]; !ok || e.Kind == runtimecontract.KindDir {
		return fmt.Errorf("found %s but no uv.lock: Python projects install with uv from a pyproject.toml and its uv.lock", strings.Join(found, ", "))
	}
	if err := populatePythonEnv(plan, tree, userFS, allDirs, profile); err != nil {
		return err
	}
	plan.Language = LanguagePython
	plan.Toolchain = bases.ToolchainPyNode
	plan.Start = []string{".venv/bin/python", "-m", "holon.serve"}
	return nil
}

func planPythonHook(plan *Plan, tree runtimecontract.TreeManifest, userFS fs.FS, allDirs []string, profile Profile) error {
	hasFile := func(name string) bool {
		e, ok := tree.Files[name]
		return ok && e.Kind != runtimecontract.KindDir
	}
	if !hasFile("pyproject.toml") || !hasFile("uv.lock") {
		return errors.New("Python lifecycle hooks require pyproject.toml and uv.lock")
	}
	return populatePythonEnv(plan, tree, userFS, allDirs, profile)
}

func populatePythonEnv(plan *Plan, tree runtimecontract.TreeManifest, userFS fs.FS, allDirs []string, profile Profile) error {
	pyprojectBytes, err := fs.ReadFile(userFS, "pyproject.toml")
	if err != nil {
		return err
	}
	meta, err := parsePyproject(pyprojectBytes)
	if err != nil {
		return fmt.Errorf("pyproject.toml: %w", err)
	}
	var pyVersionFile string
	if e, ok := tree.Files[".python-version"]; ok && e.Kind != runtimecontract.KindDir {
		data, err := fs.ReadFile(userFS, ".python-version")
		if err != nil {
			return err
		}
		pyVersionFile = string(data)
	}
	pyVer, err := SelectPythonVersion(pyVersionFile, meta.RequiresPython)
	if err != nil {
		return err
	}

	wsIncludes, _ := splitWorkspaceGlobs(meta.WorkspaceMembers)
	wsExcludes, _ := splitWorkspaceGlobs(meta.WorkspaceExclude)
	matchedDirs := matchWorkspaceDirs(allDirs, wsIncludes, wsExcludes)

	var memberManifestDirs []string
	sourcePaths := slices.Clone(meta.SourcePaths)
	for _, dir := range matchedDirs {
		mp := dir + "/pyproject.toml"
		if e, ok := tree.Files[mp]; ok && e.Kind != runtimecontract.KindDir {
			memberManifestDirs = append(memberManifestDirs, dir)
			data, err := fs.ReadFile(userFS, mp)
			if err != nil {
				return err
			}
			if sub, err := parsePyproject(data); err == nil {
				for _, sp := range sub.SourcePaths {
					resolved := path.Clean(path.Join(dir, sp))
					if resolved != "" && resolved != "." && !strings.HasPrefix(resolved, "/") && resolved != ".." && !strings.HasPrefix(resolved, "../") {
						sourcePaths = append(sourcePaths, resolved)
					}
				}
			}
		}
	}
	var cleanSourcePaths []string
	for _, sp := range sourcePaths {
		cp := path.Clean(sp)
		if cp != "" && cp != "." && !strings.HasPrefix(cp, "/") && cp != ".." && !strings.HasPrefix(cp, "../") {
			cleanSourcePaths = append(cleanSourcePaths, cp)
		}
	}
	slices.Sort(cleanSourcePaths)
	cleanSourcePaths = slices.Compact(cleanSourcePaths)

	pythonPaths := []string{"."}
	pythonPaths = append(pythonPaths, memberManifestDirs...)
	for _, sp := range cleanSourcePaths {
		if dirExistsInTree(tree.Files, sp) {
			pythonPaths = append(pythonPaths, sp)
			if dirExistsInTree(tree.Files, sp+"/src") {
				pythonPaths = append(pythonPaths, sp+"/src")
			}
		}
	}
	if len(pythonPaths) > 1 {
		rest := pythonPaths[1:]
		slices.Sort(rest)
		pythonPaths = append([]string{"."}, slices.Compact(rest)...)
	}

	install := []string{"uv", "sync", "--locked", "--no-dev"}
	if profile == Development {
		install = append(install, "--no-install-workspace")
	}
	install = append(install, "--python", "/usr/local/bin/python"+pyVer)

	plan.PythonVersion = pyVer
	plan.PythonDepKey = computePythonDepKey(tree.Files, pyVer, matchedDirs, cleanSourcePaths)
	plan.PythonInstall = install
	plan.PythonPaths = pythonPaths
	return nil
}

func computePythonDepKey(files map[string]runtimecontract.FileEntry, pyVer string, workspaceDirs, sourcePaths []string) string {
	h := sha256.New()
	writeDepString(h, "holon-py-dep-v1")
	writeDepString(h, pyVer)

	depFiles := []string{"pyproject.toml", "uv.lock", ".python-version", "uv.toml"}
	for _, dir := range workspaceDirs {
		depFiles = append(depFiles, dir+"/pyproject.toml")
	}
	if len(sourcePaths) > 0 {
		for p := range files {
			if isIgnoredWorkspaceDir(p) {
				continue
			}
			for _, sp := range sourcePaths {
				if p == sp || strings.HasPrefix(p, sp+"/") {
					depFiles = append(depFiles, p)
					break
				}
			}
		}
	}
	slices.Sort(depFiles)
	depFiles = slices.Compact(depFiles)

	writeDepString(h, "files")
	for _, p := range depFiles {
		if e, ok := files[p]; ok {
			if e.Kind == runtimecontract.KindDir && hasChildEntry(files, p) {
				continue
			}
			writeDepEntry(h, p, e, files, isIgnoredWorkspaceDir)
		}
	}

	writeDepString(h, "workspace-dirs")
	writeDepUint64(h, uint64(len(workspaceDirs)))
	for _, d := range workspaceDirs {
		writeDepString(h, d)
	}

	writeDepString(h, "source-paths")
	writeDepUint64(h, uint64(len(sourcePaths)))
	for _, sp := range sourcePaths {
		writeDepString(h, sp)
	}

	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

type packageJSONManifest struct {
	PackageManager string            `json:"packageManager"`
	Engines        map[string]string `json:"engines"`
	Scripts        map[string]string `json:"scripts"`
	Workspaces     json.RawMessage   `json:"workspaces"`
	DevEngines     struct {
		PackageManager json.RawMessage `json:"packageManager"`
	} `json:"devEngines"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Overrides            map[string]any    `json:"overrides"`
	PNPM                 struct {
		Overrides map[string]string `json:"overrides"`
	} `json:"pnpm"`
}

func planNode(plan *Plan, tree runtimecontract.TreeManifest, userFS fs.FS, allDirs []string, profile Profile, hasNodeHook bool) error {
	hasFile := func(name string) bool {
		e, ok := tree.Files[name]
		return ok && e.Kind != runtimecontract.KindDir
	}
	if other := keep([]string{"bun.lock", "bun.lockb", ".bun-version", "yarn.lock"}, hasFile); len(other) > 0 {
		return fmt.Errorf("found %s: Node.js projects install with npm or pnpm", other[0])
	}
	data, err := fs.ReadFile(userFS, "package.json")
	if err != nil {
		return err
	}
	var manifest packageJSONManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return fmt.Errorf("package.json: %w", err)
	}

	var declared []string
	if raw := bytes.TrimSpace(manifest.DevEngines.PackageManager); len(raw) > 0 {
		if raw[0] == '{' {
			raw = slices.Concat([]byte("["), raw, []byte("]"))
		}
		var many []struct{ Name string }
		if err := json.Unmarshal(raw, &many); err != nil {
			return fmt.Errorf("package.json: %w", err)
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
		return fmt.Errorf("package.json declares the package managers %s", strings.Join(declared, " and "))
	}

	manager := "npm"
	if hasFile("pnpm-lock.yaml") || hasFile("pnpm-workspace.yaml") {
		manager = "pnpm"
	}
	if len(declared) == 1 {
		manager = declared[0]
	}
	if manager != "npm" && manager != "pnpm" {
		return fmt.Errorf("package.json declares the package manager %s: Node.js projects install with npm or pnpm", manager)
	}

	var locked bool
	var install []string
	switch manager {
	case "pnpm":
		locked = hasFile("pnpm-lock.yaml")
		if locked {
			install = []string{"pnpm", "install", "--frozen-lockfile"}
		} else {
			install = []string{"pnpm", "install"}
		}
	case "npm":
		locked = hasFile("package-lock.json") || hasFile("npm-shrinkwrap.json")
		if profile == Deployment && locked {
			install = []string{"npm", "ci"}
		} else {
			install = []string{"npm", "install"}
		}
	}

	var wsGlobs []string
	if manager == "pnpm" && hasFile("pnpm-workspace.yaml") {
		wsData, err := fs.ReadFile(userFS, "pnpm-workspace.yaml")
		if err != nil {
			return err
		}
		wsGlobs = parsePNPMWorkspace(wsData)
	} else {
		wsGlobs = parsePackageJSONWorkspaces(manifest.Workspaces)
	}
	wsIncludes, wsExcludes := splitWorkspaceGlobs(wsGlobs)
	matchedDirs := matchWorkspaceDirs(allDirs, wsIncludes, wsExcludes)

	var members []string
	fileDeps := extractNodeFileDeps(".", manifest)
	for _, dir := range matchedDirs {
		pkgPath := dir + "/package.json"
		if hasFile(pkgPath) {
			members = append(members, dir)
			memberData, err := fs.ReadFile(userFS, pkgPath)
			if err != nil {
				return err
			}
			var memberManifest packageJSONManifest
			if err := json.Unmarshal(memberData, &memberManifest); err == nil {
				fileDeps = append(fileDeps, extractNodeFileDeps(dir, memberManifest)...)
			}
		}
	}
	slices.Sort(fileDeps)
	fileDeps = slices.Compact(fileDeps)

	if plan.Language == "" {
		plan.Language = LanguageNode
		plan.Toolchain = bases.ToolchainPyNode
		plan.Start = []string{"node_modules/.bin/holon-serve"}
	}

	plan.NodeManager = manager
	plan.NodeLocked = locked
	plan.NodeInstall = install
	plan.NodeMembers = members
	plan.NodeDepKey = computeNodeDepKey(tree.Files, manager, matchedDirs, members, fileDeps)

	if manifest.Scripts["build"] != "" {
		plan.Build = [][]string{{manager, "run", "build"}}
		var configs []string
		for name, e := range tree.Files {
			if e.Kind != runtimecontract.KindDir && !strings.Contains(name, "/") && strings.HasPrefix(name, "vite.config.") {
				configs = append(configs, name)
			}
		}
		slices.Sort(configs)
		if profile == Development {
			hasViteUI := false
			for _, n := range configs {
				config, err := fs.ReadFile(userFS, n)
				if err != nil {
					return err
				}
				if bytes.Contains(config, []byte("holon-ui/vite")) {
					hasViteUI = true
					break
				}
			}
			if hasViteUI {
				plan.Serve = []string{"node_modules/.bin/holon-ui-dev"}
				plan.PageInputs = append([]string{"ui", "generated/holon-ui"}, configs...)
			}
		}
	}

	if profile == Deployment {
		if plan.Language != LanguageNode && !hasNodeHook {
			plan.PrunePaths = append(plan.PrunePaths, "node_modules")
			for _, m := range members {
				plan.PrunePaths = append(plan.PrunePaths, m+"/node_modules")
			}
		} else if manager == "pnpm" {
			plan.PrunePaths = append(plan.PrunePaths, "node_modules/.modules.yaml", "node_modules/.pnpm-workspace-state-v1.json")
		}
	}
	return nil
}

func parsePackageJSONWorkspaces(raw json.RawMessage) []string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list
	}
	var obj struct {
		Packages []string `json:"packages"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return obj.Packages
	}
	return nil
}

func extractNodeFileDeps(baseDir string, m packageJSONManifest) []string {
	var out []string
	add := func(spec string) {
		if !strings.HasPrefix(spec, "file:") {
			return
		}
		rawPath := strings.TrimPrefix(spec, "file:")
		resolved := path.Clean(path.Join(baseDir, rawPath))
		if resolved == "" || resolved == "." || strings.HasPrefix(resolved, "/") || resolved == ".." || strings.HasPrefix(resolved, "../") {
			return
		}
		out = append(out, resolved)
	}
	for _, group := range []map[string]string{m.Dependencies, m.DevDependencies, m.OptionalDependencies, m.PeerDependencies, m.PNPM.Overrides} {
		for _, v := range group {
			add(v)
		}
	}
	for _, v := range m.Overrides {
		if s, ok := v.(string); ok {
			add(s)
		}
	}
	return out
}

func computeNodeDepKey(files map[string]runtimecontract.FileEntry, manager string, workspaceDirs, members, fileDeps []string) string {
	h := sha256.New()
	writeDepString(h, "holon-node-dep-v1")
	writeDepString(h, manager)

	depFiles := []string{
		"package.json",
		"pnpm-lock.yaml",
		"package-lock.json",
		"npm-shrinkwrap.json",
		"pnpm-workspace.yaml",
		".npmrc",
		".nvmrc",
		".node-version",
	}
	for _, m := range members {
		depFiles = append(depFiles, m+"/package.json")
	}
	if len(fileDeps) > 0 {
		for p := range files {
			if isInsideNodeModules(p) {
				continue
			}
			for _, dep := range fileDeps {
				if p == dep || strings.HasPrefix(p, dep+"/") {
					depFiles = append(depFiles, p)
					break
				}
			}
		}
	}
	slices.Sort(depFiles)
	depFiles = slices.Compact(depFiles)

	writeDepString(h, "files")
	for _, p := range depFiles {
		if e, ok := files[p]; ok {
			if e.Kind == runtimecontract.KindDir && hasChildEntry(files, p) {
				continue
			}
			writeDepEntry(h, p, e, files, isInsideNodeModules)
		}
	}

	writeDepString(h, "workspace-dirs")
	writeDepUint64(h, uint64(len(workspaceDirs)))
	for _, d := range workspaceDirs {
		writeDepString(h, d)
	}

	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func hasChildEntry(files map[string]runtimecontract.FileEntry, dir string) bool {
	prefix := dir + "/"
	for p := range files {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func resolveDepSymlink(files map[string]runtimecontract.FileEntry, start string) (string, bool) {
	var stack []string
	queue := strings.Split(start, "/")
	hops := 0
	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(stack) == 0 {
				return "", false
			}
			stack = stack[:len(stack)-1]
			continue
		}
		candidate := seg
		if len(stack) > 0 {
			candidate = strings.Join(stack, "/") + "/" + seg
		}
		if node, ok := files[candidate]; ok && node.Kind == runtimecontract.KindSymlink {
			hops++
			if hops > 40 {
				return "", false
			}
			queue = append(strings.Split(node.Target, "/"), queue...)
			continue
		}
		stack = append(stack, seg)
	}
	if len(stack) == 0 {
		return "", false
	}
	return strings.Join(stack, "/"), true
}

func writeDepEntry(w io.Writer, p string, e runtimecontract.FileEntry, files map[string]runtimecontract.FileEntry, ignore func(string) bool) {
	writeDepString(w, p)
	writeDepUint64(w, uint64(e.Kind))
	switch e.Kind {
	case runtimecontract.KindFile:
		writeDepUint64(w, uint64(e.NormalizedPerm()))
		writeDepString(w, e.Digest)
		writeDepUint64(w, uint64(e.Size))
	case runtimecontract.KindDir:
		writeDepUint64(w, uint64(e.NormalizedPerm()))
	case runtimecontract.KindSymlink:
		writeDepString(w, e.Target)
		resolved, ok := resolveDepSymlink(files, p)
		if !ok {
			return
		}
		if te, exists := files[resolved]; exists && te.Kind == runtimecontract.KindFile {
			writeDepString(w, "resolved-file")
			writeDepString(w, resolved)
			writeDepUint64(w, uint64(te.NormalizedPerm()))
			writeDepString(w, te.Digest)
			writeDepUint64(w, uint64(te.Size))
			return
		}
		prefix := resolved + "/"
		var subPaths []string
		for sp := range files {
			if strings.HasPrefix(sp, prefix) && (ignore == nil || !ignore(sp)) {
				subPaths = append(subPaths, sp)
			}
		}
		if len(subPaths) > 0 {
			slices.Sort(subPaths)
			writeDepString(w, "resolved-tree")
			writeDepUint64(w, uint64(len(subPaths)))
			for _, sp := range subPaths {
				se := files[sp]
				if se.Kind == runtimecontract.KindDir && hasChildEntry(files, sp) {
					continue
				}
				writeDepString(w, sp)
				writeDepUint64(w, uint64(se.Kind))
				if se.Kind == runtimecontract.KindFile {
					writeDepUint64(w, uint64(se.NormalizedPerm()))
					writeDepString(w, se.Digest)
					writeDepUint64(w, uint64(se.Size))
				}
			}
		}
	}
}

func writeDepUint64(w io.Writer, v uint64) {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	_, _ = w.Write(buf[:])
}

func writeDepString(w io.Writer, s string) {
	writeDepUint64(w, uint64(len(s)))
	_, _ = io.WriteString(w, s)
}

func collectTreeDirs(files map[string]runtimecontract.FileEntry) []string {
	dirSet := make(map[string]struct{})
	for p, e := range files {
		if isIgnoredWorkspaceDir(p) {
			continue
		}
		if e.Kind == runtimecontract.KindDir {
			dirSet[p] = struct{}{}
		}
		for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
			if isIgnoredWorkspaceDir(dir) {
				continue
			}
			dirSet[dir] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(dirSet))
}

func dirExistsInTree(files map[string]runtimecontract.FileEntry, dir string) bool {
	if e, ok := files[dir]; ok && e.Kind == runtimecontract.KindDir {
		return true
	}
	prefix := dir + "/"
	for p := range files {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func isIgnoredWorkspaceDir(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "node_modules" || seg == ".venv" || seg == ".git" {
			return true
		}
	}
	return false
}

func isInsideNodeModules(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == "node_modules" {
			return true
		}
	}
	return false
}

func IsPageOnlyChange(plan Plan, prev, next runtimecontract.TreeManifest) bool {
	if len(plan.Serve) == 0 || len(plan.PageInputs) == 0 {
		return false
	}
	if len(prev.Files) == 0 && len(prev.Generated) == 0 {
		return false
	}
	if len(next.Files) == 0 && len(next.Generated) == 0 {
		return false
	}
	checkMap := func(a, b map[string]runtimecontract.FileEntry, checkDep bool) bool {
		for p, ae := range a {
			be, ok := b[p]
			if !ok || !sameFileEntry(ae, be) {
				if !matchesPageInputs(p, plan.PageInputs) {
					return false
				}
				if checkDep && isDepManifestPath(p) {
					return false
				}
			}
		}
		for p := range b {
			if _, ok := a[p]; !ok {
				if !matchesPageInputs(p, plan.PageInputs) {
					return false
				}
				if checkDep && isDepManifestPath(p) {
					return false
				}
			}
		}
		return true
	}
	return checkMap(prev.Files, next.Files, true) && checkMap(prev.Generated, next.Generated, false)
}

func isDepManifestPath(p string) bool {
	switch path.Base(p) {
	case "package.json", "pyproject.toml", "uv.lock", "pnpm-lock.yaml", "package-lock.json",
		"npm-shrinkwrap.json", "pnpm-workspace.yaml", ".npmrc", ".nvmrc", ".node-version",
		".python-version", "uv.toml":
		return true
	default:
		return false
	}
}

func matchesPageInputs(p string, inputs []string) bool {
	for _, in := range inputs {
		if p == in || strings.HasPrefix(p, in+"/") {
			return true
		}
	}
	return false
}

func sameFileEntry(a, b runtimecontract.FileEntry) bool {
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case runtimecontract.KindFile:
		return a.NormalizedPerm() == b.NormalizedPerm() && a.Digest == b.Digest && a.Size == b.Size
	case runtimecontract.KindDir:
		return true
	case runtimecontract.KindSymlink:
		return a.Target == b.Target
	default:
		return a == b
	}
}

func treeFromFS(source fs.FS) (runtimecontract.TreeManifest, func(string) (io.ReadCloser, error), error) {
	files := make(map[string]runtimecontract.FileEntry)
	byDigest := make(map[string]string)

	err := fs.WalkDir(source, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", ".venv", "node_modules":
				return fs.SkipDir
			}
			if name == ".holon" {
				return fs.SkipDir
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			files[name] = runtimecontract.FileEntry{
				Kind: runtimecontract.KindDir,
				Mode: info.Mode().Perm(),
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			rl, ok := source.(fs.ReadLinkFS)
			if !ok {
				return nil
			}
			target, err := rl.ReadLink(name)
			if err != nil {
				return nil
			}
			if target == "" || strings.HasPrefix(target, "/") {
				return nil
			}
			resolved := path.Clean(path.Join(path.Dir(name), target))
			if resolved == ".." || strings.HasPrefix(resolved, "../") {
				return nil
			}
			files[name] = runtimecontract.FileEntry{
				Kind:   runtimecontract.KindSymlink,
				Mode:   0o777,
				Target: target,
			}
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		f, err := source.Open(name)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		digest := "sha256:" + hex.EncodeToString(h.Sum(nil))
		files[name] = runtimecontract.FileEntry{
			Kind:   runtimecontract.KindFile,
			Mode:   info.Mode().Perm(),
			Digest: digest,
			Size:   n,
		}
		if _, exists := byDigest[digest]; !exists {
			byDigest[digest] = name
		}
		return nil
	})
	if err != nil {
		return runtimecontract.TreeManifest{}, nil, err
	}
	openBlob := func(digest string) (io.ReadCloser, error) {
		p, ok := byDigest[digest]
		if !ok {
			return nil, fs.ErrNotExist
		}
		f, err := source.Open(p)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(f)
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		sum := sha256.Sum256(data)
		if got := "sha256:" + hex.EncodeToString(sum[:]); got != digest {
			return nil, fmt.Errorf("source file %s changed during planning", p)
		}
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	return runtimecontract.TreeManifest{Files: files}, openBlob, nil
}

func keep(names []string, wanted func(string) bool) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool { return !wanted(n) })
}
