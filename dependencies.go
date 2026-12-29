package protocol

import (
	"maps"
	"slices"
	"strings"
)

func Dependencies(apps []App) []string {
	var problems []string
	byName := make(map[string]App, len(apps))
	for _, app := range apps {
		byName[app.Name] = app
	}
	checkTargets := func(app, kind string, targets []string, wantBinding bool, mismatch string) {
		for _, target := range targets {
			if dep, ok := byName[target]; !ok {
				problems = append(problems, kind+" "+app+"."+target+" has no runtime")
			} else if dep.Binding != wantBinding {
				problems = append(problems, kind+" "+app+"."+target+mismatch)
			}
		}
	}
	for _, app := range apps {
		if app.Binding && (app.Remote != nil || app.Mount != "") {
			problems = append(problems, "binding "+app.Name+" cannot be a remote app or declare a browser mount")
		}
		if slices.ContainsFunc(app.Requires, func(target string) bool { return !ValidAppName(target) || target == app.Name }) {
			problems = append(problems, "invalid dependency or self-reference: "+app.Name)
		}
		checkTargets(app.Name, "dependency", app.Requires, false, " is a binding; use bindings")
		if len(app.Bindings) > 64 || !ValidAppNames(app.Bindings) || slices.Contains(app.Bindings, app.Name) {
			problems = append(problems, "invalid bindings on "+app.Name)
		}
		checkTargets(app.Name, "binding", app.Bindings, true, " is not a binding")
		for _, actor := range app.MayAct {
			if !slices.Contains(app.Requires, actor) {
				problems = append(problems, app.Name+" lets "+actor+" act for it without requiring it")
			}
		}
	}
	done := map[string]bool{}
	var visit func(string, []string)
	visit = func(name string, path []string) {
		if done[name] {
			return
		}
		if at := slices.Index(path, name); at >= 0 {
			problems = append(problems, "dependency graph contains a cycle: "+strings.Join(path[at:], " -> ")+" -> "+name)
			return
		}
		path = append(path, name)
		for _, target := range slices.Concat(byName[name].Requires, byName[name].Bindings) {
			visit(target, path)
		}
		done[name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(byName)) {
		visit(name, nil)
	}
	return problems
}
