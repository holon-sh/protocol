package protocol

import (
	"slices"
	"strings"
)

func Dependencies(apps []App) []string {
	var problems []string
	byName := make(map[string]App, len(apps))
	for _, app := range apps {
		byName[app.Name] = app
	}
	for _, app := range apps {
		if app.Binding && (app.Remote != nil || app.Mount != "") {
			problems = append(problems, "binding "+app.Name+" cannot be a remote app or declare a browser mount")
		}
		for _, target := range app.Requires {
			if !ValidAppName(target) || target == app.Name {
				problems = append(problems, "invalid dependency or self-reference: "+app.Name)
			}
			dep, ok := byName[target]
			if !ok {
				problems = append(problems, "dependency "+app.Name+"."+target+" has no runtime")
			} else if dep.Binding {
				problems = append(problems, "dependency "+app.Name+"."+target+" is a binding; use bindings")
			}
		}
		if len(app.Bindings) > 64 || !ValidAppNames(app.Bindings) || slices.Contains(app.Bindings, app.Name) {
			problems = append(problems, "invalid bindings on "+app.Name)
		}
		for _, target := range app.Bindings {
			dep, ok := byName[target]
			if !ok {
				problems = append(problems, "binding "+app.Name+"."+target+" has no runtime")
			} else if !dep.Binding {
				problems = append(problems, "binding "+app.Name+"."+target+" is not a binding")
			}
		}
		for _, actor := range app.MayAct {
			if !slices.Contains(app.Requires, actor) {
				problems = append(problems, app.Name+" lets "+actor+" act for it without requiring it")
			}
		}
	}
	visited := map[string]bool{}
	var path []string
	var visit func(string)
	visit = func(name string) {
		if i := slices.Index(path, name); i >= 0 {
			problems = append(problems, "apps cannot require each other: "+strings.Join(append(path[i:], name), " -> "))
		}
		if visited[name] {
			return
		}
		visited[name], path = true, append(path, name)
		for _, target := range slices.Concat(byName[name].Requires, byName[name].Bindings) {
			visit(target)
		}
		path = path[:len(path)-1]
	}
	for _, app := range apps {
		visit(app.Name)
	}
	return problems
}
