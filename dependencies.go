package protocol

import "slices"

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
		if !ValidBindingSettings(app.Bindings, app.BindingSettings) {
			problems = append(problems, "invalid binding settings on "+app.Name)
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
	visiting := map[string]bool{}
	var visit func(string)
	visit = func(name string) {
		active, seen := visiting[name]
		if active {
			problems = append(problems, "dependency graph contains a cycle")
		}
		if seen {
			return
		}
		visiting[name] = true
		for _, target := range slices.Concat(byName[name].Requires, byName[name].Bindings) {
			visit(target)
		}
		visiting[name] = false
	}
	for name := range byName {
		visit(name)
	}
	return problems
}
