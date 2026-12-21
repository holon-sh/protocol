package protocol

import "slices"

func Dependencies(apps []App) []string {
	var problems []string
	byName := make(map[string]App, len(apps))
	for _, app := range apps {
		byName[app.Name] = app
	}
	for _, app := range apps {
		if app.BindingProvider && app.Remote != nil {
			problems = append(problems, "binding provider "+app.Name+" cannot be a remote app")
		}
		if app.BindingProvider && app.Mount != "" {
			problems = append(problems, "binding provider "+app.Name+" cannot declare a browser mount")
		}
		for _, target := range app.Requires {
			if !ValidAppName(target) || target == app.Name {
				problems = append(problems, "invalid dependency or self-reference: "+app.Name)
			}
			dep, ok := byName[target]
			if !ok {
				problems = append(problems, "dependency "+app.Name+"."+target+" has no runtime")
			} else if dep.BindingProvider {
				problems = append(problems, "dependency "+app.Name+"."+target+" is a binding provider; use bindings")
			}
		}
		if len(app.Bindings) > 64 {
			problems = append(problems, "app "+app.Name+" declares more than 64 bindings")
		}
		for i, target := range app.Bindings {
			if !ValidAppName(target) || target == app.Name {
				problems = append(problems, "invalid binding or self-reference: "+app.Name)
			}
			if slices.Contains(app.Bindings[:i], target) {
				problems = append(problems, "duplicate binding "+app.Name+"."+target)
			}
			dep, ok := byName[target]
			if !ok {
				problems = append(problems, "binding "+app.Name+"."+target+" has no runtime")
			} else if !dep.BindingProvider {
				problems = append(problems, "binding "+app.Name+"."+target+" is not a binding provider")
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
		for _, target := range byName[name].Requires {
			visit(target)
		}
		for _, target := range byName[name].Bindings {
			visit(target)
		}
		visiting[name] = false
	}
	for name := range byName {
		visit(name)
	}
	return problems
}
