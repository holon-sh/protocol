package protocol

import "slices"

func Dependencies(apps []App) []string {
	var problems []string
	byName := make(map[string]App, len(apps))
	for _, app := range apps {
		byName[app.Name] = app
	}
	for _, app := range apps {
		for _, target := range app.Requires {
			if !ValidAppName(target) || target == app.Name {
				problems = append(problems, "invalid dependency or self-reference: "+app.Name)
			}
			if _, ok := byName[target]; !ok {
				problems = append(problems, "dependency "+app.Name+"."+target+" has no runtime")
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
		visiting[name] = false
	}
	for name := range byName {
		visit(name)
	}
	return problems
}
