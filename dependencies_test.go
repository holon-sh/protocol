package protocol_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
)

func numbered(prefix string, n int) []string {
	var values []string
	for i := range n {
		values = append(values, prefix+strconv.Itoa(i))
	}
	return values
}

func TestDependencies(t *testing.T) {
	app := func(name string, runtime protocol.BuildRuntime) protocol.App {
		return protocol.App{Name: name, BuildRuntime: runtime}
	}
	store := app("store", protocol.BuildRuntime{Binding: true})
	worker := app("worker", protocol.BuildRuntime{Bindings: []string{"store"}})
	crowd := []protocol.App{app("app", protocol.BuildRuntime{Bindings: numbered("p", 65)})}
	for _, name := range crowd[0].Bindings {
		crowd = append(crowd, app(name, protocol.BuildRuntime{Binding: true}))
	}
	req := func(name string, requires ...string) protocol.App {
		return app(name, protocol.BuildRuntime{Requires: requires})
	}
	for _, tc := range []struct {
		name  string
		apps  []protocol.App
		valid bool
		cycle string
	}{
		{name: "shared binding", apps: []protocol.App{store, worker, app("app", protocol.BuildRuntime{Requires: []string{"worker"}, Bindings: []string{"store"}})}, valid: true},
		{name: "requires a binding", apps: []protocol.App{store, app("app", protocol.BuildRuntime{Requires: []string{"store"}})}},
		{name: "binds an app that is not a binding", apps: []protocol.App{store, worker, app("app", protocol.BuildRuntime{Bindings: []string{"worker"}})}},
		{name: "binds a missing app", apps: []protocol.App{worker}},
		{name: "binds an app twice", apps: []protocol.App{store, app("app", protocol.BuildRuntime{Bindings: []string{"store", "store"}})}},
		{name: "more than 64 bindings", apps: crowd},
		{name: "remote binding", apps: []protocol.App{app("store", protocol.BuildRuntime{Binding: true, Remote: &protocol.Remote{URL: "https://api.example.com"}})}},
		{name: "mounted binding", apps: []protocol.App{{Name: "store", Mount: "/store", BuildRuntime: protocol.BuildRuntime{Binding: true}}}},
		{name: "cycle through requires and bindings", apps: []protocol.App{worker, app("store", protocol.BuildRuntime{Binding: true, Requires: []string{"worker"}})}, cycle: "store -> worker -> store"},
		{name: "three-app cycle", apps: []protocol.App{req("c", "a"), req("b", "c"), req("a", "b")}, cycle: "a -> b -> c -> a"},
		{name: "cycle reached from another app", apps: []protocol.App{req("a", "b"), req("b", "c"), req("c", "b")}, cycle: "b -> c -> b"},
		{name: "self-reference cycle", apps: []protocol.App{req("a", "a")}, cycle: "a -> a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problems := protocol.Dependencies(tc.apps)
			if (len(problems) == 0) != tc.valid {
				t.Errorf("Dependencies() = %v, want valid=%t", problems, tc.valid)
			}
			var cycles []string
			for _, p := range problems {
				if path, ok := strings.CutPrefix(p, "dependency graph contains a cycle: "); ok {
					cycles = append(cycles, path)
				}
			}
			if tc.cycle == "" && len(cycles) > 0 || tc.cycle != "" && !slices.Equal(cycles, []string{tc.cycle}) {
				t.Errorf("cycles = %q, want %q", cycles, tc.cycle)
			}
		})
	}
}
