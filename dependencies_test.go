package protocol_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestDependenciesBindings(t *testing.T) {
	store := protocol.App{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}
	worker := protocol.App{Name: "worker", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"store"}}}
	app := protocol.App{Name: "app", BuildRuntime: protocol.BuildRuntime{Requires: []string{"worker"}, Bindings: []string{"store"}}}
	if problems := protocol.Dependencies([]protocol.App{store, worker, app}); len(problems) != 0 {
		t.Fatalf("valid dependency graph rejected: %v", problems)
	}
	sixtyFive := make([]string, 65)
	for i := range sixtyFive {
		sixtyFive[i] = fmt.Sprintf("p%d", i)
	}

	for _, tc := range []struct {
		name string
		apps []protocol.App
		want string
	}{
		{"requires binding provider", []protocol.App{store, {Name: "app", BuildRuntime: protocol.BuildRuntime{Requires: []string{"store"}}}}, "dependency app.store is a binding provider; use bindings"},
		{"binds non-provider", []protocol.App{{Name: "worker"}, {Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"worker"}}}}, "binding app.worker is not a binding provider"},
		{"binds missing app", []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"missing"}}}}, "binding app.missing has no runtime"},
		{"self binding", []protocol.App{{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Bindings: []string{"store"}}}}, "invalid bindings on store"},
		{"duplicate binding", []protocol.App{store, {Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"store", "store"}}}}, "invalid bindings on app"},
		{"too many bindings", []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: sixtyFive}}}, "invalid bindings on app"},
		{"remote binding provider", []protocol.App{{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Remote: &protocol.Remote{URL: "https://api.example.com"}}}}, "cannot be a remote app"},
		{"mounted binding provider", []protocol.App{{Name: "store", Mount: "/store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}}, "declare a browser mount"},
		{"binding cycle", []protocol.App{
			{Name: "p1", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Bindings: []string{"p2"}}},
			{Name: "p2", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Bindings: []string{"p1"}}},
		}, "dependency graph contains a cycle"},
		{"mixed requires and bindings cycle", []protocol.App{
			{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"store"}}},
			{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Requires: []string{"app"}}},
		}, "dependency graph contains a cycle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problems := protocol.Dependencies(tc.apps)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.want) }) {
				t.Errorf("problems = %v, want substring %q", problems, tc.want)
			}
		})
	}
}
