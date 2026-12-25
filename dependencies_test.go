package protocol_test

import (
	"strconv"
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
	configured := func(provider, setting string) protocol.App {
		return app("app", protocol.BuildRuntime{
			Bindings: []string{"store"}, BindingSettings: map[string]protocol.BindingSettings{provider: {setting: 5}},
		})
	}
	crowd := []protocol.App{app("app", protocol.BuildRuntime{Bindings: numbered("p", 65)})}
	for _, name := range crowd[0].Bindings {
		crowd = append(crowd, app(name, protocol.BuildRuntime{Binding: true}))
	}
	for _, tc := range []struct {
		name  string
		apps  []protocol.App
		valid bool
	}{
		{"shared binding", []protocol.App{store, worker, app("app", protocol.BuildRuntime{Requires: []string{"worker"}, Bindings: []string{"store"}})}, true},
		{"requires a binding", []protocol.App{store, app("app", protocol.BuildRuntime{Requires: []string{"store"}})}, false},
		{"binds an app that is not a binding", []protocol.App{store, worker, app("app", protocol.BuildRuntime{Bindings: []string{"worker"}})}, false},
		{"binds a missing app", []protocol.App{worker}, false},
		{"binds an app twice", []protocol.App{store, app("app", protocol.BuildRuntime{Bindings: []string{"store", "store"}})}, false},
		{"more than 64 bindings", crowd, false},
		{"settings on a binding", []protocol.App{store, configured("store", "connection_limit")}, true},
		{"settings on an app it does not bind", []protocol.App{store, configured("cache", "connection_limit")}, false},
		{"malformed setting name", []protocol.App{store, configured("store", "connection-limit")}, false},
		{"remote binding", []protocol.App{app("store", protocol.BuildRuntime{Binding: true, Remote: &protocol.Remote{URL: "https://api.example.com"}})}, false},
		{"mounted binding", []protocol.App{{Name: "store", Mount: "/store", BuildRuntime: protocol.BuildRuntime{Binding: true}}}, false},
		{"cycle through requires and bindings", []protocol.App{worker, app("store", protocol.BuildRuntime{Binding: true, Requires: []string{"worker"}})}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if problems := protocol.Dependencies(tc.apps); (len(problems) == 0) != tc.valid {
				t.Errorf("Dependencies() = %v, want valid=%t", problems, tc.valid)
			}
		})
	}
}
