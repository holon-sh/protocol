package protocol_test

import (
	"strconv"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestValidateAppMountsWellKnown(t *testing.T) {
	var seventeen []string
	for i := range 17 {
		seventeen = append(seventeen, "name"+strconv.Itoa(i))
	}
	for _, test := range []struct {
		name  string
		app   protocol.App
		valid bool
	}{
		{"root app naming OAuth metadata", protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{"oauth-protected-resource", "oauth-authorization-server"}}, true},
		{"root app naming a file", protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{"security.txt"}}, true},
		{"app at its default mount", protocol.App{Name: "gateway", WellKnown: []string{"api-catalog"}}, false},
		{"app at another mount", protocol.App{Name: "gateway", Mount: "/docs", WellKnown: []string{"api-catalog"}}, false},
		{"remote app", protocol.App{Name: "gateway", Remote: &protocol.Remote{URL: "https://api.example.com"}, WellKnown: []string{"api-catalog"}}, false},
		{"binding provider without mount", protocol.App{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}, true},
		{"binding provider with mount", protocol.App{Name: "store", Mount: "/store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}, false},
		{"binding provider with well-known", protocol.App{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}, WellKnown: []string{"api-catalog"}}, false},
		{"the installation's description", protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{"holon"}}, false},
		{"a nested path", protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{"oauth-protected-resource/mcp"}}, false},
		{"a dot segment", protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{".."}}, false},
		{"uppercase", protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{"API-Catalog"}}, false},
		{"empty", protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{""}}, false},
		{"one named twice", protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{"api-catalog", "api-catalog"}}, false},
		{"more than 16", protocol.App{Name: "gateway", Mount: "/", WellKnown: seventeen}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := protocol.ValidateAppMounts([]protocol.App{test.app}); (err == nil) != test.valid {
				t.Errorf("ValidateAppMounts(%+v) = %v", test.app, err)
			}
		})
	}
	if err := protocol.ValidateAppMounts([]protocol.App{
		{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}},
		{Name: "admin", Mount: "/store"},
	}); err != nil {
		t.Errorf("binding provider claimed a browser mount: %v", err)
	}
}

func TestServesWellKnown(t *testing.T) {
	gateway := protocol.App{Name: "gateway", Mount: "/", WellKnown: []string{"oauth-protected-resource"}}
	for _, test := range []struct {
		name  string
		app   protocol.App
		path  string
		serve bool
	}{
		{"the named URI", gateway, "/.well-known/oauth-protected-resource", true},
		{"a URI beneath it", gateway, "/.well-known/oauth-protected-resource/mcp", false},
		{"another URI", gateway, "/.well-known/oauth-authorization-server", false},
		{"the name outside /.well-known", gateway, "/oauth-protected-resource", false},
		{"an app not at /", protocol.App{Name: "gateway", WellKnown: gateway.WellKnown}, "/.well-known/oauth-protected-resource", false},
		{"a binding provider", protocol.App{Name: "gateway", Mount: "/", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}, WellKnown: gateway.WellKnown}, "/.well-known/oauth-protected-resource", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := protocol.ServesWellKnown(test.app, test.path); got != test.serve {
				t.Errorf("ServesWellKnown(%s) = %t, want %t", test.path, got, test.serve)
			}
		})
	}
}
