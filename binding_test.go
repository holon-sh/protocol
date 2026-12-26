package protocol_test

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestBindingIdentifier(t *testing.T) {
	for _, tc := range []struct {
		app, session, want string
	}{
		{"excalidraw-chat", protocol.ProductionName, "app_excalidraw_chat"},
		{strings.Repeat("b", 49), protocol.ProductionName, "app_" + strings.Repeat("b", 49)},
		{"my-app", "pr-42", "dev_my_app_pr_42_83a9c06f"},
		{strings.Repeat("b", 49), strings.Repeat("a", 63), "dev_" + strings.Repeat("b", 24) + "_" + strings.Repeat("a", 16) + "_596c9750"},
	} {
		got, err := protocol.BindingIdentifier(tc.app, tc.session)
		if err != nil || got != tc.want {
			t.Errorf("BindingIdentifier(%q, %q) = %q, %v; want %q", tc.app, tc.session, got, err, tc.want)
		}
	}

	for _, tc := range []struct {
		name, app, session string
	}{
		{"empty app", "", protocol.ProductionName},
		{"reserved app", "api", protocol.ProductionName},
		{"uppercase app", "Digest", protocol.ProductionName},
		{"oversized app", strings.Repeat("b", 50), protocol.ProductionName},
		{"empty session", "digest", ""},
		{"admin host session", "digest", "admin"},
		{"uppercase session", "digest", "UPPER"},
		{"oversized session", "digest", strings.Repeat("a", 64)},
	} {
		if got, err := protocol.BindingIdentifier(tc.app, tc.session); err == nil {
			t.Errorf("%s: BindingIdentifier(%q, %q) = %q, want error", tc.name, tc.app, tc.session, got)
		}
	}
}

func TestBindingNormalize(t *testing.T) {
	env := map[string]string{"DATABASE_URL": "postgresql://user:pass@db.example.com:5432/app"}
	got, err := protocol.Binding{Env: env, Egress: protocol.Egress{
		{Host: "DB.Example.COM.", Ports: []int32{6432, 5432, 5432}},
		{Host: "::ffff:1.1.1.1", Ports: []int32{443}},
	}}.Normalize()
	want := protocol.Binding{Env: env, Egress: protocol.Egress{
		{Host: "1.1.1.1", Ports: []int32{443}},
		{Host: "db.example.com", Ports: []int32{5432, 6432}},
	}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Normalize() = %+v, %v, want %+v", got, err, want)
	}
	env["DATABASE_URL"] = "changed"
	if got.Env["DATABASE_URL"] == "changed" {
		t.Error("Normalize shares Env with its input")
	}

	for name, binding := range map[string]protocol.Binding{
		"reserved platform env": {Env: map[string]string{protocol.PlatformEnv: "0"}},
		"reserved HOST env":     {Env: map[string]string{"HOST": "127.0.0.1"}},
		"reserved PORT env":     {Env: map[string]string{"PORT": "9000"}},
		"multiline env value":   {Env: map[string]string{"DATABASE_URL": "a\nb"}},
		"templated egress host": {Egress: protocol.Egress{{Host: "db.{DOMAIN}.com", Ports: []int32{5432}}}},
	} {
		if _, err := binding.Normalize(); err == nil {
			t.Errorf("accepted a binding with a %s", name)
		}
	}
}

func TestChangedApps(t *testing.T) {
	app := func(bindings ...string) []protocol.App {
		return []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: bindings}}}
	}
	before := app("store", "cache")
	if got := protocol.ChangedApps(before, app("cache", "store")); len(got) != 0 {
		t.Errorf("reordering bindings changed %v", got)
	}
	if got := protocol.ChangedApps(before, app("cache", "queue", "store")); !slices.Equal(got, []string{"app"}) {
		t.Errorf("adding a binding changed %v, want [app]", got)
	}
	if !slices.Equal(before[0].Bindings, []string{"store", "cache"}) {
		t.Errorf("ChangedApps reordered its input: %v", before[0].Bindings)
	}
}
