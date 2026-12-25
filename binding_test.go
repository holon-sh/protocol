package protocol_test

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestBindingIdentifier(t *testing.T) {
	sum := sha256.Sum256([]byte("pr-42/my-app"))
	wantDev := "dev_my_app_pr_42_" + hex.EncodeToString(sum[:])[:8]

	for _, tc := range []struct {
		app, session, want string
	}{
		{"digest", protocol.ProductionName, "app_digest"},
		{"excalidraw-chat", protocol.ProductionName, "app_excalidraw_chat"},
		{"my-app", "pr-42", wantDev},
	} {
		got, err := protocol.BindingIdentifier(tc.app, tc.session)
		if err != nil || got != tc.want {
			t.Errorf("BindingIdentifier(%q, %q) = %q, %v; want %q", tc.app, tc.session, got, err, tc.want)
		}
	}

	maxApp := strings.Repeat("b", 49)
	maxSession := strings.Repeat("a", 63)
	gotProd, err := protocol.BindingIdentifier(maxApp, protocol.ProductionName)
	if err != nil || len(gotProd) != 53 {
		t.Errorf("BindingIdentifier(maxApp, production) = %q (len %d), %v; want len 53", gotProd, len(gotProd), err)
	}
	gotDev, err := protocol.BindingIdentifier(maxApp, maxSession)
	if err != nil || len(gotDev) != 54 {
		t.Errorf("BindingIdentifier(maxApp, maxSession) = %q (len %d), %v; want len 54", gotDev, len(gotDev), err)
	}

	firstApp, err1 := protocol.BindingIdentifier("my-very-long-application-1", "pr-42")
	secondApp, err2 := protocol.BindingIdentifier("my-very-long-application-2", "pr-42")
	if err1 != nil || err2 != nil || firstApp == secondApp {
		t.Errorf("truncated app prefixes collided: (%q, %v) vs (%q, %v)", firstApp, err1, secondApp, err2)
	}

	firstSess, err1 := protocol.BindingIdentifier("digest", "very-long-session-1")
	secondSess, err2 := protocol.BindingIdentifier("digest", "very-long-session-2")
	if err1 != nil || err2 != nil || firstSess == secondSess {
		t.Errorf("truncated session prefixes collided: (%q, %v) vs (%q, %v)", firstSess, err1, secondSess, err2)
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
	limited := app("store", "cache")
	limited[0].BindingSettings = map[string]protocol.BindingSettings{"store": {"connection_limit": 5}}
	if got := protocol.ChangedApps(before, limited); !slices.Equal(got, []string{"app"}) {
		t.Errorf("setting a binding's connection limit changed %v, want [app]", got)
	}
	if !slices.Equal(before[0].Bindings, []string{"store", "cache"}) {
		t.Errorf("ChangedApps reordered its input: %v", before[0].Bindings)
	}
}

func TestBindingSettingsRejectNull(t *testing.T) {
	for input, valid := range map[string]bool{
		`{}`: true, `{"connection_limit":0}`: true, `{"connection_limit":null}`: false, `{"connection_limit":"5"}`: false, `null`: false,
	} {
		var settings protocol.BindingSettings
		if err := protocol.DecodeJSONStrict([]byte(input), &settings); (err == nil) != valid {
			t.Errorf("decode %s = %v, %v; want valid=%t", input, settings, err, valid)
		}
	}
}
