package protocol_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestBindingNormalize(t *testing.T) {
	input := protocol.Binding{
		Env: map[string]string{
			"DATABASE_URL": "postgresql://user:pass@db.example.com:5432/app",
		},
		Egress: protocol.Egress{
			{Host: "DB.Example.COM.", Ports: []int32{6432, 5432, 5432}},
			{Host: "::ffff:1.1.1.1", Ports: []int32{443}},
			{Host: "db.example.com", Ports: []int32{5432}},
		},
	}
	normalized, err := input.Normalize()
	if err != nil {
		t.Fatalf("Normalize returned error: %v", err)
	}
	if err := input.Validate(); err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	wantEgress := protocol.Egress{
		{Host: "1.1.1.1", Ports: []int32{443}},
		{Host: "db.example.com", Ports: []int32{5432, 6432}},
	}
	if !slices.EqualFunc(normalized.Egress, wantEgress, func(a, b protocol.EgressDestination) bool {
		return a.Host == b.Host && slices.Equal(a.Ports, b.Ports)
	}) {
		t.Fatalf("egress = %+v, want %+v", normalized.Egress, wantEgress)
	}
	input.Env["DATABASE_URL"] = "mutated"
	if normalized.Env["DATABASE_URL"] != "postgresql://user:pass@db.example.com:5432/app" {
		t.Fatalf("Normalize did not clone Env: %+v", normalized.Env)
	}
	encoded, err := json.Marshal(normalized)
	if err != nil {
		t.Fatalf("Marshal returned error: %v", err)
	}
	var decoded protocol.Binding
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("Unmarshal returned error: %v", err)
	}
	if !maps.Equal(decoded.Env, normalized.Env) || len(decoded.Egress) != len(wantEgress) {
		t.Fatalf("roundtrip = %+v, want %+v", decoded, normalized)
	}
	if _, err := (protocol.Binding{}).Normalize(); err != nil {
		t.Fatalf("empty Binding rejected: %v", err)
	}

	for _, tc := range []struct {
		name    string
		binding protocol.Binding
	}{
		{"HOLON_PLATFORM env", protocol.Binding{Env: map[string]string{protocol.PlatformEnv: "0"}}},
		{"HOLON_ prefix env", protocol.Binding{Env: map[string]string{"HOLON_CUSTOM": "x"}}},
		{"OTEL reserved env", protocol.Binding{Env: map[string]string{protocol.OTELServiceNameEnv: "x"}}},
		{"dependency URL suffix env", protocol.Binding{Env: map[string]string{protocol.DependencyEnvName("store"): "http://x"}}},
		{"malformed env name", protocol.Binding{Env: map[string]string{"1BAD": "x"}}},
		{"newline in env value", protocol.Binding{Env: map[string]string{"DATABASE_URL": "a\nb"}}},
		{"carriage return in env value", protocol.Binding{Env: map[string]string{"DATABASE_URL": "a\rb"}}},
		{"NUL in env value", protocol.Binding{Env: map[string]string{"DATABASE_URL": "a\x00b"}}},
		{"templated host", protocol.Binding{Egress: protocol.Egress{{Host: "{DATABASE_HOST}", Ports: []int32{5432}}}}},
		{"partially templated host", protocol.Binding{Egress: protocol.Egress{{Host: "db.{DOMAIN}.com", Ports: []int32{5432}}}}},
		{"private egress IP", protocol.Binding{Egress: protocol.Egress{{Host: "10.0.0.1", Ports: []int32{5432}}}}},
		{"non-fqdn egress host", protocol.Binding{Egress: protocol.Egress{{Host: "db", Ports: []int32{5432}}}}},
		{"empty egress ports", protocol.Binding{Egress: protocol.Egress{{Host: "db.example.com", Ports: []int32{}}}}},
		{"out-of-range egress port", protocol.Binding{Egress: protocol.Egress{{Host: "db.example.com", Ports: []int32{0}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.binding.Normalize(); err == nil {
				t.Errorf("Normalize accepted invalid binding %+v", tc.binding)
			}
			if err := tc.binding.Validate(); err == nil {
				t.Errorf("Validate accepted invalid binding %+v", tc.binding)
			}
		})
	}
}

func TestDependenciesBindings(t *testing.T) {
	store := protocol.App{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}
	cache := protocol.App{Name: "cache", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}
	worker := protocol.App{Name: "worker", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"store"}}}
	app := protocol.App{Name: "app", BuildRuntime: protocol.BuildRuntime{Requires: []string{"worker"}, Bindings: []string{"store", "cache"}}}

	if problems := protocol.Dependencies([]protocol.App{store, cache, worker, app}); len(problems) != 0 {
		t.Fatalf("valid dependency graph rejected: %v", problems)
	}

	var sixtyFive []string
	manyProviders := make([]protocol.App, 0, 66)
	for i := range 65 {
		name := fmt.Sprintf("p%d", i)
		sixtyFive = append(sixtyFive, name)
		manyProviders = append(manyProviders, protocol.App{Name: name, BuildRuntime: protocol.BuildRuntime{BindingProvider: true}})
	}
	manyProviders = append(manyProviders, protocol.App{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: sixtyFive}})

	for _, tc := range []struct {
		name        string
		apps        []protocol.App
		wantProblem string
	}{
		{
			"requires binding provider",
			[]protocol.App{store, {Name: "app", BuildRuntime: protocol.BuildRuntime{Requires: []string{"store"}}}},
			"dependency app.store is a binding provider; use bindings",
		},
		{
			"binds non-provider",
			[]protocol.App{{Name: "worker"}, {Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"worker"}}}},
			"binding app.worker is not a binding provider",
		},
		{
			"binds missing app",
			[]protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"missing"}}}},
			"binding app.missing has no runtime",
		},
		{
			"self binding",
			[]protocol.App{{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Bindings: []string{"store"}}}},
			"invalid binding or self-reference: store",
		},
		{
			"invalid binding name",
			[]protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"INVALID"}}}},
			"invalid binding or self-reference: app",
		},
		{
			"duplicate binding",
			[]protocol.App{store, {Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"store", "store"}}}},
			"duplicate binding app.store",
		},
		{
			"too many bindings",
			manyProviders,
			"app app declares more than 64 bindings",
		},
		{
			"remote binding provider",
			[]protocol.App{{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Remote: &protocol.Remote{URL: "https://api.example.com"}}}},
			"binding provider store cannot be a remote app",
		},
		{
			"mounted binding provider",
			[]protocol.App{{Name: "store", Mount: "/store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}},
			"binding provider store cannot declare a browser mount",
		},
		{
			"binding cycle",
			[]protocol.App{
				{Name: "p1", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Bindings: []string{"p2"}}},
				{Name: "p2", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Bindings: []string{"p1"}}},
			},
			"dependency graph contains a cycle",
		},
		{
			"mixed requires and bindings cycle",
			[]protocol.App{
				{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"store"}}},
				{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true, Requires: []string{"app"}}},
			},
			"dependency graph contains a cycle",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			problems := protocol.Dependencies(tc.apps)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantProblem) }) {
				t.Errorf("problems = %v, want substring %q", problems, tc.wantProblem)
			}
		})
	}
}

func TestBuildRecordBindings(t *testing.T) {
	var sixtyFive []string
	for i := range 65 {
		sixtyFive = append(sixtyFive, fmt.Sprintf("p%d", i))
	}
	for _, tc := range []struct {
		name   string
		record protocol.BuildRecord
		valid  bool
	}{
		{
			"consumer with bindings",
			protocol.BuildRecord{SchemaVersion: 1, AppName: "app", Runtime: protocol.BuildRuntime{Port: 8080, Bindings: []string{"store"}}},
			true,
		},
		{
			"container binding provider",
			protocol.BuildRecord{SchemaVersion: 1, AppName: "store", Runtime: protocol.BuildRuntime{Port: 8080, BindingProvider: true}},
			true,
		},
		{
			"invalid binding name",
			protocol.BuildRecord{SchemaVersion: 1, AppName: "app", Runtime: protocol.BuildRuntime{Port: 8080, Bindings: []string{"BAD"}}},
			false,
		},
		{
			"duplicate binding",
			protocol.BuildRecord{SchemaVersion: 1, AppName: "app", Runtime: protocol.BuildRuntime{Port: 8080, Bindings: []string{"store", "store"}}},
			false,
		},
		{
			"self binding",
			protocol.BuildRecord{SchemaVersion: 1, AppName: "app", Runtime: protocol.BuildRuntime{Port: 8080, Bindings: []string{"app"}}},
			false,
		},
		{
			"more than 64 bindings",
			protocol.BuildRecord{SchemaVersion: 1, AppName: "app", Runtime: protocol.BuildRuntime{Port: 8080, Bindings: sixtyFive}},
			false,
		},
		{
			"remote binding provider",
			protocol.BuildRecord{SchemaVersion: 1, AppName: "store", Runtime: protocol.BuildRuntime{BindingProvider: true, Remote: &protocol.Remote{URL: "https://api.example.com"}}},
			false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.record.Validate(); (err == nil) != tc.valid {
				t.Errorf("Validate() = %v, want valid=%t", err, tc.valid)
			}
		})
	}
}

func TestWritableAppsBindings(t *testing.T) {
	original := []string{"store", "cache"}
	before := []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: original}}}
	writable := protocol.WritableApps(before)
	if !slices.Equal(writable[0].Bindings, []string{"cache", "store"}) {
		t.Fatalf("Bindings = %v, want sorted [cache store]", writable[0].Bindings)
	}
	if !slices.Equal(original, []string{"store", "cache"}) {
		t.Fatalf("WritableApps mutated input slice: %v", original)
	}

	reordered := []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"cache", "store"}}}}
	if changed := protocol.ChangedApps(before, reordered); len(changed) != 0 {
		t.Fatalf("reordered Bindings reported changed: %v", changed)
	}

	added := []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"cache", "queue", "store"}}}}
	if changed := protocol.ChangedApps(before, added); !slices.Equal(changed, []string{"app"}) {
		t.Fatalf("added binding changed = %v, want [app]", changed)
	}

	providerBefore := []protocol.App{{Name: "store"}}
	providerAfter := []protocol.App{{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}}
	if changed := protocol.ChangedApps(providerBefore, providerAfter); !slices.Equal(changed, []string{"store"}) {
		t.Fatalf("toggled BindingProvider changed = %v, want [store]", changed)
	}

	var decoded protocol.App
	if err := json.Unmarshal([]byte(`{"name":"app","bindings":["store"],"bindingProvider":true}`), &decoded); err != nil {
		t.Fatalf("App.UnmarshalJSON rejected bindings/bindingProvider: %v", err)
	}
	if !decoded.BindingProvider || !slices.Equal(decoded.Bindings, []string{"store"}) {
		t.Fatalf("decoded App = %+v", decoded)
	}
}
