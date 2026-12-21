package protocol_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestBindingNormalize(t *testing.T) {
	input := protocol.Binding{
		Env: map[string]string{"DATABASE_URL": "postgresql://user:pass@db.example.com:5432/app"},
		Egress: protocol.Egress{
			{Host: "DB.Example.COM.", Ports: []int32{6432, 5432, 5432}},
			{Host: "::ffff:1.1.1.1", Ports: []int32{443}},
		},
	}
	got, err := input.Normalize()
	if err != nil || input.Validate() != nil {
		t.Fatalf("valid binding rejected: %v", err)
	}
	want := protocol.Egress{{Host: "1.1.1.1", Ports: []int32{443}}, {Host: "db.example.com", Ports: []int32{5432, 6432}}}
	if !slices.EqualFunc(got.Egress, want, func(a, b protocol.EgressDestination) bool {
		return a.Host == b.Host && slices.Equal(a.Ports, b.Ports)
	}) {
		t.Fatalf("egress = %+v, want %+v", got.Egress, want)
	}
	input.Env["DATABASE_URL"] = "mutated"
	if got.Env["DATABASE_URL"] == "mutated" {
		t.Fatal("Normalize did not clone Env")
	}
	if _, err := (protocol.Binding{}).Normalize(); err != nil {
		t.Fatalf("empty binding rejected: %v", err)
	}

	for _, tc := range []struct {
		name    string
		binding protocol.Binding
	}{
		{"reserved platform env", protocol.Binding{Env: map[string]string{protocol.PlatformEnv: "0"}}},
		{"reserved HOST env", protocol.Binding{Env: map[string]string{"HOST": "127.0.0.1"}}},
		{"reserved PORT env", protocol.Binding{Env: map[string]string{"PORT": "9000"}}},
		{"multiline env value", protocol.Binding{Env: map[string]string{"DATABASE_URL": "a\nb"}}},
		{"templated egress host", protocol.Binding{Egress: protocol.Egress{{Host: "{DATABASE_HOST}", Ports: []int32{5432}}}}},
		{"partial template egress host", protocol.Binding{Egress: protocol.Egress{{Host: "db.{DOMAIN}.com", Ports: []int32{5432}}}}},
		{"private egress IP", protocol.Binding{Egress: protocol.Egress{{Host: "10.0.0.1", Ports: []int32{5432}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.binding.Validate() == nil {
				t.Errorf("accepted invalid binding %+v", tc.binding)
			}
		})
	}
}

func TestWritableAppsBindings(t *testing.T) {
	original := []string{"store", "cache"}
	before := []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: original}}}
	writable := protocol.WritableApps(before)
	if !slices.Equal(writable[0].Bindings, []string{"cache", "store"}) || !slices.Equal(original, []string{"store", "cache"}) {
		t.Fatalf("WritableApps = %v, original = %v", writable[0].Bindings, original)
	}
	reordered := []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"cache", "store"}}}}
	added := []protocol.App{{Name: "app", BuildRuntime: protocol.BuildRuntime{Bindings: []string{"cache", "queue", "store"}}}}
	if len(protocol.ChangedApps(before, reordered)) != 0 || !slices.Equal(protocol.ChangedApps(before, added), []string{"app"}) {
		t.Fatal("ChangedApps did not normalize binding order or detect binding change")
	}
	if !slices.Equal(protocol.ChangedApps([]protocol.App{{Name: "store"}}, []protocol.App{{Name: "store", BuildRuntime: protocol.BuildRuntime{BindingProvider: true}}}), []string{"store"}) {
		t.Fatal("ChangedApps did not detect BindingProvider change")
	}
	var decoded protocol.App
	if err := json.Unmarshal([]byte(`{"name":"app","bindings":["store"],"bindingProvider":true}`), &decoded); err != nil || !decoded.BindingProvider || !slices.Equal(decoded.Bindings, []string{"store"}) {
		t.Fatalf("App.UnmarshalJSON = %+v, err=%v", decoded, err)
	}
}
