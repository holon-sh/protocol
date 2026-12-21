package protocol_test

import (
	"fmt"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestBuildRecordBindings(t *testing.T) {
	sixtyFive := make([]string, 65)
	for i := range sixtyFive {
		sixtyFive[i] = fmt.Sprintf("p%d", i)
	}
	rec := func(rt protocol.BuildRuntime) protocol.BuildRecord {
		return protocol.BuildRecord{SchemaVersion: 1, AppName: "app", Runtime: rt}
	}
	for _, tc := range []struct {
		name   string
		record protocol.BuildRecord
		valid  bool
	}{
		{"consumer with bindings", rec(protocol.BuildRuntime{Port: 8080, Bindings: []string{"store"}}), true},
		{"container binding provider", rec(protocol.BuildRuntime{Port: 8080, BindingProvider: true}), true},
		{"invalid binding name", rec(protocol.BuildRuntime{Port: 8080, Bindings: []string{"BAD"}}), false},
		{"duplicate binding", rec(protocol.BuildRuntime{Port: 8080, Bindings: []string{"store", "store"}}), false},
		{"self binding", rec(protocol.BuildRuntime{Port: 8080, Bindings: []string{"app"}}), false},
		{"more than 64 bindings", rec(protocol.BuildRuntime{Port: 8080, Bindings: sixtyFive}), false},
		{"remote binding provider", rec(protocol.BuildRuntime{BindingProvider: true, Remote: &protocol.Remote{URL: "https://api.example.com"}}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.record.Validate(); (err == nil) != tc.valid {
				t.Errorf("Validate() = %v, want valid=%t", err, tc.valid)
			}
		})
	}
}
