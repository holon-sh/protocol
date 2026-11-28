package toolcall_test

import (
	"encoding/json"
	"encoding/json/jsontext"
	"os"
	"testing"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/toolcall"
)

func TestCases(t *testing.T) {
	data, err := os.ReadFile("cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Description string         `json:"description"`
		Call        jsontext.Value `json:"call"`
		Valid       bool           `json:"valid"`
	}
	if err := protocol.DecodeJSONStrict(data, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.Description, func(t *testing.T) {
			var call toolcall.Call
			err := json.Unmarshal(c.Call, &call)
			if (err == nil) != c.Valid {
				t.Fatalf("Unmarshal(%s) = %v, want valid %t", c.Call, err, c.Valid)
			}
			if !c.Valid {
				return
			}
			var want struct{ App, Name string }
			if err := json.Unmarshal(c.Call, &want); err != nil {
				t.Fatal(err)
			}
			if call.App != want.App || call.Name != want.Name {
				t.Fatalf("Unmarshal(%s) = %+v", c.Call, call)
			}
		})
	}
}
