package toolcall_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/holon-sh/protocol/toolcall"
)

func TestCall(t *testing.T) {
	app, tool := strings.Repeat("a", 49), strings.Repeat("a", 1024)
	for _, test := range []struct{ name, call, app, tool string }{
		{"a call", `{"app":"reports","name":"send_digest","arguments":{"channel":"C1","thread":null}}`, "reports", "send_digest"},
		{"an app name of 49 characters and a tool name of 1024 bytes", `{"app":"` + app + `","name":"` + tool + `","arguments":{}}`, app, tool},
		{name: "an app name with capitals", call: `{"app":"Reports","name":"send_digest","arguments":{}}`},
		{name: "an app name of 50 characters", call: `{"app":"` + app + `a","name":"send_digest","arguments":{}}`},
		{name: "a reserved app name", call: `{"app":"mcp","name":"send_digest","arguments":{}}`},
		{name: "an empty tool name", call: `{"app":"reports","name":"","arguments":{}}`},
		{name: "a tool name of 1025 bytes", call: `{"app":"reports","name":"` + tool + `a","arguments":{}}`},
		{name: "a tool name with a line break", call: `{"app":"reports","name":"send\ndigest","arguments":{}}`},
		{name: "a member beyond app, name and arguments", call: `{"app":"reports","name":"send_digest","arguments":{},"meta":{}}`},
		{name: "no arguments member", call: `{"app":"reports","name":"send_digest"}`},
		{name: "null arguments", call: `{"app":"reports","name":"send_digest","arguments":null}`},
		{name: "arguments that are not an object", call: `{"app":"reports","name":"send_digest","arguments":[]}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var call toolcall.Call
			if err := json.Unmarshal([]byte(test.call), &call); (err == nil) != (test.app != "") || call.App != test.app || call.Name != test.tool {
				t.Fatalf("Unmarshal(%s) = %+v, %v", test.call, call, err)
			}
		})
	}
}
