package protocol_test

import (
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestRemoteHeaderContract(t *testing.T) {
	for _, name := range []string{"x-api-key", "Authorization", "x_api_key"} {
		if !protocol.ValidRemoteHeader(name) {
			t.Errorf("rejected %q", name)
		}
	}
	for _, name := range []string{"", "x api", "étag", "x-holon-tenant", "Mcp-Session-Id", "Content-Type", "cookie"} {
		if protocol.ValidRemoteHeader(name) {
			t.Errorf("accepted %q", name)
		}
	}
}

func TestOpenAPIRemoteBuildContract(t *testing.T) {
	model := "holon/upload/pokeapi@sha256:" + strings.Repeat("0123456789abcdef", 4)
	build := func(port int32, remote protocol.Remote) protocol.BuildRecord {
		return protocol.BuildRecord{SchemaVersion: 1, AppName: "pokeapi", Runtime: protocol.BuildRuntime{Port: port, Remote: &remote}}
	}
	if err := build(0, protocol.Remote{URL: "https://pokeapi.co", OpenAPI: model}).Validate(); err != nil {
		t.Fatalf("rejected an OpenAPI build: %v", err)
	}
	for name, record := range map[string]protocol.BuildRecord{
		"a port":         build(3000, protocol.Remote{URL: "https://pokeapi.co", OpenAPI: model}),
		"a tagged model": build(0, protocol.Remote{URL: "https://pokeapi.co", OpenAPI: "holon/upload/pokeapi:latest"}),
		"headers":        build(0, protocol.Remote{URL: "https://pokeapi.co", OpenAPI: model, Headers: map[string]string{"x-api-key": "key"}}),
	} {
		if record.Validate() == nil {
			t.Errorf("accepted a remote build with %s", name)
		}
	}
}

func TestRemoteBaseURLPlaceholderValidation(t *testing.T) {
	https := "https://api.example.com/v1"
	httpURL := "http://api.example.com/v1"
	if err := (protocol.Remote{URL: "{OM_BASEURL}"}).Validate(map[string]protocol.Input{
		"OM_BASEURL": {Default: &https},
	}); err != nil {
		t.Fatalf("rejected a templated HTTPS base URL: %v", err)
	}
	for name, env := range map[string]map[string]protocol.Input{
		"an HTTP default": {"OM_BASEURL": {Default: &httpURL}},
		"no default":      {"OM_BASEURL": {IsRequired: true}},
		"a secret input":  {"OM_BASEURL": {Default: &https, IsSecret: true}},
	} {
		if (protocol.Remote{URL: "{OM_BASEURL}"}).Validate(env) == nil {
			t.Errorf("accepted {OM_BASEURL} with %s", name)
		}
	}
}
