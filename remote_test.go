package protocol_test

import (
	"testing"

	"github.com/holon-sh/protocol"
)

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
		"two final dots":  {"OM_BASEURL": {Default: new("https://api.example.com../v1")}},
		"no default":      {"OM_BASEURL": {IsRequired: true}},
		"a secret input":  {"OM_BASEURL": {Default: &https, IsSecret: true}},
	} {
		if (protocol.Remote{URL: "{OM_BASEURL}"}).Validate(env) == nil {
			t.Errorf("accepted {OM_BASEURL} with %s", name)
		}
	}
}
