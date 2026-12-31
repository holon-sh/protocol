package protocol_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestValidNames(t *testing.T) {
	hex := strings.Repeat("0123456789abcdef", 4)
	for _, tc := range []struct {
		name           string
		valid          func(string) bool
		accept, reject []string
	}{
		{
			"app", protocol.ValidAppName,
			[]string{"digest", "my-app", strings.Repeat("b", 49)},
			[]string{"", "api", "../bad", "Digest", " digest", strings.Repeat("b", 50)},
		},
		{
			"session", protocol.ValidSessionName,
			[]string{"pr-42", strings.Repeat("a", 63)},
			[]string{"", protocol.ProductionName, "admin", "auth", "console", "dev", "UPPER", "pr-42 ", strings.Repeat("a", 64)},
		},
		{
			"digest", protocol.ValidDigest,
			[]string{"sha256:" + hex},
			[]string{"sha256:" + strings.ToUpper(hex), "sha512:" + hex + hex, "sha256:" + hex[:63], hex},
		},
		{
			"repository", protocol.ValidRepository,
			[]string{"holon/upload/echo", "a.b_c__d-e", strings.Repeat("a", 255)},
			[]string{"", "Holon/echo", "holon//echo", "echo:tag", "echo@sha256:" + hex, strings.Repeat("a", 256)},
		},
		{
			"repository prefix", protocol.ValidImageRepositoryPrefix,
			[]string{"", "ghcr.io/holon", "localhost:5000/holon", "Registry/holon", "docker.io/holon", "[::1]:5000/a/b"},
			[]string{"holon/images", "ghcr.io", "docker.io", "index.docker.io/holon", "ghcr.io/holon:tag", "ghcr.io/Holon"},
		},
		{
			"digest image", protocol.IsValidDigestImage,
			[]string{"ghcr.io/holon/echo@sha256:" + hex, "localhost:5000/echo:v1@sha256:" + hex, "docker.io/library/echo@sha256:" + hex},
			[]string{"ghcr.io/holon/echo", "ghcr.io/holon/echo:v1", "holon/echo@sha256:" + hex, "docker.io/echo@sha256:" + hex, "ghcr.io/echo@sha512:" + hex + hex, "ghcr.io/echo@sha256:" + strings.ToUpper(hex)},
		},
		{
			"environment name", protocol.ValidEnvName,
			[]string{"API_KEY", "MCP_URL", "PEER_MCP_URL_SUFFIX", "PEER_MCP_TOKEN"},
			[]string{protocol.PlatformEnv, "HOLON_ANYTHING", protocol.DependencyEnvName("peer"), "ANY_MCP_URL", protocol.OTELServiceNameEnv},
		},
		{
			"remote header", protocol.ValidRemoteHeader,
			[]string{"x-api-key", "Authorization", "x_api_key"},
			[]string{"", "x api", "étag", "X-Api-\u212Aey", "x-holon-tenant", "Mcp-Session-Id", "Content-Type", "cookie"},
		},
		{
			"egress address", func(host string) bool { _, err := protocol.NormalizeEgressHost(host); return err == nil },
			[]string{"1.1.1.1", "2606:4700:4700::1111"},
			[]string{"10.0.12.34", "100.64.0.1", "fd00::1", "198.18.0.1", "169.254.169.254"},
		},
		{
			"toolchain", protocol.ValidToolchain,
			[]string{protocol.ToolchainGo, protocol.ToolchainPyNode},
			[]string{"", "rust", "Go"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, value := range tc.accept {
				if !tc.valid(value) {
					t.Errorf("rejected %q", value)
				}
			}
			for _, value := range tc.reject {
				if tc.valid(value) {
					t.Errorf("accepted %q", value)
				}
			}
		})
	}
}

func TestEgressEndpoints(t *testing.T) {
	policy := protocol.Egress{
		{Host: "api.example.com", Ports: []int32{80, 443}},
		{Host: "2606:4700:4700::1111", Ports: []int32{443}},
		{Host: "{API_HOST}", Ports: []int32{8443}},
	}
	want := []string{"api.example.com:80", "api.example.com:443", "[2606:4700:4700::1111]:443", "{API_HOST}:8443"}
	if got := policy.Endpoints(); !slices.Equal(got, want) {
		t.Fatalf("Endpoints() = %q, want %q", got, want)
	}
}

func TestAppToolchainJSON(t *testing.T) {
	for raw, wantErr := range map[string]bool{
		`{"name":"demo","source":true,"toolchain":"go"}`:                                                    false,
		`{"name":"demo","source":true,"toolchain":"py-node"}`:                                               false,
		`{"name":"demo","source":true}`:                                                                     false,
		`{"name":"demo","image":"ghcr.io/holon/a@sha256:` + strings.Repeat("a", 64) + `","toolchain":"go"}`: true,
		`{"name":"demo","source":true,"toolchain":"rust"}`:                                                  true,
	} {
		var app protocol.App
		if err := json.Unmarshal([]byte(raw), &app); (err != nil) != wantErr {
			t.Errorf("unmarshal %s: err=%v, wantErr=%v", raw, err, wantErr)
		}
	}
}

func TestAppJSONIgnoresRemovedSettings(t *testing.T) {
	var app, stored protocol.App
	if err := json.Unmarshal([]byte(`{"name":"demo","port":3000,"requires":["crm"]}`), &app); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"name":"demo","port":3000,"requires":["crm"],"binding":true,"reach":"person"}`), &stored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stored, app) {
		t.Errorf("got %+v, want %+v", stored, app)
	}
	if err := json.Unmarshal([]byte(`{"name":"demo","reaches":"person"}`), &app); err == nil || !strings.HasPrefix(err.Error(), "app demo: ") {
		t.Errorf("an unknown setting: %v", err)
	}
}
