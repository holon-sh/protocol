package runtimecontract_test

import (
	"encoding/base64"
	"maps"
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/runtimecontract"
)

func TestOverlayRecordLocation(t *testing.T) {
	valid := runtimecontract.OverlayRecord{Registry: "https://registry.example", Repository: "upload/app", Tag: "session-uid", Token: "t"}
	if got, want := valid.Location().String(), "https://registry.example/v2/upload/app"; got != want {
		t.Fatalf("Location() = %s, want %s", got, want)
	}
	for name, change := range map[string]func(*runtimecontract.OverlayRecord){
		"registry without host": func(r *runtimecontract.OverlayRecord) { r.Registry = "https://" },
		"registry scheme":       func(r *runtimecontract.OverlayRecord) { r.Registry = "ftp://registry.example" },
		"repository":            func(r *runtimecontract.OverlayRecord) { r.Repository = "" },
		"tag":                   func(r *runtimecontract.OverlayRecord) { r.Tag = "" },
		"token":                 func(r *runtimecontract.OverlayRecord) { r.Token = "" },
	} {
		record := valid
		change(&record)
		if record.Location() != nil {
			t.Errorf("%s: Location() = %s, want nil", name, record.Location())
		}
	}
}

func TestOverlayRegistryOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"http://registry.holon-system.svc.cluster.local:5000": "http://registry.holon-system.svc.cluster.local:5000",
		"HTTPS://Registry.Example:5000/":                      "https://registry.example:5000",
		"http://127.0.0.1:43210":                              "http://127.0.0.1:43210",
		"http://[::1]:5000":                                   "http://[::1]:5000",
		"ftp://registry.example:5000":                         "",
		"http://":                                             "",
		"http://:5000":                                        "",
		"http://registry.example:":                            "",
		"http://127.0.0.1:0":                                  "",
		"http://127.0.0.1:65536":                              "",
		"http://127.0.0.1:05000":                              "",
		"http://[fe80::1%25ETH0]:5000":                        "",
		"http://user:pass@registry.example:5000":              "",
		"http://registry.example:5000/v2":                     "",
		"http://registry.example:5000?a=1":                    "",
		"http://registry.example:5000?":                       "",
		"http://registry.example:5000#frag":                   "",
		"http://registry.example:5000#":                       "",
		"http://registry.example ":                            "",
	} {
		got := runtimecontract.OverlayRegistryOrigin(raw)
		if want == "" && got != nil {
			t.Errorf("OverlayRegistryOrigin(%q) = %s, want nil", raw, got)
		}
		if want != "" && (got == nil || got.String() != want) {
			t.Errorf("OverlayRegistryOrigin(%q) = %v, want %s", raw, got, want)
		}
	}
}

func TestOverlayClaim(t *testing.T) {
	base := runtimecontract.OverlayClaim{
		Overlay: runtimecontract.OverlayRecord{
			Registry:   "http://registry.holon-system.svc.cluster.local:5000",
			Repository: "holon/u/abc/my-app",
			Tag:        "session-uid-1",
			Token:      "pull-token-1",
		},
		Env: map[string]string{
			runtimecontract.SessionEnv:         "demo-1",
			protocol.OTELServiceNameEnv:        "my-app",
			protocol.OTELResourceAttributesEnv: "service.namespace=holon-s-0123456789abcdef0123,holon.session=demo-1",
		},
	}

	encoded, err := runtimecontract.EncodeOverlayClaim(base)
	if err != nil {
		t.Fatalf("EncodeOverlayClaim: %v", err)
	}
	parsed, err := runtimecontract.ParseOverlayClaim(encoded)
	if err != nil {
		t.Fatalf("ParseOverlayClaim: %v", err)
	}
	if parsed.Overlay != base.Overlay || !maps.Equal(parsed.Env, base.Env) {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", parsed, base)
	}

	renewed := base
	renewed.Overlay.Registry = "HTTP://REGISTRY.HOLON-SYSTEM.SVC.CLUSTER.LOCAL:5000/"
	renewed.Overlay.Token = "pull-token-2"
	if !parsed.SameBinding(renewed) {
		t.Fatal("SameBinding rejected renewed token and normalized registry")
	}

	for name, mutate := range map[string]func(*runtimecontract.OverlayClaim){
		"different registry":   func(c *runtimecontract.OverlayClaim) { c.Overlay.Registry = "http://other:5000" },
		"different repository": func(c *runtimecontract.OverlayClaim) { c.Overlay.Repository = "holon/u/abc/other" },
		"different tag":        func(c *runtimecontract.OverlayClaim) { c.Overlay.Tag = "session-uid-2" },
		"different env value":  func(c *runtimecontract.OverlayClaim) { c.Env = map[string]string{runtimecontract.SessionEnv: "demo-2"} },
		"missing env":          func(c *runtimecontract.OverlayClaim) { c.Env = nil },
	} {
		other := base
		other.Env = maps.Clone(base.Env)
		mutate(&other)
		if parsed.SameBinding(other) {
			t.Errorf("SameBinding matched %s", name)
		}
	}

	for name, mutate := range map[string]func(*runtimecontract.OverlayClaim){
		"invalid registry":      func(c *runtimecontract.OverlayClaim) { c.Overlay.Registry = "http://registry:5000/v2" },
		"invalid repository":    func(c *runtimecontract.OverlayClaim) { c.Overlay.Repository = "Holon/App" },
		"path traversal tag":    func(c *runtimecontract.OverlayClaim) { c.Overlay.Tag = "../other" },
		"empty token":           func(c *runtimecontract.OverlayClaim) { c.Overlay.Token = "" },
		"token with whitespace": func(c *runtimecontract.OverlayClaim) { c.Overlay.Token = "a\nb" },
		"invalid utf8 token":    func(c *runtimecontract.OverlayClaim) { c.Overlay.Token = "x\xff" },
		"disallowed env key":    func(c *runtimecontract.OverlayClaim) { c.Env["LD_PRELOAD"] = "/tmp/x.so" },
		"invalid session name":  func(c *runtimecontract.OverlayClaim) { c.Env[runtimecontract.SessionEnv] = protocol.ProductionName },
		"invalid app name":      func(c *runtimecontract.OverlayClaim) { c.Env[protocol.OTELServiceNameEnv] = "Bad_App" },
		"empty otel attrs":      func(c *runtimecontract.OverlayClaim) { c.Env[protocol.OTELResourceAttributesEnv] = "" },
		"newline otel attrs":    func(c *runtimecontract.OverlayClaim) { c.Env[protocol.OTELResourceAttributesEnv] = "a=1\nb=2" },
		"invalid utf8 attrs":    func(c *runtimecontract.OverlayClaim) { c.Env[protocol.OTELResourceAttributesEnv] = "a=x\xff" },
		"oversized claim":       func(c *runtimecontract.OverlayClaim) { c.Overlay.Token = strings.Repeat("a", 16<<10) },
	} {
		invalid := base
		invalid.Env = maps.Clone(base.Env)
		mutate(&invalid)
		if _, err := runtimecontract.EncodeOverlayClaim(invalid); err == nil {
			t.Errorf("%s: EncodeOverlayClaim succeeded, want error", name)
		}
	}

	rawJSON := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, raw := range map[string]string{
		"empty":          "",
		"padded base64":  base64.URLEncoding.EncodeToString([]byte(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"xy"}}`)),
		"invalid base64": "***",
		"unknown field":  rawJSON(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"x"},"extra":1}`),
		"null env":       rawJSON(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"x"},"env":null}`),
		"invalid claim":  rawJSON(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"../other","token":"x"}}`),
		"oversized raw":  strings.Repeat("a", (16<<10)+1),
	} {
		if _, err := runtimecontract.ParseOverlayClaim(raw); err == nil {
			t.Errorf("%s: ParseOverlayClaim succeeded, want error", name)
		}
	}
}
