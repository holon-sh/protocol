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
		"HTTPS://Registry.Example:5000/":         "https://registry.example:5000",
		"http://127.0.0.1:43210":                 "http://127.0.0.1:43210",
		"http://[::1]:5000":                      "http://[::1]:5000",
		"ftp://registry.example:5000":            "",
		"http://:5000":                           "",
		"http://registry.example:":               "",
		"http://127.0.0.1:65536":                 "",
		"http://127.0.0.1:05000":                 "",
		"http://[fe80::1%25ETH0]:5000":           "",
		"http://user:pass@registry.example:5000": "",
		"http://registry.example:5000/v2":        "",
		"http://registry.example:5000//":         "",
		"http://registry.example:5000?":          "",
		"http://registry.example:5000#":          "",
		"http://registry.example ":               "",
	} {
		var got string
		if u := runtimecontract.OverlayRegistryOrigin(raw); u != nil {
			got = u.String()
		}
		if got != want {
			t.Errorf("OverlayRegistryOrigin(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestOverlayClaim(t *testing.T) {
	type claim = runtimecontract.OverlayClaim
	base := claim{
		Overlay: runtimecontract.OverlayRecord{
			Registry: "http://registry.holon-system.svc.cluster.local:5000", Repository: "holon/u/abc/my-app", Tag: "session-uid-1", Token: "pull-token-1",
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
	if err != nil || parsed.Overlay != base.Overlay || !maps.Equal(parsed.Env, base.Env) {
		t.Fatalf("ParseOverlayClaim = %+v, %v, want %+v", parsed, err, base)
	}
	with := func(edit func(*claim)) claim {
		c := base
		c.Env = maps.Clone(base.Env)
		edit(&c)
		return c
	}
	if !parsed.SameBinding(with(func(c *claim) {
		c.Overlay.Registry, c.Overlay.Token = "HTTP://REGISTRY.HOLON-SYSTEM.SVC.CLUSTER.LOCAL:5000/", "pull-token-2"
	})) {
		t.Fatal("SameBinding rejected renewed token and normalized registry")
	}
	for name, edit := range map[string]func(*claim){
		"registry":   func(c *claim) { c.Overlay.Registry = "http://other:5000" },
		"repository": func(c *claim) { c.Overlay.Repository = "holon/u/abc/other" },
		"tag":        func(c *claim) { c.Overlay.Tag = "session-uid-2" },
		"env value":  func(c *claim) { c.Env[runtimecontract.SessionEnv] = "demo-2" },
		"env keys":   func(c *claim) { c.Env = nil },
	} {
		if parsed.SameBinding(with(edit)) {
			t.Errorf("SameBinding matched different %s", name)
		}
	}
	for name, edit := range map[string]func(*claim){
		"invalid registry":      func(c *claim) { c.Overlay.Registry = "http://registry:5000/v2" },
		"invalid repository":    func(c *claim) { c.Overlay.Repository = "Holon/App" },
		"path traversal tag":    func(c *claim) { c.Overlay.Tag = "../other" },
		"empty token":           func(c *claim) { c.Overlay.Token = "" },
		"token with whitespace": func(c *claim) { c.Overlay.Token = "a\nb" },
		"invalid utf8 token":    func(c *claim) { c.Overlay.Token = "x\xff" },
		"disallowed env key":    func(c *claim) { c.Env["LD_PRELOAD"] = "/tmp/x.so" },
		"invalid session name":  func(c *claim) { c.Env[runtimecontract.SessionEnv] = protocol.ProductionName },
		"invalid app name":      func(c *claim) { c.Env[protocol.OTELServiceNameEnv] = "Bad_App" },
		"empty otel attrs":      func(c *claim) { c.Env[protocol.OTELResourceAttributesEnv] = "" },
		"newline otel attrs":    func(c *claim) { c.Env[protocol.OTELResourceAttributesEnv] = "a=1\nb=2" },
		"invalid utf8 attrs":    func(c *claim) { c.Env[protocol.OTELResourceAttributesEnv] = "a=x\xff" },
		"oversized claim":       func(c *claim) { c.Overlay.Token = strings.Repeat("a", 16<<10) },
	} {
		if _, err := runtimecontract.EncodeOverlayClaim(with(edit)); err == nil {
			t.Errorf("%s: EncodeOverlayClaim succeeded, want error", name)
		}
	}
	rawJSON := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for name, raw := range map[string]string{
		"empty":         "",
		"padded base64": base64.URLEncoding.EncodeToString([]byte(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"xy"}}`)),
		"unknown field": rawJSON(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"x"},"extra":1}`),
		"null env":      rawJSON(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"x"},"env":null}`),
		"invalid claim": rawJSON(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"../other","token":"x"}}`),
		"oversized raw": strings.Repeat("a", (16<<10)+1),
	} {
		if _, err := runtimecontract.ParseOverlayClaim(raw); err == nil {
			t.Errorf("%s: ParseOverlayClaim succeeded, want error", name)
		}
	}
}
