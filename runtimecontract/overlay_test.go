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
		"HTTPS://Registry.Example:5000/": "https://registry.example:5000",
		"http://127.0.0.1:43210":         "http://127.0.0.1:43210",
		"http://[::1]:5000":              "http://[::1]:5000",
	} {
		if got := runtimecontract.OverlayRegistryOrigin(raw); got == nil || got.String() != want {
			t.Errorf("OverlayRegistryOrigin(%q) = %v, want %s", raw, got, want)
		}
	}
	for _, raw := range []string{
		"ftp://r:5000", "http://:5000", "http://r:", "http://[::1]:", "http://127.0.0.1:65536", "http://127.0.0.1:05000",
		"http://[fe80::1%25ETH0]:5000", "http://u:p@r:5000", "http://r:5000/v2", "http://r:5000//",
		"http://r:5000?", "http://r:5000#", "http://r ",
	} {
		if got := runtimecontract.OverlayRegistryOrigin(raw); got != nil {
			t.Errorf("OverlayRegistryOrigin(%q) = %s, want nil", raw, got)
		}
	}
}

func TestOverlayClaim(t *testing.T) {
	type claim = runtimecontract.OverlayClaim
	rec := func(reg, repo, tag, tok string) runtimecontract.OverlayRecord {
		return runtimecontract.OverlayRecord{Registry: reg, Repository: repo, Tag: tag, Token: tok}
	}
	base := claim{
		Overlay: rec("http://r.local:5000", "holon/u/abc/app", "uid-1", "pull-1"),
		Env: map[string]string{
			runtimecontract.SessionEnv: "demo-1", protocol.OTELServiceNameEnv: "app",
			protocol.OTELResourceAttributesEnv: "service.namespace=holon-s-0123456789abcdef0123,holon.session=demo-1",
		},
	}
	env := func(k, v string) claim {
		m := maps.Clone(base.Env)
		m[k] = v
		return claim{Overlay: base.Overlay, Env: m}
	}
	encoded, err := runtimecontract.EncodeOverlayClaim(base)
	if err != nil {
		t.Fatalf("EncodeOverlayClaim: %v", err)
	}
	if parsed, err := runtimecontract.ParseOverlayClaim(encoded); err != nil || parsed.Overlay != base.Overlay || !maps.Equal(parsed.Env, base.Env) {
		t.Fatalf("ParseOverlayClaim = %+v, %v, want %+v", parsed, err, base)
	}
	if !base.SameBinding(claim{Overlay: rec("HTTP://R.LOCAL:5000/", base.Overlay.Repository, base.Overlay.Tag, "pull-2"), Env: base.Env}) {
		t.Fatal("SameBinding rejected renewed token and normalized registry")
	}
	for _, other := range []claim{
		{Overlay: rec("http://other:5000", base.Overlay.Repository, base.Overlay.Tag, "x"), Env: base.Env},
		{Overlay: rec(base.Overlay.Registry, "holon/u/abc/other", base.Overlay.Tag, "x"), Env: base.Env},
		{Overlay: rec(base.Overlay.Registry, base.Overlay.Repository, "uid-2", "x"), Env: base.Env},
		env(runtimecontract.SessionEnv, "demo-2"), {Overlay: base.Overlay},
	} {
		if base.SameBinding(other) {
			t.Errorf("SameBinding matched %+v", other)
		}
	}
	for _, bad := range []claim{
		{Overlay: rec("http://r:5000/v2", "a/b", "t", "x")}, {Overlay: rec("http://r:5000", "Bad/Repo", "t", "x")},
		{Overlay: rec("http://r:5000", "a/b", "../other", "x")}, {Overlay: rec("http://r:5000", "a/b", "t", "")},
		{Overlay: rec("http://r:5000", "a/b", "t", "a\nb")}, {Overlay: rec("http://r:5000", "a/b", "t", "a\vb")},
		{Overlay: rec("http://r:5000", "a/b", "t", "x\xff")}, {Overlay: rec("http://r:5000", "a/b", "t", strings.Repeat("a", 16<<10))},
		env("LD_PRELOAD", "/tmp/x.so"), env(runtimecontract.SessionEnv, protocol.ProductionName),
		env(protocol.OTELServiceNameEnv, "Bad_App"), env(protocol.OTELResourceAttributesEnv, ""),
		env(protocol.OTELResourceAttributesEnv, "a=1\nb=2"), env(protocol.OTELResourceAttributesEnv, "a=x\xff"),
	} {
		if _, err := runtimecontract.EncodeOverlayClaim(bad); err == nil {
			t.Errorf("EncodeOverlayClaim(%+v) succeeded", bad)
		}
	}
	rawJSON := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	const ok = `"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"xy"}`
	for _, raw := range []string{
		"", base64.URLEncoding.EncodeToString([]byte("{" + ok + "}")), rawJSON("{" + ok + `,"extra":1}`),
		rawJSON("{" + ok + `,"env":null}`), rawJSON(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"../other","token":"x"}}`),
		rawJSON(`{"overlay":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"a\fb"}}`), strings.Repeat("a", (16<<10)+1),
	} {
		if _, err := runtimecontract.ParseOverlayClaim(raw); err == nil {
			t.Errorf("ParseOverlayClaim(%q) succeeded", raw)
		}
	}
}
