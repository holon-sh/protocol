package runtimecontract_test

import (
	"encoding/base64"
	"maps"
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/runtimecontract"
)

func TestCheckpointRecordLocation(t *testing.T) {
	valid := runtimecontract.CheckpointRecord{Registry: "https://registry.example", Repository: "upload/app", Tag: "session-uid", Token: "t"}
	if got, want := valid.Location().String(), "https://registry.example/v2/upload/app"; got != want {
		t.Fatalf("Location() = %s, want %s", got, want)
	}
	for name, change := range map[string]func(*runtimecontract.CheckpointRecord){
		"registry without host": func(r *runtimecontract.CheckpointRecord) { r.Registry = "https://" },
		"registry scheme":       func(r *runtimecontract.CheckpointRecord) { r.Registry = "ftp://registry.example" },
		"repository":            func(r *runtimecontract.CheckpointRecord) { r.Repository = "" },
		"tag":                   func(r *runtimecontract.CheckpointRecord) { r.Tag = "" },
		"token":                 func(r *runtimecontract.CheckpointRecord) { r.Token = "" },
	} {
		record := valid
		change(&record)
		if record.Location() != nil {
			t.Errorf("%s: Location() = %s, want nil", name, record.Location())
		}
	}
}

func TestCheckpointRegistryOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"HTTPS://Registry.Example:5000/": "https://registry.example:5000",
		"http://127.0.0.1:43210":         "http://127.0.0.1:43210",
		"http://[::1]:5000":              "http://[::1]:5000",
	} {
		if got := runtimecontract.CheckpointRegistryOrigin(raw); got == nil || got.String() != want {
			t.Errorf("CheckpointRegistryOrigin(%q) = %v, want %s", raw, got, want)
		}
	}
	for _, raw := range []string{
		"ftp://r:5000", "http://:5000", "http://r:", "http://[::1]:", "http://127.0.0.1:65536", "http://127.0.0.1:05000",
		"http://[fe80::1%25ETH0]:5000", "http://u:p@r:5000", "http://r:5000/v2", "http://r:5000//",
		"http://r:5000?", "http://r:5000#", "http://r ",
	} {
		if got := runtimecontract.CheckpointRegistryOrigin(raw); got != nil {
			t.Errorf("CheckpointRegistryOrigin(%q) = %s, want nil", raw, got)
		}
	}
}

func TestCheckpointClaim(t *testing.T) {
	type claim = runtimecontract.CheckpointClaim
	rec := func(reg, repo, tag, tok string) runtimecontract.CheckpointRecord {
		return runtimecontract.CheckpointRecord{Registry: reg, Repository: repo, Tag: tag, Token: tok}
	}
	base := claim{
		Checkpoint: rec("http://r.local:5000", "holon/u/abc/app", "uid-1", "pull-1"),
		Env: map[string]string{
			runtimecontract.SessionEnv: "demo-1", protocol.OTELServiceNameEnv: "app",
			protocol.OTELResourceAttributesEnv: "service.namespace=holon-s-0123456789abcdef0123,holon.session=demo-1",
		},
	}
	env := func(k, v string) claim {
		m := maps.Clone(base.Env)
		m[k] = v
		return claim{Checkpoint: base.Checkpoint, Env: m}
	}
	encoded, err := runtimecontract.EncodeCheckpointClaim(base)
	if parsed, perr := runtimecontract.ParseCheckpointClaim(encoded); err != nil || perr != nil || parsed.Checkpoint != base.Checkpoint || !maps.Equal(parsed.Env, base.Env) {
		t.Fatalf("round-trip = %+v (%v / %v), want %+v", parsed, err, perr, base)
	}
	if !base.SameBinding(claim{Checkpoint: rec("HTTP://R.LOCAL:5000/", base.Checkpoint.Repository, base.Checkpoint.Tag, "pull-2"), Env: base.Env}) {
		t.Fatal("SameBinding rejected renewed token and normalized registry")
	}
	for _, other := range []claim{
		{Checkpoint: rec("http://other:5000", base.Checkpoint.Repository, base.Checkpoint.Tag, "x"), Env: base.Env},
		{Checkpoint: rec(base.Checkpoint.Registry, "holon/u/abc/other", base.Checkpoint.Tag, "x"), Env: base.Env},
		{Checkpoint: rec(base.Checkpoint.Registry, base.Checkpoint.Repository, "uid-2", "x"), Env: base.Env},
		env(runtimecontract.SessionEnv, "demo-2"), {Checkpoint: base.Checkpoint},
	} {
		if base.SameBinding(other) {
			t.Errorf("SameBinding matched %+v", other)
		}
	}
	for _, bad := range []claim{
		{Checkpoint: rec("http://r:5000/v2", "a/b", "t", "x")}, {Checkpoint: rec("http://r:5000", "Bad/Repo", "t", "x")},
		{Checkpoint: rec("http://r:5000", "a/b", "../other", "x")}, {Checkpoint: rec("http://r:5000", "a/b", "t", "")},
		{Checkpoint: rec("http://r:5000", "a/b", "t", "a\nb")}, {Checkpoint: rec("http://r:5000", "a/b", "t", "a\vb")},
		{Checkpoint: rec("http://r:5000", "a/b", "t", "x\xff")}, {Checkpoint: rec("http://r:5000", "a/b", "t", strings.Repeat("a", 16<<10))},
		env("LD_PRELOAD", "/tmp/x.so"), env(runtimecontract.SessionEnv, protocol.ProductionName),
		env(protocol.OTELServiceNameEnv, "Bad_App"), env(protocol.OTELResourceAttributesEnv, ""),
		env(protocol.OTELResourceAttributesEnv, "a=1\nb=2"), env(protocol.OTELResourceAttributesEnv, "a=x\xff"),
	} {
		if _, err := runtimecontract.EncodeCheckpointClaim(bad); err == nil {
			t.Errorf("EncodeCheckpointClaim(%+v) succeeded", bad)
		}
	}
	rawJSON := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	const ok = `"checkpoint":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"xy"}`
	for _, raw := range []string{
		"", base64.URLEncoding.EncodeToString([]byte("{" + ok + "}")), rawJSON("{" + ok + `,"extra":1}`),
		rawJSON("{" + ok + `,"env":null}`), rawJSON(`{"checkpoint":{"registry":"http://r:5000","repository":"a/b","tag":"../other","token":"x"}}`),
		rawJSON(`{"checkpoint":{"registry":"http://r:5000","repository":"a/b","tag":"t","token":"a\fb"}}`), strings.Repeat("a", (16<<10)+1),
	} {
		if _, err := runtimecontract.ParseCheckpointClaim(raw); err == nil {
			t.Errorf("ParseCheckpointClaim(%q) succeeded", raw)
		}
	}
}
