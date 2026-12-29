package runtimecontract_test

import (
	"slices"
	"testing"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/runtimecontract"
)

func TestComputeLayerKeyAndBuildKey(t *testing.T) {
	base := runtimecontract.BuildKeyInput{
		TreeDigest:        digestOf("tree-1"),
		Page:              true,
		Architectures:     []string{"arm64", "amd64"},
		BaseDigests:       []string{"ghcr.io/holon-sh/runtime-python3.14@sha256:e1eafd0ae05d824d5eed4ec751e68121bb8978f0e64221e74a746f35234ed670"},
		ToolchainDigest:   "ghcr.io/holon-sh/dev-py-node@sha256:b250a1303bb97826a9d7e3151db2770c652f370a23d6b8b181ad4f2aa564a3c7",
		DependencyDigests: map[string]string{"b": digestOf("dep-b"), "a": digestOf("dep-a")},
		BuilderVersion:    "v1",
	}

	origArchs := slices.Clone(base.Architectures)
	lk1 := runtimecontract.ComputeLayerKey(base)
	if !slices.Equal(base.Architectures, origArchs) {
		t.Fatal("ComputeLayerKey mutated input Architectures slice")
	}
	if !protocol.ValidDigest("sha256:" + lk1) {
		t.Fatalf("LayerKey %q is not 64-char lowercase hex", lk1)
	}

	// Reordered Architectures and DependencyDigests must produce the exact same LayerKey.
	reordered := base
	reordered.Architectures = []string{"amd64", "arm64"}
	reordered.DependencyDigests = map[string]string{"a": digestOf("dep-a"), "b": digestOf("dep-b")}
	if lk2 := runtimecontract.ComputeLayerKey(reordered); lk1 != lk2 {
		t.Fatalf("reordered LayerKey mismatch: %q != %q", lk1, lk2)
	}

	// Nil vs empty slices/maps must produce identical LayerKey.
	emptyA := runtimecontract.BuildKeyInput{TreeDigest: digestOf("x")}
	emptyB := runtimecontract.BuildKeyInput{
		TreeDigest:        digestOf("x"),
		Architectures:     []string{},
		BaseDigests:       []string{},
		DependencyDigests: map[string]string{},
	}
	if runtimecontract.ComputeLayerKey(emptyA) != runtimecontract.ComputeLayerKey(emptyB) {
		t.Fatal("nil and empty slices/maps produced different LayerKeys")
	}

	// Changing any single field must change LayerKey.
	mutations := []struct {
		name   string
		mutate func(*runtimecontract.BuildKeyInput)
	}{
		{"TreeDigest", func(in *runtimecontract.BuildKeyInput) { in.TreeDigest = digestOf("tree-2") }},
		{"Page", func(in *runtimecontract.BuildKeyInput) { in.Page = false }},
		{"Architectures", func(in *runtimecontract.BuildKeyInput) { in.Architectures = []string{"amd64"} }},
		{"BaseDigests", func(in *runtimecontract.BuildKeyInput) {
			in.BaseDigests = append(slices.Clone(in.BaseDigests), "extra")
		}},
		{"ToolchainDigest", func(in *runtimecontract.BuildKeyInput) { in.ToolchainDigest = "other" }},
		{"DependencyDigests", func(in *runtimecontract.BuildKeyInput) {
			in.DependencyDigests = map[string]string{"a": digestOf("dep-a")}
		}},
		{"BuilderVersion", func(in *runtimecontract.BuildKeyInput) { in.BuilderVersion = "v2" }},
	}
	for _, tc := range mutations {
		in := base
		tc.mutate(&in)
		if got := runtimecontract.ComputeLayerKey(in); got == lk1 {
			t.Errorf("mutating %s did not change LayerKey", tc.name)
		}
	}

	// ComputeBuildKey: nil and empty map MUST produce the exact same BuildKey.
	bkNil := runtimecontract.ComputeBuildKey(lk1, nil)
	bkEmpty := runtimecontract.ComputeBuildKey(lk1, map[string]string{})
	if bkNil != bkEmpty {
		t.Fatalf("ComputeBuildKey(nil) = %q != ComputeBuildKey({}) = %q", bkNil, bkEmpty)
	}
	if !protocol.ValidDigest("sha256:" + bkNil) {
		t.Fatalf("BuildKey %q is not 64-char lowercase hex", bkNil)
	}

	// Label order independence and sensitivity.
	bkL1 := runtimecontract.ComputeBuildKey(lk1, map[string]string{"org.opencontainers.image.revision": "abc", "env": "prod"})
	bkL2 := runtimecontract.ComputeBuildKey(lk1, map[string]string{"env": "prod", "org.opencontainers.image.revision": "abc"})
	if bkL1 != bkL2 {
		t.Fatalf("label order affected BuildKey: %q != %q", bkL1, bkL2)
	}
	if bkL1 == bkNil {
		t.Error("non-empty labels produced same BuildKey as empty labels")
	}
	if runtimecontract.ComputeBuildKey(lk1, map[string]string{"a": "bc"}) == runtimecontract.ComputeBuildKey(lk1, map[string]string{"ab": "c"}) {
		t.Error("ComputeBuildKey suffered delimiter boundary collision")
	}
}
