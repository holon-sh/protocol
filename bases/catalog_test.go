package bases_test

import (
	"encoding/json"
	"testing"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/bases"
)

func TestDefaultCatalog(t *testing.T) {
	cat := bases.DefaultCatalog()

	targets := []string{
		bases.RuntimeGo,
		bases.RuntimeNode24,
		bases.RuntimePython313,
		bases.RuntimePython314,
		bases.RuntimePython315,
		bases.DevPyNode,
		bases.DevGo,
	}
	seen := make(map[string]string, len(targets))
	for _, target := range targets {
		img, err := cat.Image(target)
		if err != nil {
			t.Fatalf("Image(%q) failed: %v", target, err)
		}
		if !protocol.IsValidDigestImage(img) {
			t.Fatalf("Image(%q) = %q is not a valid digest image", target, img)
		}
		if prev, dup := seen[img]; dup {
			t.Fatalf("targets %q and %q share identical image %q", prev, target, img)
		}
		seen[img] = target
	}

	if got, err := cat.ToolchainImage(bases.ToolchainPyNode); err != nil {
		t.Fatalf("ToolchainImage(py-node): %v", err)
	} else if want, _ := cat.Image(bases.DevPyNode); got != want {
		t.Fatalf("ToolchainImage(py-node) = %q, want %q", got, want)
	}

	if got, err := cat.ToolchainImage(bases.ToolchainGo); err != nil {
		t.Fatalf("ToolchainImage(go): %v", err)
	} else if want, _ := cat.Image(bases.DevGo); got != want {
		t.Fatalf("ToolchainImage(go) = %q, want %q", got, want)
	}

	if _, err := cat.Image("runtime-unknown"); err == nil {
		t.Fatal("Image(runtime-unknown) succeeded, want error")
	}
	if _, err := cat.ToolchainImage("rust"); err == nil {
		t.Fatal("ToolchainImage(rust) succeeded, want error")
	}

	// Mutating the returned catalog must not affect subsequent calls to DefaultCatalog.
	cat.Images[bases.RuntimeGo] = "mutated"
	fresh := bases.DefaultCatalog()
	if got, err := fresh.Image(bases.RuntimeGo); err != nil || got == "mutated" {
		t.Fatalf("DefaultCatalog() shared mutable map: got %q, %v", got, err)
	}
}

func TestParseCatalogValidation(t *testing.T) {
	base := bases.DefaultCatalog()

	validJSON, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal default catalog: %v", err)
	}
	parsed, err := bases.ParseCatalog(validJSON)
	if err != nil {
		t.Fatalf("ParseCatalog(valid) failed: %v", err)
	}
	if got, err := parsed.Image(bases.RuntimePython314); err != nil || got != base.Images[bases.RuntimePython314] {
		t.Fatalf("parsed Image(runtime-python3.14) = %q, %v", got, err)
	}

	if _, err := bases.ParseCatalog([]byte(`{not json`)); err == nil {
		t.Error("ParseCatalog accepted invalid JSON")
	}
	if _, err := bases.ParseCatalog([]byte(`{}`)); err == nil {
		t.Error("ParseCatalog accepted empty catalog")
	}

	for _, target := range []string{
		bases.RuntimeGo,
		bases.RuntimeNode24,
		bases.RuntimePython313,
		bases.RuntimePython314,
		bases.RuntimePython315,
		bases.DevPyNode,
		bases.DevGo,
	} {
		missing := bases.DefaultCatalog()
		delete(missing.Images, target)
		raw, _ := json.Marshal(missing)
		if _, err := bases.ParseCatalog(raw); err == nil {
			t.Errorf("ParseCatalog accepted catalog missing %q", target)
		}

		tagOnly := bases.DefaultCatalog()
		tagOnly.Images[target] = "ghcr.io/holon-sh/" + target + ":latest"
		raw, _ = json.Marshal(tagOnly)
		if _, err := bases.ParseCatalog(raw); err == nil {
			t.Errorf("ParseCatalog accepted tag-only image for %q", target)
		}

		badDigest := bases.DefaultCatalog()
		badDigest.Images[target] = "ghcr.io/holon-sh/" + target + "@sha256:not-a-digest"
		raw, _ = json.Marshal(badDigest)
		if _, err := bases.ParseCatalog(raw); err == nil {
			t.Errorf("ParseCatalog accepted invalid digest for %q", target)
		}
	}

	badExtra := bases.DefaultCatalog()
	badExtra.Images["extra"] = "not-a-digest-ref:v1"
	raw, _ := json.Marshal(badExtra)
	if _, err := bases.ParseCatalog(raw); err == nil {
		t.Error("ParseCatalog accepted invalid extra target image")
	}
}
