package runtimecontract_test

import (
	"encoding/json"
	"testing"

	"github.com/holon-sh/protocol/runtimecontract"
)

// An older pod refuses a field that it does not know, so a request that carries no overlay must not name one.
func TestReloadRequestWithoutAnOverlay(t *testing.T) {
	reload := runtimecontract.Reload{Source: "sha256:source", Page: true}
	want, _ := json.Marshal(reload)
	if got, _ := json.Marshal(runtimecontract.ReloadRequest{Reload: reload}); string(got) != string(want) {
		t.Errorf("got %s, want %s", got, want)
	}
}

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
