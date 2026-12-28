package runtimecontract_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/runtimecontract"
)

// A pod refuses a request that it does not know, so one without an overlay has to stay what every pod takes.
func TestReloadRequest(t *testing.T) {
	reload := runtimecontract.Reload{Source: "sha256:source", Base: "sha256:base", Page: true, Hook: true, Mount: "/chat/"}
	named, _ := json.Marshal(reload)
	for name, request := range map[string]runtimecontract.ReloadRequest{
		"an overlay named":   {Reload: reload},
		"an overlay carried": {Reload: reload, Overlay: []byte{0x28, 0xb5, 0x2f, 0xfd}},
	} {
		body, _ := json.Marshal(request)
		if same := string(body) == string(named); same != (request.Overlay == nil) {
			t.Errorf("%s: %s", name, body)
		}
		var read runtimecontract.ReloadRequest
		if err := protocol.DecodeJSONStrict(body, &read); err != nil || !reflect.DeepEqual(read, request) {
			t.Errorf("%s: read %+v: %v", name, read, err)
		}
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
