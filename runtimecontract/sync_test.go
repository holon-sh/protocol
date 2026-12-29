package runtimecontract_test

import (
	"testing"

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
