package runtimecontract

import "net/url"

const (
	SyncPath          = "/.holon/sync"
	SourceMediaType   = "application/vnd.holon.source.v1.tar+zstd"
	SourcePlanPath    = ".holon/plan.json"
	CheckpointFileEnv = "HOLON_CHECKPOINT_FILE"
	RootDirEnv        = "HOLON_ROOT"
	PageAnnotation    = "sh.holon.source.page"
	MountAnnotation   = "sh.holon.source.mount"
)

type SourcePlan struct {
	Entry     string   `json:"entry,omitempty"`
	Generated []string `json:"generated,omitempty"`
}

type SyncReply struct {
	Digest string `json:"digest,omitempty"`
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
}

type CheckpointRecord struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Token      string `json:"token"`
}

func (r CheckpointRecord) Location() *url.URL {
	base, err := url.Parse(r.Registry)
	if err != nil || base.Host == "" || base.Scheme != "http" && base.Scheme != "https" || r.Repository == "" || r.Tag == "" ||
		r.Token == "" {
		return nil
	}
	return base.JoinPath("v2", r.Repository)
}
