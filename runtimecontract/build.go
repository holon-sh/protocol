package runtimecontract

import "encoding/json"

const BuildsPath = "/v1/builds"

type BuildSpec struct {
	App           string                     `json:"app"`
	SourceDigest  string                     `json:"sourceDigest"`
	Entry         string                     `json:"entry,omitempty"`
	Page          bool                       `json:"page,omitempty"`
	Architectures []string                   `json:"architectures,omitempty"`
	Labels        map[string]string          `json:"labels,omitempty"`
	Dependencies  map[string]json.RawMessage `json:"dependencies,omitempty"`
}

type BuildResult struct {
	Image    string          `json:"image,omitempty"`
	Contract json.RawMessage `json:"contract,omitempty"`
	Output   string          `json:"output,omitempty"`
	Error    string          `json:"error,omitempty"`
	ExitCode int             `json:"exitCode,omitempty"`
}
