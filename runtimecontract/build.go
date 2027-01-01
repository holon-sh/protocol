package runtimecontract

import "encoding/json"

const BuildsPath = "/v1/builds"

type BuildSpec struct {
	App          string `json:"app"`
	SourceDigest string `json:"sourceDigest"`
	Entry        string `json:"entry,omitempty"`
	// Read has the app started to read what it declares and what these MCP methods list, instead of built into an image. An
	// empty list reads only what it declares, and nil builds it.
	Read          []string                   `json:"read,omitzero"`
	Page          bool                       `json:"page,omitempty"`
	Architectures []string                   `json:"architectures,omitempty"`
	Labels        map[string]string          `json:"labels,omitempty"`
	Dependencies  map[string]json.RawMessage `json:"dependencies,omitempty"`
}

type BuildResult struct {
	Image    string          `json:"image,omitempty"`
	Contract json.RawMessage `json:"contract,omitempty"`
	Served   json.RawMessage `json:"served,omitempty"` // what Read asked for, as the reader of the app printed it
	Output   string          `json:"output,omitempty"`
	Error    string          `json:"error,omitempty"`
	ExitCode int             `json:"exitCode,omitempty"`
}
