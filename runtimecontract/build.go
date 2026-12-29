package runtimecontract

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"maps"
	"slices"
)

const (
	BuildsPath         = "/v1/builds"
	ExitNeedNativeArch = 42
)

type DepContract struct {
	App      string `json:"app"`
	Digest   string `json:"digest"`
	Document []byte `json:"document,omitempty"`
}

type BuildSpec struct {
	App            string            `json:"app"`
	SourceDigest   string            `json:"sourceDigest"`
	TreeDigest     string            `json:"treeDigest"`
	Page           bool              `json:"page,omitempty"`
	Assemble       bool              `json:"assemble,omitempty"`
	ExtractCatalog bool              `json:"extractCatalog,omitempty"`
	Run            []string          `json:"run,omitempty"`
	Architectures  []string          `json:"architectures,omitempty"`
	Labels         map[string]string `json:"labels,omitempty"`
	Dependencies   []DepContract     `json:"dependencies,omitempty"`
}

type BuildKeyInput struct {
	TreeDigest        string
	Page              bool
	Architectures     []string
	BaseDigests       []string
	ToolchainDigest   string
	DependencyDigests map[string]string
	BuilderVersion    string
}

func ComputeLayerKey(in BuildKeyInput) string {
	h := sha256.New()
	writeHashString(h, "holon-layer-key-v1")
	writeHashString(h, in.TreeDigest)
	if in.Page {
		_, _ = h.Write([]byte{1})
	} else {
		_, _ = h.Write([]byte{0})
	}
	archs := slices.Clone(in.Architectures)
	slices.Sort(archs)
	archs = slices.Compact(archs)
	writeHashStringSlice(h, archs)
	writeHashStringSlice(h, in.BaseDigests)
	writeHashString(h, in.ToolchainDigest)
	writeHashStringMap(h, in.DependencyDigests)
	writeHashString(h, in.BuilderVersion)
	return hex.EncodeToString(h.Sum(nil))
}

func ComputeBuildKey(layerKey string, labels map[string]string) string {
	h := sha256.New()
	writeHashString(h, "holon-build-key-v1")
	writeHashString(h, layerKey)
	writeHashStringMap(h, labels)
	return hex.EncodeToString(h.Sum(nil))
}

func writeHashStringSlice(w io.Writer, ss []string) {
	writeHashUint64(w, uint64(len(ss)))
	for _, s := range ss {
		writeHashString(w, s)
	}
}

func writeHashStringMap(w io.Writer, m map[string]string) {
	keys := slices.Sorted(maps.Keys(m))
	writeHashUint64(w, uint64(len(keys)))
	for _, k := range keys {
		writeHashString(w, k)
		writeHashString(w, m[k])
	}
}

type BuildResult struct {
	Image    string `json:"image,omitempty"`
	LayerKey string `json:"layerKey,omitempty"`
	BuildKey string `json:"buildKey,omitempty"`
	Cached   bool   `json:"cached,omitempty"`
	Contract []byte `json:"contract,omitempty"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	Output   string `json:"output,omitempty"`
	Error    string `json:"error,omitempty"`
	ExitCode int    `json:"exitCode,omitempty"`
}
