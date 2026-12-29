package bases

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/holon-sh/protocol"
)

const (
	RuntimeGo        = "runtime-go"
	RuntimeNode24    = "runtime-node24"
	RuntimePython313 = "runtime-python3.13"
	RuntimePython314 = "runtime-python3.14"
	RuntimePython315 = "runtime-python3.15"
	DevPyNode        = "dev-py-node"
	DevGo            = "dev-go"

	ToolchainPyNode = "py-node"
	ToolchainGo     = "go"
)

var requiredTargets = []string{
	RuntimeGo,
	RuntimeNode24,
	RuntimePython313,
	RuntimePython314,
	RuntimePython315,
	DevPyNode,
	DevGo,
}

//go:embed runtime-catalog.json
var defaultCatalogJSON []byte

var defaultCatalog = mustParseDefaultCatalog()

func mustParseDefaultCatalog() Catalog {
	c, err := ParseCatalog(defaultCatalogJSON)
	if err != nil {
		panic(fmt.Sprintf("invalid embedded runtime-catalog.json: %v", err))
	}
	return c
}

type Catalog struct {
	Images map[string]string `json:"images"`
}

func DefaultCatalog() Catalog {
	return Catalog{Images: maps.Clone(defaultCatalog.Images)}
}

func ParseCatalog(data []byte) (Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(data, &c); err != nil {
		return Catalog{}, fmt.Errorf("parse runtime catalog: %w", err)
	}
	if len(c.Images) == 0 {
		return Catalog{}, fmt.Errorf("runtime catalog has no images")
	}
	for _, target := range requiredTargets {
		img, ok := c.Images[target]
		if !ok || img == "" {
			return Catalog{}, fmt.Errorf("runtime catalog missing required target %q", target)
		}
		if !protocol.IsValidDigestImage(img) {
			return Catalog{}, fmt.Errorf("runtime catalog target %q has invalid digest image %q", target, img)
		}
	}
	keys := slices.Sorted(maps.Keys(c.Images))
	for _, target := range keys {
		img := c.Images[target]
		if !protocol.IsValidDigestImage(img) {
			return Catalog{}, fmt.Errorf("runtime catalog target %q has invalid digest image %q", target, img)
		}
	}
	return c, nil
}

func (c Catalog) Image(target string) (string, error) {
	img, ok := c.Images[target]
	if !ok || img == "" {
		return "", fmt.Errorf("unknown base image target %q", target)
	}
	if !protocol.IsValidDigestImage(img) {
		return "", fmt.Errorf("base image target %q has invalid digest image %q", target, img)
	}
	return img, nil
}

func (c Catalog) ToolchainImage(toolchain string) (string, error) {
	switch toolchain {
	case ToolchainPyNode:
		return c.Image(DevPyNode)
	case ToolchainGo:
		return c.Image(DevGo)
	default:
		return "", fmt.Errorf("unknown toolchain %q", toolchain)
	}
}
