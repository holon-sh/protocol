package protocol

import (
	"slices"
	"strings"
)

const (
	ModeDevelopment = "development"
	ModeProduction  = "production"
	ProductionName  = "production"
)

const PlatformPaths = `/connections
/mcp
/v2
/registry
/.well-known
/sessions
/identity
/mcpb
/llms.txt
`

func ReservedAppNames() []string {
	names := []string{"api", "default", "auth"}
	for _, path := range platformPaths {
		names = append(names, strings.TrimPrefix(path, "/"))
	}
	return names
}

func ValidAppName(value string) bool {
	return len(value) <= 49 && ValidDNSLabel(value) && !slices.Contains(ReservedAppNames(), value)
}

// ValidSessionName keeps app pages off the platform's own hosts. An installation's identity provider is at auth, and a
// browser lets every page of an origin act as whoever is signed in there.
func ValidSessionName(value string) bool {
	return ValidDNSLabel(value) && !slices.Contains([]string{ProductionName, "admin", "auth", "console", "dev"}, value)
}

func ValidAppNames(names []string) bool {
	return !slices.ContainsFunc(names, func(name string) bool { return !ValidAppName(name) }) &&
		len(slices.Compact(slices.Sorted(slices.Values(names)))) == len(names)
}
