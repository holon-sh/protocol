package protocol_test

import (
	"testing"

	"github.com/holon-sh/protocol"
)

func TestValidateRegistries(t *testing.T) {
	for _, test := range []struct {
		name       string
		registries []string
		valid      bool
	}{
		{"distinct HTTPS registries", []string{protocol.MCPRegistryOrigin, "https://registry.example.com"}, true},
		{"more than 16", numbered("https://registry.example.com/", 17), false},
		{"one listed twice", []string{protocol.MCPRegistryOrigin, protocol.MCPRegistryOrigin}, false},
		{"not HTTPS", []string{"http://registry.example.com"}, false},
		{"ending in /", []string{"https://registry.example.com/"}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := protocol.ValidateRegistries(test.registries); (err == nil) != test.valid {
				t.Errorf("ValidateRegistries(%v) = %v", test.registries, err)
			}
		})
	}
}
