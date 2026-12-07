package protocol_test

import (
	"strconv"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestValidateRegistries(t *testing.T) {
	var seventeen []string
	for i := range 17 {
		seventeen = append(seventeen, "https://registry"+strconv.Itoa(i)+".example.com")
	}
	for _, test := range []struct {
		name       string
		registries []string
		valid      bool
	}{
		{"distinct HTTPS registries", []string{protocol.MCPRegistryOrigin, "https://registry.example.com"}, true},
		{"more than 16", seventeen, false},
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
