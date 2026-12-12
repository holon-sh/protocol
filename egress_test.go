package protocol_test

import (
	"testing"

	"github.com/holon-sh/protocol"
)

func TestEgressDestinationAddresses(t *testing.T) {
	for host, accepted := range map[string]bool{
		"1.1.1.1":              true,
		"2606:4700:4700::1111": true,
		"10.0.12.34":           false,
		"100.64.0.1":           false,
		"fd00::1":              false,
		"198.18.0.1":           false,
		"169.254.169.254":      false,
	} {
		if _, err := protocol.NormalizeEgressHost(host); (err == nil) != accepted {
			t.Errorf("NormalizeEgressHost(%q) error = %v", host, err)
		}
	}
}
