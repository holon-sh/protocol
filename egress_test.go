package protocol_test

import (
	"testing"

	"github.com/holon-sh/protocol"
)

func TestEgressDestinationAddresses(t *testing.T) {
	for host, accepted := range map[string]bool{
		"10.0.0.5":        true,
		"169.254.169.254": false,
	} {
		if _, err := protocol.NormalizeEgressHost(host); (err == nil) != accepted {
			t.Errorf("NormalizeEgressHost(%q) error = %v", host, err)
		}
	}
}
