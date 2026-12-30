package protocol_test

import (
	"strings"
	"testing"

	"github.com/holon-sh/protocol"
)

func TestPlatformOriginsServeNoSession(t *testing.T) {
	const origin = "https://holon.example.com:8443"
	for platform, want := range map[string]string{
		protocol.ConsoleOrigin(origin):  "https://console.holon.example.com:8443",
		protocol.IdentityOrigin(origin): "https://auth.holon.example.com:8443",
	} {
		if platform != want {
			t.Errorf("platform origin %s, want %s", platform, want)
		}
		if session, ok := protocol.ParseSessionAudience(origin, platform); ok {
			t.Errorf("%s serves session %s", platform, session)
		}
		label, _, _ := strings.Cut(strings.TrimPrefix(platform, protocol.HTTPSPrefix), ".")
		if audience, err := protocol.SessionAudience(origin, label); err == nil {
			t.Errorf("session %s is served at %s", label, audience)
		}
	}
}
