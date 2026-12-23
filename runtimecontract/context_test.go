package runtimecontract_test

import (
	"testing"

	"github.com/holon-sh/protocol/runtimecontract"
)

func TestCallerHeader(t *testing.T) {
	for _, tc := range []struct {
		session, app, raw string
	}{
		{"production", "digest", "production/digest"},
		{"pr-42", "my-app", "pr-42/my-app"},
	} {
		if got := runtimecontract.FormatCallerHeader(tc.session, tc.app); got != tc.raw {
			t.Errorf("FormatCallerHeader(%q, %q) = %q, want %q", tc.session, tc.app, got, tc.raw)
		}
		session, app, ok := runtimecontract.ParseCallerHeader(tc.raw)
		if !ok || session != tc.session || app != tc.app {
			t.Errorf("ParseCallerHeader(%q) = (%q, %q, %v), want (%q, %q, true)", tc.raw, session, app, ok, tc.session, tc.app)
		}
	}

	for _, raw := range []string{
		"",
		"production",
		"production/digest/extra",
		"admin/digest",
		"dev/digest",
		"console/digest",
		"production/api",
		" production/digest",
		"production/digest ",
		"/digest",
		"production/",
		"UPPER/digest",
		"production/UPPER",
	} {
		if session, app, ok := runtimecontract.ParseCallerHeader(raw); ok || session != "" || app != "" {
			t.Errorf("ParseCallerHeader(%q) = (%q, %q, %v), want (\"\", \"\", false)", raw, session, app, ok)
		}
	}
}
