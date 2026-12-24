package protocol

import (
	"errors"
	"fmt"
	"iter"
	"unicode/utf8"

	"github.com/holon-sh/protocol/oauthscope"
)

func (access *AppAccess) Rules() iter.Seq2[string, AccessRule] {
	return func(yield func(string, AccessRule) bool) {
		if access == nil || access.Server == nil || !yield("access.server", *access.Server) {
			return
		}
		for name, rule := range access.Tools {
			if !yield("access.tools["+name+"]", rule) {
				return
			}
		}
	}
}

func (rule AccessRule) Scopes() []string {
	if rule.OAuth == nil {
		return nil
	}
	return rule.OAuth.Scopes
}

func ValidMCPName(name string) bool {
	return name != "" && len(name) <= 1024 && utf8.ValidString(name) && ValidInputValue(name)
}

func validateAccess(access *AppAccess, identityConfigured bool) error {
	if access == nil || access.Server == nil {
		return errors.New("access.server must be explicit; use {} for public access")
	}
	if len(access.Tools) > 256 {
		return errors.New("access.tools must contain at most 256 entries")
	}
	for name := range access.Tools {
		if !ValidMCPName(name) {
			return errors.New("invalid access.tools name")
		}
	}
	for path, rule := range access.Rules() {
		if len(rule.Callers) > 256 || !ValidAppNames(rule.Callers) {
			return fmt.Errorf("%s: callers must contain at most 256 unique, valid app names", path)
		}
		if !oauthscope.ValidScopes(rule.Scopes()) {
			return fmt.Errorf("%s: oauth.scopes must contain unique OAuth scope tokens of at most 256 bytes", path)
		}
		if rule.OAuth != nil && !identityConfigured {
			return fmt.Errorf("%s: oauth requires a configured identity provider", path)
		}
	}
	return nil
}

func AccessPolicy(apps []App, identityConfigured bool) error {
	for _, app := range apps {
		if err := validateAccess(app.Access, identityConfigured); err != nil {
			return fmt.Errorf("invalid access configuration: app %s: %w", app.Name, err)
		}
	}
	return nil
}
