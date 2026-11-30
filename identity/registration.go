package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/holon-sh/protocol/oauthscope"

	"github.com/holon-sh/protocol/identity/internal/adapter"
)

var (
	ErrOwnership   = errors.New("resource registration ownership conflict")
	ErrUnavailable = errors.New("resource registration unavailable")
)

type PermissionSet struct {
	Kind string `json:"kind"`
	UID  string `json:"uid"`
}

func (s PermissionSet) Validate() error {
	if s.Kind == "" || s.UID == "" || len(s.Kind) > 256 || len(s.UID) > 256 {
		return errors.New("permission set kind and UID are required")
	}
	return nil
}

// Spec is every resource server its owner, a Kind and UID, holds. Each of Audiences is a resource indicator as
// [RFC 8707 §2] defines it, and Scopes are the scope tokens in the [RFC 6749 §3.3] grammar that each of them holds.
//
// An audience registers its URL and every URL beneath it: one with the same scheme, host and port whose path equals the
// audience's path or extends it at a / segment boundary, [RFC 3986 §3.3]. An empty path is the same as /,
// [RFC 3986 §6.2.3]. So https://h/mcp registers https://h/mcp/linear but not https://h/mcpb, and https://h registers
// every URL on h. A URL whose path has dot segments, [RFC 3986 §5.2.4], is beneath no audience. A token requested for a
// URL is issued under the nearest audience that registers it, the URL itself first: its audience is the URL it was
// requested for, and its scopes are that audience's. Removing that audience leaves the token, and each refresh of its
// grant, unusable.
//
// [RFC 8707 §2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2
// [RFC 6749 §3.3]: https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3
// [RFC 3986 §3.3]: https://www.rfc-editor.org/rfc/rfc3986.html#section-3.3
// [RFC 3986 §5.2.4]: https://www.rfc-editor.org/rfc/rfc3986.html#section-5.2.4
// [RFC 3986 §6.2.3]: https://www.rfc-editor.org/rfc/rfc3986.html#section-6.2.3
type Spec struct {
	Kind      string                   `json:"kind"`
	UID       string                   `json:"uid"`
	Audiences []string                 `json:"audiences,omitempty"`
	Bindings  map[string]PermissionSet `json:"bindings,omitempty"`
	Scopes    []string                 `json:"scopes,omitempty"`
}

type registration struct {
	Spec Spec `json:"resource"`
}

// Backend holds each owner's resource servers. Ensure leaves the owner holding exactly the audiences of its Spec,
// so a Spec with none removes them all.
type Backend interface {
	Ensure(context.Context, Spec) error
}

func (s Spec) Validate() error {
	insecure := slices.ContainsFunc(s.Audiences, func(audience string) bool { return !adapter.HTTPSURL(audience) })
	if (PermissionSet{Kind: s.Kind, UID: s.UID}).Validate() != nil || insecure || len(slices.Compact(slices.Sorted(slices.Values(s.Audiences)))) != len(s.Audiences) {
		return errors.New("resource kind, UID and unique HTTPS audiences are required")
	}
	for scope, set := range s.Bindings {
		if !slices.Contains(s.Scopes, scope) || set.Validate() != nil {
			return errors.New("bindings must reference declared scopes and valid permission sets")
		}
	}
	if !oauthscope.ValidScopes(s.Scopes) {
		return errors.New("resource scopes must be unique OAuth scope tokens of at most 256 bytes")
	}
	return nil
}
