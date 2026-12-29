package runtimecontract

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/holon-sh/protocol"
)

const (
	ReloadPath = "/.holon/reload"
	// SessionEnv names the environment variable holding the development session name in an app container.
	SessionEnv = "HOLON_SESSION"
	// OverlayFileEnv names the mounted file holding the pod's [OverlayRecord].
	OverlayFileEnv = "HOLON_OVERLAY_FILE"
	// OverlayRegistryEnv pins the registry origin for a standby pod that latches its [OverlayClaim] on first reload or build.
	OverlayRegistryEnv = "HOLON_OVERLAY_REGISTRY"
	OverlayMediaType   = "application/vnd.holon.source-overlay.v0.tar+zstd"
	// RegistryTokenHeader carries the registry token of one reload or build: the pod reads the overlay with it and
	// writes what the request makes, and keeps it no longer than the request.
	RegistryTokenHeader = "X-Holon-Registry-Token"
	// OverlayClaimHeader carries a base64url-encoded [OverlayClaim] that binds a standby pod on its first reload or build.
	OverlayClaimHeader = "X-Holon-Overlay-Claim"
	// PageAnnotation marks the manifest of a save whose page the pod builds.
	PageAnnotation = "sh.holon.source.page"
	// MountAnnotation holds the Mount of the save that a manifest records.
	MountAnnotation = "sh.holon.source.mount"

	maxOverlayClaimBytes = 16 << 10
)

// WhiteoutPrefix begins the name of an entry that removes a file from the overlay below it, as in an [image layer]:
// the entry docs/.wh.old.md of an overlay that lies over a Base removes docs/old.md, and all below it.
//
// [image layer]: https://github.com/opencontainers/image-spec/blob/v1.1.1/layer.md#whiteouts
const WhiteoutPrefix = ".wh."

// Reload names the overlay a pod runs, the digest of a blob in the app's repository, and the optional steps of the
// app's recipe that this save asks for.
type Reload struct {
	Source string `json:"source"`
	// Base is the digest of an overlay that Source lies over. Source then holds only what differs from Base: the
	// files that are new or changed, and a whiteout for each one that is gone. A save of a large source sends that
	// much instead of all of it, and a pod that keeps Base need not fetch it again.
	Base string `json:"base,omitempty"`
	Page bool   `json:"page,omitempty"`
	Hook bool   `json:"hook,omitempty"`
	// Mount is the path at which browsers load the app's page, such as "/chat/". With Page, it asks a pod whose
	// recipe can serve the page to serve it there from the project's development server, and not to build it.
	Mount string `json:"mount,omitempty"`
}

// ReloadRequest is the body of a reload. Overlay may bring the bytes that Source names, which the pod then pushes to the
// app's repository. Without it, the pod fetches Source from there.
type ReloadRequest struct {
	Reload

	Overlay []byte `json:"overlay,omitempty"`
}

type ReloadReply struct {
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
}

// OverlayRecord says where the platform keeps the app's overlays, and under which tag the pod records the one it
// runs. Its token reads; only a request's token writes.
type OverlayRecord struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Token      string `json:"token"`
}

func (r OverlayRecord) Location() *url.URL {
	base := OverlayRegistryOrigin(r.Registry)
	if base == nil || r.Repository == "" || r.Tag == "" || r.Token == "" {
		return nil
	}
	return base.JoinPath("v2", r.Repository)
}

// OverlayClaim binds a standby pod to one session app on its first reload or build.
type OverlayClaim struct {
	Overlay OverlayRecord     `json:"overlay"`
	Env     map[string]string `json:"env,omitempty"`
}

// OverlayRegistryOrigin parses raw as an http or https registry origin without userinfo, path, query, or fragment.
func OverlayRegistryOrigin(raw string) *url.URL {
	trimmed := strings.TrimSuffix(raw, "/")
	base, err := url.Parse(trimmed)
	if err != nil || base.Scheme != "http" && base.Scheme != "https" || strings.HasSuffix(base.Host, ":") {
		return nil
	}
	host := strings.ToLower(base.Hostname())
	if !protocol.ValidDNSName(host) && net.ParseIP(host) == nil {
		return nil
	}
	if port := base.Port(); port != "" {
		if n, _ := strconv.Atoi(port); !protocol.ValidPort(n) || strconv.Itoa(n) != port {
			return nil
		}
	}
	origin := &url.URL{Scheme: base.Scheme, Host: strings.ToLower(base.Host)}
	if !strings.EqualFold(trimmed, origin.String()) {
		return nil
	}
	return origin
}

// EncodeOverlayClaim validates claim and encodes it for [OverlayClaimHeader].
func EncodeOverlayClaim(claim OverlayClaim) (string, error) {
	if err := claim.validate(); err != nil {
		return "", err
	}
	data, _ := json.Marshal(claim)
	encoded := base64.RawURLEncoding.EncodeToString(data)
	if len(encoded) > maxOverlayClaimBytes {
		return "", errors.New("overlay claim exceeds size limit")
	}
	return encoded, nil
}

// ParseOverlayClaim decodes and validates an [OverlayClaimHeader] value.
func ParseOverlayClaim(raw string) (OverlayClaim, error) {
	if len(raw) > maxOverlayClaimBytes {
		return OverlayClaim{}, errors.New("invalid " + OverlayClaimHeader)
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return OverlayClaim{}, errors.New("invalid " + OverlayClaimHeader)
	}
	var claim OverlayClaim
	if err := protocol.DecodeJSONNonNull(data, &claim); err != nil {
		return OverlayClaim{}, err
	}
	if err := claim.validate(); err != nil {
		return OverlayClaim{}, err
	}
	return claim, nil
}

// SameBinding reports whether c and other bind the same overlay identity and child environment, ignoring renewable
// overlay pull tokens.
func (c OverlayClaim) SameBinding(other OverlayClaim) bool {
	left, right := OverlayRegistryOrigin(c.Overlay.Registry), OverlayRegistryOrigin(other.Overlay.Registry)
	return left != nil && right != nil && *left == *right &&
		c.Overlay.Repository == other.Overlay.Repository &&
		c.Overlay.Tag == other.Overlay.Tag &&
		maps.Equal(c.Env, other.Env)
}

var claimEnvValidators = map[string]func(string) bool{
	SessionEnv:                         protocol.ValidSessionName,
	protocol.OTELServiceNameEnv:        protocol.ValidAppName,
	protocol.OTELResourceAttributesEnv: func(v string) bool { return v != "" && utf8.ValidString(v) && protocol.ValidInputValue(v) },
}

func (c OverlayClaim) validate() error {
	if OverlayRegistryOrigin(c.Overlay.Registry) == nil ||
		!protocol.ValidRepository(c.Overlay.Repository) ||
		!protocol.ValidTag(c.Overlay.Tag) ||
		c.Overlay.Token == "" || !utf8.ValidString(c.Overlay.Token) || strings.ContainsAny(c.Overlay.Token, " \t\x00\r\n") {
		return errors.New("invalid overlay record")
	}
	for name, value := range c.Env {
		if valid := claimEnvValidators[name]; valid == nil || !valid(value) {
			return fmt.Errorf("invalid claim env %q", name)
		}
	}
	return nil
}
