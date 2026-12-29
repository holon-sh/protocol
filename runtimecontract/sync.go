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
	SyncPath        = "/.holon/sync"
	SourceMediaType = "application/vnd.holon.source.v1.tar+zstd"
	SourcePlanPath  = ".holon/plan.json"
	// SessionEnv names the environment variable holding the development session name in an app container.
	SessionEnv        = "HOLON_SESSION"
	CheckpointFileEnv = "HOLON_CHECKPOINT_FILE"
	// CheckpointRegistryEnv pins the registry origin for a standby pod that latches its [CheckpointClaim] on first sync.
	CheckpointRegistryEnv = "HOLON_CHECKPOINT_REGISTRY"
	// CheckpointClaimHeader carries a base64url-encoded [CheckpointClaim] that binds a standby pod on its first sync.
	CheckpointClaimHeader = "X-Holon-Checkpoint-Claim"
	RootDirEnv            = "HOLON_ROOT"
	PageAnnotation        = "sh.holon.source.page"
	MountAnnotation       = "sh.holon.source.mount"

	maxCheckpointClaimBytes = 16 << 10
)

type SourcePlan struct {
	Generated []string `json:"generated,omitempty"`
}

type SyncReply struct {
	Digest string `json:"digest,omitempty"`
	Error  string `json:"error,omitempty"`
	Output string `json:"output,omitempty"`
}

type CheckpointRecord struct {
	Registry   string `json:"registry"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Token      string `json:"token"`
}

func (r CheckpointRecord) Location() *url.URL {
	base := CheckpointRegistryOrigin(r.Registry)
	if base == nil || r.Repository == "" || r.Tag == "" || r.Token == "" {
		return nil
	}
	return base.JoinPath("v2", r.Repository)
}

// CheckpointClaim binds a standby pod to one session app on its first sync.
type CheckpointClaim struct {
	Checkpoint CheckpointRecord  `json:"checkpoint"`
	Env        map[string]string `json:"env,omitempty"`
}

// CheckpointRegistryOrigin parses raw as an http or https registry origin without userinfo, path, query, or fragment.
func CheckpointRegistryOrigin(raw string) *url.URL {
	trimmed := strings.TrimSuffix(raw, "/")
	base, err := url.Parse(trimmed)
	if err != nil || base.Scheme != "http" && base.Scheme != "https" {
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
	origin := &url.URL{Scheme: base.Scheme, Host: strings.ToLower(strings.TrimSuffix(base.Host, ":"))}
	if !strings.EqualFold(trimmed, origin.String()) {
		return nil
	}
	return origin
}

// EncodeCheckpointClaim validates claim and encodes it for [CheckpointClaimHeader].
func EncodeCheckpointClaim(claim CheckpointClaim) (string, error) {
	if err := claim.validate(); err != nil {
		return "", err
	}
	data, _ := json.Marshal(claim)
	encoded := base64.RawURLEncoding.EncodeToString(data)
	if len(encoded) > maxCheckpointClaimBytes {
		return "", errors.New("checkpoint claim exceeds size limit")
	}
	return encoded, nil
}

// ParseCheckpointClaim decodes and validates a [CheckpointClaimHeader] value.
func ParseCheckpointClaim(raw string) (CheckpointClaim, error) {
	if len(raw) > maxCheckpointClaimBytes {
		return CheckpointClaim{}, errors.New("invalid " + CheckpointClaimHeader)
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return CheckpointClaim{}, errors.New("invalid " + CheckpointClaimHeader)
	}
	var claim CheckpointClaim
	if err := protocol.DecodeJSONNonNull(data, &claim); err != nil {
		return CheckpointClaim{}, err
	}
	if err := claim.validate(); err != nil {
		return CheckpointClaim{}, err
	}
	return claim, nil
}

// SameBinding reports whether c and other bind the same checkpoint identity and child environment, ignoring renewable
// pull tokens.
func (c CheckpointClaim) SameBinding(other CheckpointClaim) bool {
	left, right := CheckpointRegistryOrigin(c.Checkpoint.Registry), CheckpointRegistryOrigin(other.Checkpoint.Registry)
	return left != nil && right != nil && *left == *right &&
		c.Checkpoint.Repository == other.Checkpoint.Repository &&
		c.Checkpoint.Tag == other.Checkpoint.Tag &&
		maps.Equal(c.Env, other.Env)
}

var claimEnvValidators = map[string]func(string) bool{
	SessionEnv:                         protocol.ValidSessionName,
	protocol.OTELServiceNameEnv:        protocol.ValidAppName,
	protocol.OTELResourceAttributesEnv: func(v string) bool { return v != "" && utf8.ValidString(v) && protocol.ValidInputValue(v) },
}

func (c CheckpointClaim) validate() error {
	if CheckpointRegistryOrigin(c.Checkpoint.Registry) == nil ||
		!protocol.ValidRepository(c.Checkpoint.Repository) ||
		!protocol.ValidTag(c.Checkpoint.Tag) ||
		c.Checkpoint.Token == "" || !utf8.ValidString(c.Checkpoint.Token) || strings.ContainsAny(c.Checkpoint.Token, " \t\v\f\r\n\x00") {
		return errors.New("invalid checkpoint record")
	}
	for name, value := range c.Env {
		if valid := claimEnvValidators[name]; valid == nil || !valid(value) {
			return fmt.Errorf("invalid claim env %q", name)
		}
	}
	return nil
}
