package protocol

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

const (
	ToolBind   = "bind"
	ToolUnbind = "unbind"
	// ToolConfigure applies changed BindingSettings to an app that is already bound, without replacing its credentials.
	// A provider that takes no settings need not have it.
	ToolConfigure = "configure"
)

// BindingSettings are the values an app sets on one of its bindings, by the name of the provider's bind and configure
// parameter that takes each.
// +kubebuilder:validation:MaxProperties=16
type BindingSettings map[string]int64

func (s *BindingSettings) UnmarshalJSON(data []byte) error {
	type plain BindingSettings
	return DecodeJSONNonNull(data, (*plain)(s))
}

// ValidBindingSettings reports whether settings name only declared bindings and well-formed parameters.
func ValidBindingSettings(bindings []string, settings map[string]BindingSettings) bool {
	for provider, values := range settings {
		if !slices.Contains(bindings, provider) || len(values) > 16 {
			return false
		}
		for name := range values {
			if len(name) > 64 || !envName.MatchString(name) {
				return false
			}
		}
	}
	return true
}

type Binding struct {
	Env    map[string]string `json:"env,omitempty"`
	Egress Egress            `json:"egress,omitzero"`
}

func BindingIdentifier(app, session string) (string, error) {
	if !ValidAppName(app) {
		return "", fmt.Errorf("invalid binding app %q", app)
	}
	if session != ProductionName && !ValidSessionName(session) {
		return "", fmt.Errorf("invalid binding session %q", session)
	}
	slug := strings.ReplaceAll(app, "-", "_")
	if session == ProductionName {
		return "app_" + slug, nil
	}
	sum := sha256.Sum256([]byte(session + "/" + app))
	sessSlug := strings.ReplaceAll(session, "-", "_")
	return fmt.Sprintf("dev_%s_%s_%x", slug[:min(len(slug), 24)], sessSlug[:min(len(sessSlug), 16)], sum[:4]), nil
}

func (b Binding) Normalize() (Binding, error) {
	for name, value := range b.Env {
		if !ValidEnvName(name) || name == "HOST" || name == "PORT" {
			return Binding{}, fmt.Errorf("invalid binding environment variable %q", name)
		}
		if !ValidInputValue(value) {
			return Binding{}, fmt.Errorf("binding environment variable %q must be single-line text without NUL characters", name)
		}
	}
	for _, destination := range b.Egress {
		if len(TemplateInputs(destination.Host)) != 0 {
			return Binding{}, errors.New("binding egress hosts must not contain template placeholders")
		}
	}
	egress, err := b.Egress.Normalize()
	if err != nil {
		return Binding{}, err
	}
	return Binding{Env: maps.Clone(b.Env), Egress: egress}, nil
}
