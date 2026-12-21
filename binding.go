package protocol

import (
	"errors"
	"fmt"
	"maps"
)

const (
	ToolBind   = "bind"
	ToolUnbind = "unbind"
)

type BindRequest struct {
	App     string `json:"app"`
	Session string `json:"session"`
}

type Binding struct {
	Env    map[string]string `json:"env,omitempty"`
	Egress Egress            `json:"egress,omitzero"`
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

func (b Binding) Validate() error {
	_, err := b.Normalize()
	return err
}
