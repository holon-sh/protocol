package protocol

import (
	"encoding/json"
	"time"
)

const (
	ConditionReady         = "Ready"
	ConditionAvailable     = "Available"
	ReasonInvalidIdentity  = "InvalidIdentity"
	ReasonInvalidExpiry    = "InvalidExpiry"
	ReasonInvalidSpec      = "InvalidSpec"
	ReasonDeleting         = "Deleting"
	ReasonLeaseExpired     = "LeaseExpired"
	ReasonProgressDeadline = "ProgressDeadlineExceeded"
)

const (
	ConditionTrue  = "True"
	ConditionFalse = "False"
)

const (
	PhaseSucceeded = "Succeeded"
	PhaseFailed    = "Failed"
)

type Owner struct {
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=2048
	Issuer string `json:"issuer"`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=512
	Subject string `json:"sub"`
}

type LifecycleOperation struct {
	Initiator *Owner `json:"initiator,omitempty"`
	ID        string `json:"id"`
	Retry     int64  `json:"retry,omitempty"`
}

type LifecycleStatus struct {
	App       string   `json:"app,omitempty"`
	Hook      string   `json:"hook,omitempty"`
	ReadyApps []string `json:"readyApps,omitempty"`
	ID        string   `json:"id"`
	Phase     string   `json:"phase"`
	Step      int64    `json:"step"`
	Attempt   int64    `json:"attempt"`
	Retry     int64    `json:"retry,omitempty"`
	Job       string   `json:"job,omitempty"`
	JobUID    string   `json:"jobUID,omitempty"`
	Deadline  string   `json:"deadline,omitempty"`
	Message   string   `json:"message,omitempty"`
}

type InstalledRelease struct {
	Name           string `json:"name"`
	Installed      *App   `json:"installed,omitempty"`
	ServingVersion string `json:"servingVersion,omitempty"`
}

type DeniedEgress struct {
	App    string `json:"app"`
	Egress Egress `json:"egress"`
}

type Listing struct {
	App        string   `json:"app"`
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Registries []string `json:"registries"`
}

type SessionEndpoint struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

type Condition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	LastTransitionTime Time   `json:"lastTransitionTime"`
	Reason             string `json:"reason"`
	Message            string `json:"message"`
}

type SessionResponse struct {
	Operation          *LifecycleOperation `json:"operation,omitempty"`
	Lifecycle          *LifecycleStatus    `json:"lifecycle,omitempty"`
	Releases           []InstalledRelease  `json:"releases,omitempty"`
	DeniedEgress       []DeniedEgress      `json:"deniedEgress,omitempty"`
	Detached           bool                `json:"detached,omitempty"`
	BuildArchitectures []string            `json:"buildArchitectures,omitempty"`
	UID                string              `json:"uid"`
	Apps               []App               `json:"apps"`
	Generation         int64               `json:"generation,omitempty"`
	Name               string              `json:"name"`
	Endpoints          []SessionEndpoint   `json:"endpoints"`
	Listings           []Listing           `json:"listings,omitempty"`
	Conditions         []Condition         `json:"conditions"`
	ExpiresAt          string              `json:"expiresAt,omitempty"`
	Revision           string              `json:"revision"`
	// MaxReloadOverlay is how large an overlay, in bytes, a reload of the session's apps may carry. Zero is an
	// installation whose reloads only name overlays that are in an app's repository.
	MaxReloadOverlay int64 `json:"maxReloadOverlay,omitempty"`
}

type Time time.Time

func (value *Time) UnmarshalJSON(data []byte) error {
	return (*time.Time)(value).UnmarshalJSON(data)
}

func (value Time) MarshalJSON() ([]byte, error) {
	stamp := time.Time(value)
	if stamp.IsZero() {
		return []byte("null"), nil
	}
	return json.Marshal(stamp.UTC().Format(time.RFC3339))
}

func (session SessionResponse) Condition(kind string) Condition {
	for _, condition := range session.Conditions {
		if condition.Type == kind {
			return condition
		}
	}
	return Condition{}
}
