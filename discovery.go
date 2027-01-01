package protocol

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// Info describes installation capabilities. OAuth is present and null when identity is disabled.
type Info struct {
	Installation          InstallationReference `json:"installation"`
	OAuth                 *OAuthInfo            `json:"oauth"`
	Version               string                `json:"version"`
	CLIProtocol           string                `json:"cliProtocol,omitempty"`
	ImageRepositoryPrefix string                `json:"imageRepositoryPrefix,omitempty"`
	BuildArchitectures    []string              `json:"buildArchitectures,omitempty"`
}

// OAuthInfo supplies the issuer and client settings for control-plane authentication.
type OAuthInfo struct {
	Issuer            string             `json:"issuer"`
	CLIClientID       string             `json:"cliClientID"`
	AccountManagement *AccountManagement `json:"accountManagement,omitempty"`
	TrustURL          string             `json:"trustURL,omitempty"`
}

// AccountManagement contains provider-owned self-service pages. Omitted links
// mean that the provider does not advertise that capability.
type AccountManagement struct {
	ProfileURL  string `json:"profileURL,omitempty"`
	SecurityURL string `json:"securityURL,omitempty"`
	SessionsURL string `json:"sessionsURL,omitempty"`
}

func (info *Info) UnmarshalJSON(data []byte) error {
	type plainInfo Info
	return DecodeJSONFields(data, (*plainInfo)(info), "oauth")
}

const (
	APIPathInfo           = "/.well-known/holon"
	HeaderInstallationUID = "X-Holon-Installation-UID"
	// CLIProtocol is the version of what the CLI sends. Raise it when an app would run without a limit that it declares, because an
	// older CLI does not send the limit. The CLI refuses an Info with another version. Holon refuses a CLI that sends another
	// version or none in HeaderCLIProtocol, as one does that has run since before an upgrade.
	CLIProtocol       = "1"
	HeaderCLIProtocol = "X-Holon-CLI-Protocol"
)

type InstallationReference struct {
	Origin string `json:"origin" minLength:"1"`
	UID    string `json:"uid"    maxLength:"128" minLength:"1"`
}

func (p InstallationReference) Validate() error {
	if _, err := CanonicalOrigin(p.Origin); err != nil || p.UID == "" || len(p.UID) > 128 ||
		strings.ContainsFunc(p.UID, unicode.IsSpace) || strings.ContainsFunc(p.UID, unicode.IsControl) {
		return errors.New("invalid installation reference")
	}
	return nil
}

func CanonicalOrigin(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("public origin is invalid")
	}
	hostname := parsed.Hostname()
	ip := net.ParseIP(hostname)
	validDNS := ip == nil && ValidDNSName(hostname)
	validHostname := hostname == "localhost" || ip.IsLoopback() || validDNS && strings.Contains(hostname, ".")
	port := parsed.Port()
	portNumber, _ := strconv.Atoi(port)
	validPort := port == "" || ValidPort(portNumber) && strconv.Itoa(portNumber) == port
	if parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" ||
		parsed.Fragment != "" ||
		!validHostname ||
		!validPort ||
		strings.HasSuffix(parsed.Host, ":") ||
		parsed.Scheme != "https" {
		return "", errors.New("public origin is invalid")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}
