package protocol

import (
	"errors"
	"net/url"
	"strings"
)

func AppPath(name string) string {
	return MCPPathPrefix + name
}

type Host string

const (
	BaseHost    Host = "base"
	ConsoleHost Host = "console"
	SessionHost Host = "session"
)

const (
	consoleLabel  = "console"
	identityLabel = "auth"
)

func ConsoleOrigin(origin string) string { return subdomainOrigin(origin, consoleLabel) }

// IdentityOrigin is where an installation serves its own identity provider. A browser lets every page of an origin act
// as whoever is signed in there, so [ValidSessionName] keeps this one from every session.
func IdentityOrigin(origin string) string { return subdomainOrigin(origin, identityLabel) }

func subdomainOrigin(origin, label string) string {
	canonical, _ := CanonicalOrigin(origin)
	return strings.Replace(canonical, HTTPSPrefix, HTTPSPrefix+label+".", 1)
}

func ParseHost(origin, host string) (Host, string, bool) {
	canonical, err := CanonicalOrigin(origin)
	if err != nil {
		return "", "", false
	}
	baseHost := strings.TrimPrefix(canonical, HTTPSPrefix)
	switch host {
	case baseHost:
		return BaseHost, "", true
	case consoleLabel + "." + baseHost:
		return ConsoleHost, "", true
	}
	session, found := strings.CutSuffix(host, "."+baseHost)
	if !found || !ValidSessionName(session) {
		return "", "", false
	}
	return SessionHost, session, true
}

func RegistryHost(origin string) string {
	canonical, _ := CanonicalOrigin(origin)
	return strings.TrimPrefix(canonical, HTTPSPrefix)
}

func ParseAppPath(path string) (string, bool) {
	name, ok := strings.CutPrefix(path, MCPPathPrefix)
	return name, ok && ValidAppName(name)
}

func ParseAppResource(resource string) (string, string, bool) {
	u, err := url.Parse(resource)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.RawPath != "" || u.String() != resource {
		return "", "", false
	}
	name, ok := ParseAppPath(u.Path)
	return u.Scheme + "://" + u.Host, name, ok
}

func SessionAudience(origin, session string) (string, error) {
	canonical, err := CanonicalOrigin(origin)
	if err != nil || session == ProductionName {
		return canonical, err
	}
	if !ValidSessionName(session) {
		return "", errors.New("session name is invalid")
	}
	return subdomainOrigin(canonical, session), nil
}

func ParseSessionAudience(origin, audience string) (session string, ok bool) {
	authority, secure := strings.CutPrefix(audience, HTTPSPrefix)
	host, session, _ := ParseHost(origin, authority)
	switch {
	case secure && host == BaseHost:
		return ProductionName, true
	case secure && host == SessionHost:
		return session, true
	}
	return "", false
}
