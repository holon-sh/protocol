package protocol

import (
	"cmp"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

var platformPaths = strings.Fields(PlatformPaths)

// WellKnownPrefix begins every [RFC 8615 §3] well-known URI.
//
// [RFC 8615 §3]: https://www.rfc-editor.org/rfc/rfc8615.html#section-3
const WellKnownPrefix = "/.well-known/"

var wellKnownName = regexp.MustCompile(`^[a-z0-9]([-._a-z0-9]*[a-z0-9])?$`)

func ParseWebPath(raw string) (string, bool) {
	u, err := url.ParseRequestURI(raw)
	if err != nil || u.IsAbs() || u.RawPath != "" || u.EscapedPath() != u.Path || !strings.HasPrefix(u.Path, "/") ||
		strings.ContainsAny(u.Path, "\\\x00") || (u.Path != "/" && path.Clean(u.Path) != strings.TrimSuffix(u.Path, "/")) {
		return "", false
	}
	return u.Path, u.Path != MCPPath
}

func BrowserPath(raw string) (string, bool) {
	webPath, valid := ParseWebPath(raw)
	first, _, _ := strings.Cut(strings.TrimPrefix(webPath, "/"), "/")
	return webPath, valid && !slices.Contains(platformPaths, "/"+first)
}

func AppBrowserMount(app App) string {
	return cmp.Or(app.Mount, "/"+app.Name)
}

func ValidateAppMounts(apps []App) error {
	seen := map[string]bool{}
	for _, app := range apps {
		if app.Remote != nil || app.BindingProvider {
			if app.Mount != "" || app.WellKnown != nil {
				if app.BindingProvider {
					return fmt.Errorf("app %s browser routing is not allowed on a binding provider", app.Name)
				}
				return fmt.Errorf("app %s browser routing requires a local app", app.Name)
			}
			continue
		}
		mount := AppBrowserMount(app)
		parsed, valid := BrowserPath(mount)
		if !valid || parsed != mount || mount != "/" && strings.HasSuffix(mount, "/") {
			return fmt.Errorf("app %s mount requires a canonical, non-platform browser path", app.Name)
		}
		if seen[mount] {
			return fmt.Errorf("app %s mount must be unique", app.Name)
		}
		seen[mount] = true
		if err := validateWellKnown(app, mount); err != nil {
			return err
		}
	}
	return nil
}

// ServesWellKnown reports whether app answers path itself: path is a well-known URI the app names, and the app is
// mounted at /.
func ServesWellKnown(app App, path string) bool {
	name, found := strings.CutPrefix(path, WellKnownPrefix)
	return found && app.Remote == nil && !app.BindingProvider && AppBrowserMount(app) == "/" && slices.Contains(app.WellKnown, name)
}

func validateWellKnown(app App, mount string) error {
	if len(app.WellKnown) == 0 {
		return nil
	}
	if mount != "/" {
		return fmt.Errorf("app %s serves well-known URIs only when mounted at /", app.Name)
	}
	if len(app.WellKnown) > 16 {
		return fmt.Errorf("app %s serves at most 16 well-known URIs", app.Name)
	}
	for i, name := range app.WellKnown {
		switch {
		case len(name) > 128 || !wellKnownName.MatchString(name):
			return fmt.Errorf("app %s well-known URI %q must be one lowercase path segment, such as oauth-protected-resource", app.Name, name)
		case WellKnownPrefix+name == APIPathInfo:
			return fmt.Errorf("app %s cannot serve %s, which describes the installation", app.Name, APIPathInfo)
		case slices.Contains(app.WellKnown[:i], name):
			return fmt.Errorf("app %s names well-known URI %s twice", app.Name, name)
		}
	}
	return nil
}
