package conformance

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/identity"
)

func uniqueAudience() string {
	return "https://conformance-" + strings.ToLower(rand.Text()) + ".example.test/"
}

func (s *suite) checkDiscovery(ctx context.Context) error {
	_, err := s.discover(ctx)
	return err
}

func (s *suite) checkClientCredentials(ctx context.Context) error {
	resource := s.cfg.Resource
	issued, err := s.clientCredentials(ctx, resource.Audience)
	if err != nil {
		return err
	}
	if err := onlyAllowed(issued.Scope, resource.Scopes); err != nil {
		return fmt.Errorf("token response: %w", err)
	}
	result, err := s.wantActive(ctx, issued.AccessToken, s.cfg.ServiceAccountClientID, resource.Audience)
	if err != nil {
		return err
	}
	if err := onlyAllowed(result.Scope, resource.Scopes); err != nil {
		return fmt.Errorf("introspection: %w", err)
	}
	_, err = s.clientCredentials(ctx, resource.Audience, "conformance:unknown-"+strings.ToLower(rand.Text()))
	return wantRefused("a scope no resource registered", err, "invalid_scope")
}

func (s *suite) checkIntrospection(ctx context.Context) error {
	issued, err := s.clientCredentials(ctx, s.cfg.Resource.Audience)
	if err != nil {
		return err
	}
	for _, caller := range []struct{ name, credential string }{{"no bearer", ""}, {"a wrong bearer", s.cfg.Bearer + "x"}} {
		err := s.postForm(ctx, strings.TrimSuffix(s.cfg.Adapter, "/")+"/introspect", url.Values{"token": {issued.AccessToken}}, func(req *http.Request) {
			if caller.credential != "" {
				req.Header.Set("Authorization", "Bearer "+caller.credential)
			}
		}, &struct{}{})
		var refused *rejection
		switch {
		case err == nil:
			return fmt.Errorf("introspection with %s succeeded, want status 401", caller.name)
		case !errors.As(err, &refused) || refused.Status != http.StatusUnauthorized || !strings.HasPrefix(refused.Challenge, "Bearer"):
			return fmt.Errorf("introspection with %s: %w, want status 401 with a Bearer challenge", caller.name, err)
		}
	}
	if _, err := s.wantActive(ctx, issued.AccessToken, s.cfg.ServiceAccountClientID, s.cfg.Resource.Audience); err != nil {
		return err
	}
	return s.wantInactive(ctx, rand.Text(), "unknown to the issuer")
}

// wantUnusable requests a token for resource, which no registration holds, and expects the invalid_target code of
// [RFC 8707 §2] or a token nothing accepts.
//
// [RFC 8707 §2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2
func (s *suite) wantUnusable(ctx context.Context, resource, description string) error {
	issued, err := s.clientCredentials(ctx, resource)
	if err != nil {
		return wantRefused(description, err, "invalid_target")
	}
	return s.wantInactive(ctx, issued.AccessToken, description)
}

func (s *suite) checkUnregisteredAudience(ctx context.Context) error {
	if err := s.wantUnusable(ctx, uniqueAudience(), "minted for an audience never registered"); err != nil {
		return err
	}
	if err := s.wantUnusable(ctx, "", "minted for no resource"); err != nil {
		return err
	}
	spec := throwawaySpec()
	kept, dropped := spec.Audiences[0], uniqueAudience()
	spec.Audiences = []string{kept, dropped}
	if err := s.registrations.Ensure(ctx, spec); err != nil {
		return fmt.Errorf("register %s: %w", spec.Audiences, err)
	}
	defer s.release(ctx, spec)
	issued := map[string]string{}
	for _, audience := range spec.Audiences {
		minted, err := s.clientCredentials(ctx, audience)
		if err != nil {
			return err
		}
		issued[audience] = minted.AccessToken
	}
	if _, err := s.wantActive(ctx, issued[dropped], s.cfg.ServiceAccountClientID, dropped); err != nil {
		return err
	}
	spec.Audiences = []string{kept}
	if err := s.registrations.Ensure(ctx, spec); err != nil {
		return fmt.Errorf("register %s alone: %w", kept, err)
	}
	if err := s.wantInactive(ctx, issued[dropped], "minted for an audience its owner left out"); err != nil {
		return err
	}
	if _, err := s.wantActive(ctx, issued[kept], s.cfg.ServiceAccountClientID, kept); err != nil {
		return fmt.Errorf("a token for an audience its owner kept: %w", err)
	}
	spec.Audiences = []string{kept, dropped}
	if err := s.registrations.Ensure(ctx, spec); err != nil {
		return fmt.Errorf("register %s again: %w", dropped, err)
	}
	return s.wantInactive(ctx, issued[dropped], "minted before its resource was registered again")
}

// checkAudienceSubtree expects a token for a URL beneath Resource at a segment boundary, [RFC 3986 §3.3], to carry that
// URL and the scopes a token for Resource carries, a token for a URL on the host of an audience with an empty path to
// carry that URL, and one for a URL beside a registered audience to be unusable.
//
// [RFC 3986 §3.3]: https://www.rfc-editor.org/rfc/rfc3986.html#section-3.3
func (s *suite) checkAudienceSubtree(ctx context.Context) error {
	audience := s.cfg.Resource.Audience
	resources := [2]string{audience, strings.TrimSuffix(audience, "/") + "/conformance-" + strings.ToLower(rand.Text())}
	var scopes [2][]string
	for i, resource := range resources {
		issued, err := s.clientCredentials(ctx, resource)
		if err != nil {
			return fmt.Errorf("token for %s: %w", resource, err)
		}
		result, err := s.wantActive(ctx, issued.AccessToken, s.cfg.ServiceAccountClientID, resource)
		if err != nil {
			return err
		}
		scopes[i] = strings.Fields(result.Scope)
		slices.Sort(scopes[i])
	}
	if !slices.Equal(scopes[0], scopes[1]) {
		return fmt.Errorf("scope %q for %s, beneath %s whose token carries %q", scopes[1], resources[1], audience, scopes[0])
	}
	spec := throwawaySpec()
	root, nested := strings.TrimSuffix(spec.Audiences[0], "/"), uniqueAudience()+"mcp"
	spec.Audiences = []string{root, nested}
	if err := s.registrations.Ensure(ctx, spec); err != nil {
		return fmt.Errorf("register %s: %w", spec.Audiences, err)
	}
	defer s.release(ctx, spec)
	for _, resource := range []string{root + "/", root + "/mcp/beta"} {
		issued, err := s.clientCredentials(ctx, resource)
		if err != nil {
			return fmt.Errorf("token for %s: %w", resource, err)
		}
		if _, err := s.wantActive(ctx, issued.AccessToken, s.cfg.ServiceAccountClientID, resource); err != nil {
			return err
		}
	}
	if err := s.wantUnusable(ctx, nested+"b", "minted for a URL beside a registered audience"); err != nil {
		return err
	}
	return s.wantUnusable(ctx, nested+"/../beta", "minted for a URL with dot segments")
}

func (s *suite) release(ctx context.Context, spec identity.Spec) {
	_ = s.registrations.Ensure(ctx, identity.Spec{Kind: spec.Kind, UID: spec.UID})
}

func throwawaySpec() identity.Spec {
	return identity.Spec{Kind: "ConformanceResource", UID: strings.ToLower(rand.Text()), Audiences: []string{uniqueAudience()}, Scopes: []string{"conformance:read"}}
}

func wantRefused(action string, err error, code string) error {
	var refused *rejection
	switch {
	case errors.As(err, &refused) && refused.Code == code:
		return nil
	case err == nil:
		return fmt.Errorf("%s succeeded, want %s", action, code)
	}
	return fmt.Errorf("%s: %w, want %s", action, err, code)
}

func (s *suite) checkBrowserClient(ctx context.Context) error {
	first, err := s.authorize(ctx, SignInRequest{})
	if err != nil {
		return err
	}
	first.verifier = rand.Text() + rand.Text()
	_, err = s.redeem(ctx, first)
	if err := wantRefused("a wrong code_verifier", err, "invalid_grant"); err != nil {
		return err
	}
	issued, err := s.browserToken(ctx, SignInRequest{})
	if err != nil {
		return err
	}
	_, err = s.wantActive(ctx, issued.AccessToken, s.cfg.BrowserClientID, s.cfg.Resource.Audience)
	return err
}

// checkRefreshResource holds the browser client's grant, which named the resource, to that resource, and lets the cli
// client's grant, which named none, refresh for any registered resource.
func (s *suite) checkRefreshResource(ctx context.Context) error {
	browser, err := s.browserToken(ctx, SignInRequest{})
	if err != nil {
		return err
	}
	if err := s.wantRefreshesKeepResource(ctx, s.browserClient(), browser.RefreshToken); err != nil {
		return fmt.Errorf("browser client: %w", err)
	}
	cli, err := s.deviceToken(ctx, SignInRequest{})
	if err != nil {
		return err
	}
	if err := s.wantRefreshesAnyResource(ctx, s.cliClient(), cli.RefreshToken); err != nil {
		return fmt.Errorf("cli client: %w", err)
	}
	return nil
}

// wantRefreshesKeepResource refreshes twice, because an issuer can lose the resource from the refresh token it
// rotates to and only the next access token shows it, and holds each access token to the audience of
// [RFC 8707 §2.2]. It then expects the invalid_target code of [RFC 8707 §2] from a refresh naming another resource.
// An issuer may count that refusal as a use of the token, so nothing can follow it.
//
// [RFC 8707 §2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2
// [RFC 8707 §2.2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2
func (s *suite) wantRefreshesKeepResource(ctx context.Context, client oauthClient, latest string) error {
	if latest == "" {
		return errors.New("no refresh token was issued")
	}
	resource := s.cfg.Resource.Audience
	for attempt := range 2 {
		refreshed, err := s.refresh(ctx, client, latest, resource)
		if err != nil {
			return fmt.Errorf("refresh %d for the same resource: %w", attempt+1, err)
		}
		if _, err := s.wantActive(ctx, refreshed.AccessToken, client.id, resource); err != nil {
			return fmt.Errorf("access token of refresh %d: %w", attempt+1, err)
		}
		latest = refreshed.RefreshToken
	}
	other := throwawaySpec()
	if err := s.registrations.Ensure(ctx, other); err != nil {
		return fmt.Errorf("register %s: %w", other.Audiences, err)
	}
	defer s.release(ctx, other)
	_, err := s.refresh(ctx, client, latest, other.Audiences[0])
	return wantRefused("refresh for another resource", err, "invalid_target")
}

// wantRefreshesAnyResource refreshes for the resource and then for one registered after the sign-in, and holds each
// access token to the audience of [RFC 8707 §2.2].
//
// [RFC 8707 §2.2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2
func (s *suite) wantRefreshesAnyResource(ctx context.Context, client oauthClient, latest string) error {
	later := throwawaySpec()
	if err := s.registrations.Ensure(ctx, later); err != nil {
		return fmt.Errorf("register %s: %w", later.Audiences, err)
	}
	defer s.release(ctx, later)
	for _, resource := range []string{s.cfg.Resource.Audience, later.Audiences[0]} {
		refreshed, err := s.refresh(ctx, client, latest, resource)
		if err != nil {
			return fmt.Errorf("refresh for %s: %w", resource, err)
		}
		if _, err := s.wantActive(ctx, refreshed.AccessToken, client.id, resource); err != nil {
			return fmt.Errorf("access token for %s: %w", resource, err)
		}
		latest = refreshed.RefreshToken
	}
	return nil
}

func (s *suite) checkSignOut(ctx context.Context) error {
	callback, err := url.Parse(s.cfg.BrowserRedirectURI)
	if err != nil {
		return err
	}
	for _, host := range []protocol.Host{protocol.BaseHost, protocol.ConsoleHost} {
		origin, err := protocol.HostOrigin(callback.Scheme+"://"+callback.Host, host, "")
		if err != nil {
			return err
		}
		if err := s.wantSignOut(ctx, origin+"/?signedOut=1"); err != nil {
			return fmt.Errorf("%s origin: %w", host, err)
		}
	}
	return nil
}

// wantSignOut signs in and sends the [OpenID Connect RP-Initiated Logout 1.0 §2] request Holon redirects a browser to,
// with the ID token from sign-in as the hint. A refresh comes first, so that the hint is older than the session's
// latest tokens, as it is when Holon signs out, and so that a refusal below can only come from sign-out. The provider
// must redirect to the signed-out page, [OpenID Connect RP-Initiated Logout 1.0 §3], and the latest tokens must stop
// working.
//
// [OpenID Connect RP-Initiated Logout 1.0 §2]: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout
// [OpenID Connect RP-Initiated Logout 1.0 §3]: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout
func (s *suite) wantSignOut(ctx context.Context, signedOut string) error {
	issued, err := s.browserToken(ctx, SignInRequest{})
	if err != nil {
		return err
	}
	refreshed, err := s.refresh(ctx, s.browserClient(), issued.RefreshToken, s.cfg.Resource.Audience)
	if err != nil {
		return fmt.Errorf("refresh before sign-out: %w", err)
	}
	status, location, err := s.endSession(ctx, issued.IDToken, signedOut)
	if err != nil {
		return fmt.Errorf("sign-out request: %w", err)
	}
	if location != signedOut {
		return fmt.Errorf("sign-out answered status %d and location %q, want a redirect to %q", status, location, signedOut)
	}
	return s.wantEnded(ctx, []session{{s.browserClient(), refreshed}}, "after sign-out")
}

func (s *suite) endSession(ctx context.Context, hint, redirectURI string) (int, string, error) {
	document, err := s.discover(ctx)
	if err != nil {
		return 0, "", err
	}
	query := url.Values{"client_id": {s.cfg.BrowserClientID}, "id_token_hint": {hint}, "post_logout_redirect_uri": {redirectURI}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, document.EndSessionEndpoint+"?"+query.Encode(), nil)
	if err != nil {
		return 0, "", err
	}
	response, err := s.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = response.Body.Close() }()
	return response.StatusCode, response.Header.Get("Location"), nil
}

// checkIssuedScope signs in naming no scope, which at the browser client gets the default of [RFC 6749 §3.3], and then
// naming one the resource registered and one only another resource registered, which gets the first alone. The scope
// response parameter of [RFC 6749 §5.1] and introspection must each answer the issued scope.
//
// [RFC 6749 §3.3]: https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3
// [RFC 6749 §5.1]: https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1
func (s *suite) checkIssuedScope(ctx context.Context) error {
	resource := s.cfg.Resource
	other := throwawaySpec()
	if err := s.registrations.Ensure(ctx, other); err != nil {
		return fmt.Errorf("register %s: %w", other.Audiences, err)
	}
	defer s.release(ctx, other)
	for _, named := range [][]string{nil, {resource.Scopes[0], other.Scopes[0]}} {
		want := resource.Scopes
		if named != nil {
			want = named[:1]
		}
		issued, err := s.browserToken(ctx, SignInRequest{}, named...)
		if err != nil {
			return err
		}
		if err := wantIssuedScope(issued.Scope, want); err != nil {
			return fmt.Errorf("naming %q: %w", named, err)
		}
		result, err := s.wantActive(ctx, issued.AccessToken, s.cfg.BrowserClientID, resource.Audience)
		if err != nil {
			return err
		}
		answered, issuedScopes := strings.Fields(result.Scope), strings.Fields(issued.Scope)
		slices.Sort(answered)
		slices.Sort(issuedScopes)
		if !slices.Equal(answered, issuedScopes) {
			return fmt.Errorf("scope %q at introspection, issued %q", result.Scope, issued.Scope)
		}
	}
	return nil
}

func wantIssuedScope(scope string, want []string) error {
	if err := onlyAllowed(scope, want); err != nil {
		return err
	}
	granted := strings.Fields(scope)
	for _, held := range append([]string{"openid"}, want...) {
		if !slices.Contains(granted, held) {
			return fmt.Errorf("scope %q is held but not issued in %q", held, scope)
		}
	}
	return nil
}
