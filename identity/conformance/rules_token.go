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
	"testing"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/identity"
)

func uniqueAudience() string {
	return "https://conformance-" + strings.ToLower(rand.Text()) + ".example.test/"
}

func (s *suite) checkDiscovery(t testing.TB) { s.discover(t) }

func (s *suite) checkClientCredentials(t testing.TB) {
	resource := s.cfg.Resource
	issued, result := s.serviceToken(t, resource.Audience)
	wantSuccess(t, "token response", onlyAllowed(issued.Scope, resource.Scopes))
	wantSuccess(t, "introspection", onlyAllowed(result.Scope, resource.Scopes))
	_, err := s.clientCredentials(t, resource.Audience, "conformance:unknown-"+strings.ToLower(rand.Text()))
	wantRefused(t, "a scope no resource registered", err, "invalid_scope")
}

func (s *suite) checkIntrospection(t testing.TB) {
	issued, _ := s.serviceToken(t, s.cfg.Resource.Audience)
	for _, caller := range []struct{ name, credential string }{{"no bearer", ""}, {"a wrong bearer", s.cfg.Bearer + "x"}} {
		err := s.postForm(t.Context(), strings.TrimSuffix(s.cfg.Adapter, "/")+"/introspect", url.Values{"token": {issued.AccessToken}}, func(req *http.Request) {
			if caller.credential != "" {
				req.Header.Set("Authorization", "Bearer "+caller.credential)
			}
		}, &struct{}{})
		var refused *rejection
		switch {
		case err == nil:
			t.Fatalf("introspection with %s succeeded, want status 401", caller.name)
		case !errors.As(err, &refused) || refused.Status != http.StatusUnauthorized || !strings.HasPrefix(refused.Challenge, "Bearer"):
			t.Fatalf("introspection with %s: %v, want status 401 with a Bearer challenge", caller.name, err)
		}
	}
	s.wantInactive(t, rand.Text(), "unknown to the issuer")
}

// wantUnusable requests a token for resource, which no registration holds, and expects the invalid_target code of
// [RFC 8707 §2] or a token nothing accepts.
//
// [RFC 8707 §2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2
func (s *suite) wantUnusable(t testing.TB, resource, description string) {
	t.Helper()
	issued, err := s.clientCredentials(t, resource)
	if err != nil {
		wantRefused(t, description, err, "invalid_target")
		return
	}
	s.wantInactive(t, issued.AccessToken, description)
}

func (s *suite) checkUnregisteredAudience(t testing.TB) {
	s.wantUnusable(t, uniqueAudience(), "minted for an audience never registered")
	s.wantUnusable(t, "", "minted for no resource")
	spec := throwawaySpec()
	kept, dropped := spec.Audiences[0], uniqueAudience()
	both := []string{kept, dropped}
	spec.Audiences = both
	s.register(t, spec)
	keptToken, _ := s.serviceToken(t, kept)
	droppedToken, _ := s.serviceToken(t, dropped)
	spec.Audiences = []string{kept}
	s.register(t, spec)
	s.wantInactive(t, droppedToken.AccessToken, "minted for an audience its owner left out")
	s.wantActive(in{t, "a token for an audience its owner kept"}, keptToken.AccessToken, s.cfg.ServiceAccountClientID, kept)
	spec.Audiences = both
	s.register(t, spec)
	s.wantInactive(t, droppedToken.AccessToken, "minted before its resource was registered again")
}

// checkAudienceSubtree expects a token for a URL beneath Resource at a segment boundary, [RFC 3986 §3.3], to carry that
// URL and the scopes a token for Resource carries, a token for a URL on the host of an audience with an empty path to
// carry that URL, and one for a URL beside a registered audience to be unusable.
//
// [RFC 3986 §3.3]: https://www.rfc-editor.org/rfc/rfc3986.html#section-3.3
func (s *suite) checkAudienceSubtree(t testing.TB) {
	audience := s.cfg.Resource.Audience
	beneath := strings.TrimSuffix(audience, "/") + "/conformance-" + strings.ToLower(rand.Text())
	_, registered := s.serviceToken(t, audience)
	_, result := s.serviceToken(t, beneath)
	if !slices.Equal(sortedScopes(registered.Scope), sortedScopes(result.Scope)) {
		t.Fatalf("scope %q for %s, beneath %s whose token carries %q", result.Scope, beneath, audience, registered.Scope)
	}
	spec := throwawaySpec()
	root, nested := strings.TrimSuffix(spec.Audiences[0], "/"), uniqueAudience()+"mcp"
	spec.Audiences = []string{root, nested}
	s.register(t, spec)
	s.serviceToken(t, root+"/")
	s.serviceToken(t, root+"/mcp/beta")
	s.wantUnusable(t, nested+"b", "minted for a URL beside a registered audience")
	s.wantUnusable(t, nested+"/../beta", "minted for a URL with dot segments")
}

func sortedScopes(scope string) []string { return slices.Sorted(strings.FieldsSeq(scope)) }

func (s *suite) register(t testing.TB, spec identity.Spec) {
	t.Helper()
	wantSuccess(t, fmt.Sprintf("register %s", spec.Audiences), s.registrations.Ensure(t.Context(), spec))
	t.Cleanup(func() {
		_ = s.registrations.Ensure(context.WithoutCancel(t.Context()), identity.Spec{Kind: spec.Kind, UID: spec.UID})
	})
}

func throwawaySpec() identity.Spec {
	return identity.Spec{Kind: "ConformanceResource", UID: strings.ToLower(rand.Text()), Audiences: []string{uniqueAudience()}, Scopes: []string{"conformance:read"}}
}

func (s *suite) checkBrowserClient(t testing.TB) {
	first, err := s.authorize(t, SignInRequest{})
	wantSuccess(t, "browser sign-in", err)
	first.verifier = rand.Text() + rand.Text()
	_, err = s.redeem(t, first)
	wantRefused(t, "a wrong code_verifier", err, "invalid_grant")
	s.wantActive(t, s.browserToken(t, SignInRequest{}).AccessToken, s.cfg.BrowserClientID, s.cfg.Resource.Audience)
}

// checkRefreshResource holds the browser client's grant, which named the resource, to that resource, and lets the cli
// client's grant, which named none, refresh for any registered resource.
func (s *suite) checkRefreshResource(t testing.TB) {
	s.wantRefreshesKeepResource(in{t, "browser client"}, s.browserClient(), s.browserToken(t, SignInRequest{}).RefreshToken)
	s.wantRefreshesAnyResource(in{t, "cli client"}, s.cliClient(), s.deviceToken(t, SignInRequest{}).RefreshToken)
}

// wantRefreshesKeepResource refreshes twice, because an issuer can lose the resource from the refresh token it
// rotates to and only the next access token shows it, and holds each access token to the audience of
// [RFC 8707 §2.2]. It then expects the invalid_target code of [RFC 8707 §2] from a refresh naming another resource.
// An issuer may count that refusal as a use of the token, so nothing can follow it.
//
// [RFC 8707 §2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2
// [RFC 8707 §2.2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2
func (s *suite) wantRefreshesKeepResource(t testing.TB, client oauthClient, latest string) {
	t.Helper()
	if latest == "" {
		t.Fatalf("no refresh token was issued")
	}
	for attempt := range 2 {
		refreshed, _ := s.wantRefreshed(in{t, fmt.Sprintf("refresh %d", attempt+1)}, client, latest, s.cfg.Resource.Audience)
		latest = refreshed.RefreshToken
	}
	other := throwawaySpec()
	s.register(t, other)
	_, err := s.refresh(t, client, latest, other.Audiences[0])
	wantRefused(t, "refresh for another resource", err, "invalid_target")
}

// wantRefreshesAnyResource refreshes for the resource and then for one registered after the sign-in, and holds each
// access token to the audience of [RFC 8707 §2.2].
//
// [RFC 8707 §2.2]: https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2
func (s *suite) wantRefreshesAnyResource(t testing.TB, client oauthClient, latest string) {
	t.Helper()
	later := throwawaySpec()
	s.register(t, later)
	for _, resource := range []string{s.cfg.Resource.Audience, later.Audiences[0]} {
		refreshed, _ := s.wantRefreshed(t, client, latest, resource)
		latest = refreshed.RefreshToken
	}
}

func (s *suite) checkSignOut(t testing.TB) {
	callback, err := url.Parse(s.cfg.BrowserRedirectURI)
	wantSuccess(t, "BrowserRedirectURI", err)
	for _, host := range []protocol.Host{protocol.BaseHost, protocol.ConsoleHost} {
		origin, err := protocol.HostOrigin(callback.Scheme+"://"+callback.Host, host, "")
		wantSuccess(t, "BrowserRedirectURI", err)
		s.wantSignOut(in{t, string(host) + " origin"}, origin+"/?signedOut=1")
	}
}

// wantSignOut signs in and sends the [OpenID Connect RP-Initiated Logout 1.0 §2] request Holon redirects a browser to,
// with the ID token from sign-in as the hint. A refresh comes first, so that the hint is older than the session's
// latest tokens, as it is when Holon signs out, and so that a refusal below can only come from sign-out. The provider
// must redirect to the signed-out page, [OpenID Connect RP-Initiated Logout 1.0 §3], and the latest tokens must stop
// working.
//
// [OpenID Connect RP-Initiated Logout 1.0 §2]: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RPLogout
// [OpenID Connect RP-Initiated Logout 1.0 §3]: https://openid.net/specs/openid-connect-rpinitiated-1_0.html#RedirectionAfterLogout
func (s *suite) wantSignOut(t testing.TB, signedOut string) {
	t.Helper()
	issued := s.browserToken(t, SignInRequest{})
	refreshed, _ := s.wantRefreshed(in{t, "refresh before sign-out"}, s.browserClient(), issued.RefreshToken, s.cfg.Resource.Audience)
	query := url.Values{"client_id": {s.cfg.BrowserClientID}, "id_token_hint": {issued.IDToken}, "post_logout_redirect_uri": {signedOut}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.discover(t).EndSessionEndpoint+"?"+query.Encode(), nil)
	wantSuccess(t, "sign-out request", err)
	response, err := s.http.Do(req)
	wantSuccess(t, "sign-out request", err)
	_ = response.Body.Close()
	if location := response.Header.Get("Location"); location != signedOut {
		t.Fatalf("sign-out answered status %d and location %q, want a redirect to %q", response.StatusCode, location, signedOut)
	}
	s.wantEnded(t, []session{{s.browserClient(), refreshed}}, "after sign-out")
}

// checkIssuedScope signs in naming no scope, which at the browser client gets the default of [RFC 6749 §3.3], and then
// naming one the resource registered and one only another resource registered, which gets the first alone. The scope
// response parameter of [RFC 6749 §5.1] and introspection must each answer the issued scope.
//
// [RFC 6749 §3.3]: https://www.rfc-editor.org/rfc/rfc6749.html#section-3.3
// [RFC 6749 §5.1]: https://www.rfc-editor.org/rfc/rfc6749.html#section-5.1
func (s *suite) checkIssuedScope(t testing.TB) {
	resource, other := s.cfg.Resource, throwawaySpec()
	s.register(t, other)
	for _, named := range [][]string{nil, {resource.Scopes[0], other.Scopes[0]}} {
		want := resource.Scopes
		if named != nil {
			want = named[:1]
		}
		issued := s.browserToken(t, SignInRequest{}, named...)
		wantSuccess(t, fmt.Sprintf("naming %q", named), wantIssuedScope(issued.Scope, want))
		result := s.wantActive(t, issued.AccessToken, s.cfg.BrowserClientID, resource.Audience)
		if !slices.Equal(sortedScopes(result.Scope), sortedScopes(issued.Scope)) {
			t.Fatalf("scope %q at introspection, issued %q", result.Scope, issued.Scope)
		}
	}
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
