package conformance

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/holon-sh/protocol"
	"github.com/holon-sh/protocol/identity/invitation"
	"github.com/holon-sh/protocol/identity/scim"
)

func newTestSuite(t *testing.T, p *provider) *suite {
	t.Helper()
	s, err := newSuite(p.config())
	if err != nil {
		t.Fatal(err)
	}
	s.wait = p.advance
	return s
}

// verdict stands in for the test a rule fails or skips, and keeps the message.
type verdict struct {
	testing.TB
	failure, skip string
}

func (v *verdict) Fatalf(format string, args ...any) {
	v.failure = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func (v *verdict) Skip(args ...any) {
	v.skip = fmt.Sprint(args...)
	runtime.Goexit()
}

func judge(t *testing.T, p *provider, check func(*suite, testing.TB)) *verdict {
	t.Helper()
	s, v, done := newTestSuite(t, p), &verdict{TB: t}, make(chan struct{})
	go func() {
		defer close(done)
		check(s, v)
	}()
	<-done
	return v
}

func TestRunPassesAConformantBackend(t *testing.T) {
	runRules(t, newTestSuite(t, newProvider(t, faults{})))
}

func TestRunSkipsBrowserRulesWithoutTheHook(t *testing.T) {
	cfg := newProvider(t, faults{}).config()
	cfg.SignIn = nil
	Run(t, cfg)
}

func TestEveryRuleIsDetected(t *testing.T) {
	for _, test := range []struct {
		name   string
		check  func(*suite, testing.TB)
		faults faults
		want   string
	}{
		{"issuer differs", (*suite).checkDiscovery, faults{wrongIssuer: true}, "issuer"},
		{"unregistered scope granted", (*suite).checkClientCredentials, faults{leakScope: true}, leakedScope},
		{"unknown scope accepted", (*suite).checkClientCredentials, faults{unknownScopeAccepted: true}, "invalid_scope"},
		{"no bearer accepted", (*suite).checkIntrospection, faults{openIntrospection: true}, "no bearer"},
		{"unknown token active", (*suite).checkIntrospection, faults{activeUnknownToken: true}, "unknown to the issuer"},
		{"client_id differs", (*suite).checkIntrospection, faults{wrongClientID: true}, "client_id"},
		{"aud differs", (*suite).checkIntrospection, faults{wrongAudience: true}, "aud"},
		{"never-registered audience active", (*suite).checkUnregisteredAudience, faults{mintUnregistered: true, activeAfterDelete: true}, "never registered"},
		{"no resource active", (*suite).checkUnregisteredAudience, faults{noResourceDefaults: true}, "for no resource"},
		{"left-out audience active", (*suite).checkUnregisteredAudience, faults{activeAfterDelete: true}, "its owner left out"},
		{"kept audience inactive", (*suite).checkUnregisteredAudience, faults{ensureRenewsKept: true}, "its owner kept"},
		{"URL beneath an audience refused", (*suite).checkAudienceSubtree, faults{exactAudience: true}, "invalid_target"},
		{"URL beneath an audience answered with the audience", (*suite).checkAudienceSubtree, faults{registrationAudience: true}, "aud"},
		{"URL beneath an audience given its own scopes", (*suite).checkAudienceSubtree, faults{scopeOfURL: true}, "whose token carries"},
		{"URL beneath an empty-path audience refused", (*suite).checkAudienceSubtree, faults{rootNeedsSlash: true}, "token for https://conformance-"},
		{"URL beside an audience accepted", (*suite).checkAudienceSubtree, faults{audiencePrefix: true}, "beside a registered audience"},
		{"URL with dot segments accepted", (*suite).checkAudienceSubtree, faults{dotSegments: true}, "dot segments"},
		{"count ignored", (*suite).checkSCIMList, faults{countIgnored: true}, "first page"},
		{"zero count returns resources", (*suite).checkSCIMList, faults{zeroCountReturnsAll: true}, "count 0"},
		{"filter ignored", (*suite).checkSCIMFilter, faults{filterIgnored: true}, "filter"},
		{"no pendingSetup", (*suite).checkSCIMCreate, faults{noPendingSetup: true}, "pendingSetup"},
		{"duplicate userName accepted", (*suite).checkSCIMCreate, faults{duplicateUserName: true}, "one userName"},
		{"group created twice", (*suite).checkSCIMCreateGroup, faults{duplicateGroup: true}, "one externalId succeeded"},
		{"created group unlisted", (*suite).checkSCIMCreateGroup, faults{listDropsCreatedGroups: true}, "does not include"},
		{"patch ignored", (*suite).checkSCIMPatch, faults{patchIgnored: true}, "replace active"},
		{"members ignored", (*suite).checkSCIMPatch, faults{membersIgnored: true}, "membership"},
		{"delete keeps the user", (*suite).checkSCIMDelete, faults{deleteKeeps: true}, "after delete"},
		{"delete keeps the person's tokens", (*suite).checkSCIMDeactivation, faults{deleteKeepsTokens: true}, "of a deleted person"},
		{"deactivation ignored", (*suite).checkSCIMDeactivation, faults{patchIgnored: true}, "browser sign-in of a deactivated person"},
		{"deactivation only suspends tokens", (*suite).checkSCIMDeactivation, faults{disableOnly: true}, "browser sign-in of a reactivated person"},
		{"deactivation keeps offline refresh tokens", (*suite).checkSCIMDeactivation, faults{keepsOffline: true}, "cli refresh token of a reactivated person"},
		{"reactivation leaves the person unable to sign in", (*suite).checkSCIMDeactivation, faults{reactivationIgnored: true}, "sign-in after reactivation"},
		{"sent disagrees with capabilities", (*suite).checkInvitation, faults{sentWithoutCapability: true}, "capabilities"},
		{"repeat invites a new user", (*suite).checkInvitation, faults{inviteNewUserEachTime: true}, "repeat"},
		{"groups dropped", (*suite).checkInvitation, faults{inviteDropsGroups: true}, "groups"},
		{"list drops groups", (*suite).checkSCIMListGroups, faults{listDropsGroups: true}, "groups"},
		{"any verifier accepted", (*suite).checkBrowserClient, faults{anyVerifier: true}, "code_verifier"},
		{"device token issued before sign-in", (*suite).checkCLIClient, faults{deviceApprovedEarly: true}, "before sign-in"},
		{"no refresh token with offline_access", (*suite).checkCLIClient, faults{deviceNoRefresh: true}, "no refresh token"},
		{"one person has two subjects", (*suite).checkCLIClient, faults{pairwiseSubject: true}, "at the browser client"},
		{"refresh answers invalid_grant", (*suite).checkRefreshResource, faults{refreshInvalidGrant: true}, "invalid_grant"},
		{"cli refresh bound to its first resource", (*suite).checkRefreshResource, faults{cliRefreshBound: true}, "cli client: refresh for"},
		{"revoked refresh token still refreshes", (*suite).checkCLIClient, faults{revocationIgnored: true}, "a revoked refresh token"},
		{"no refresh token ever refreshes", (*suite).checkCLIClient, faults{refreshRefused: true}, "refresh before revocation"},
		{"held scope issued only when named", (*suite).checkIssuedScope, faults{scopeOnlyWhenNamed: true}, "held but not issued"},
		{"held scope issued unnamed", (*suite).checkIssuedScope, faults{unnamedGranted: true}, testScopes[1]},
		{"named scope the resource lacks issued", (*suite).checkIssuedScope, faults{unusedNamedGranted: true}, "conformance:read"},
		{"introspection answers another scope", (*suite).checkIssuedScope, faults{scopeDroppedAtIntrospection: true}, "at introspection, issued"},
		{"sign-out keeps the access token", (*suite).checkSignOut, faults{signOutKeepsAccess: true}, "browser sign-in after sign-out"},
		{"sign-out keeps the refresh token", (*suite).checkSignOut, faults{signOutKeepsRefresh: true}, "browser refresh token after sign-out"},
		{"signed-out page unregistered on the base origin", (*suite).checkSignOut, faults{signedOutUnregistered: protocol.BaseHost}, "base origin: sign-out answered"},
		{"signed-out page unregistered on the console origin", (*suite).checkSignOut, faults{signedOutUnregistered: protocol.ConsoleHost}, "console origin: sign-out answered"},
		{"refresh refused before sign-out", (*suite).checkSignOut, faults{refreshRefused: true}, "refresh before sign-out"},
		{"sub is not the SCIM id", (*suite).checkSCIMIDIsSubject, faults{subjectNotUserID: true}, "by sub"},
		{"get by sub lists no groups", (*suite).checkSCIMIDIsSubject, faults{membersIgnored: true}, "groups"},
		{"same password accepted", (*suite).checkTemporaryPassword, faults{samePasswordAccepted: true}, "accepted the temporary password"},
		{"name not collected", (*suite).checkTemporaryPassword, faults{nameNotCollected: true}, "name"},
		{"still pending after setup", (*suite).checkTemporaryPassword, faults{stillPending: true}, "pendingSetup"},
		{"link reusable", (*suite).checkInvitationLink, faults{linkReusable: true}, "after the person finished"},
		{"link never expires", (*suite).checkInvitationLink, faults{linkNeverExpires: true}, "after its lifetime"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if v := judge(t, newProvider(t, test.faults), test.check); v.failure == "" || !strings.Contains(v.failure, test.want) {
				t.Fatalf("the rule failed with %q, want %q", v.failure, test.want)
			}
		})
	}
}

func TestConformantVariants(t *testing.T) {
	for _, test := range []struct {
		name      string
		check     func(*suite, testing.TB)
		faults    faults
		slowDowns int
		skips     bool
	}{
		{name: "an issuer may mint an inactive token for an unregistered audience", check: (*suite).checkUnregisteredAudience, faults: faults{mintUnregistered: true}},
		{name: "a backend without mail passes the invitation rule", check: (*suite).checkInvitation, faults: faults{noMail: true}},
		{name: "a backend without mail skips the link rule", check: (*suite).checkInvitationLink, faults: faults{noMail: true}, skips: true},
		{name: "an issuer without a complete verification URI", check: (*suite).checkCLIClient, faults: faults{noCompleteVerificationURI: true}},
		{name: "an issuer that asks for slower polling", check: (*suite).checkCLIClient, faults: faults{slowDownOnce: true}, slowDowns: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := newProvider(t, test.faults)
			if v := judge(t, p, test.check); v.failure != "" || (v.skip != "") != test.skips || p.slowDowns != test.slowDowns {
				t.Fatalf("failed with %q, skipped with %q, slow_down answered %d times", v.failure, v.skip, p.slowDowns)
			}
		})
	}
}

func wantRejected[T any](t *testing.T, valid T, validate func(T) error, changes map[string]func(*T)) {
	t.Helper()
	if err := validate(valid); err != nil {
		t.Fatal(err)
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			changed := valid
			change(&changed)
			if validate(changed) == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestDeviceAuthorizationValidate(t *testing.T) {
	valid := deviceAuthorization{DeviceCode: "d", UserCode: "u", VerificationURI: "https://issuer.example/verify", ExpiresIn: 600}
	wantRejected(t, valid, deviceAuthorization.validate, map[string]func(*deviceAuthorization){
		"no device code":    func(d *deviceAuthorization) { d.DeviceCode = "" },
		"no user code":      func(d *deviceAuthorization) { d.UserCode = "" },
		"plain HTTP":        func(d *deviceAuthorization) { d.VerificationURI = "http://issuer.example/verify" },
		"no expiry":         func(d *deviceAuthorization) { d.ExpiresIn = 0 },
		"negative interval": func(d *deviceAuthorization) { d.Interval = -1 },
	})
}

func TestNewSuiteRejects(t *testing.T) {
	valid := Config{
		Issuer: "https://issuer.example", Adapter: "https://adapter.example", Bearer: "bearer",
		BrowserClientID: "browser", BrowserClientSecret: "secret", CLIClientID: "cli",
		ServiceAccountClientID: "service", ServiceAccountClientSecret: "secret",
		Resource: Resource{Audience: "https://resource.example", Scopes: []string{"read"}}, HTTP: http.DefaultClient,
	}
	validate := func(cfg Config) error {
		_, err := newSuite(cfg)
		return err
	}
	wantRejected(t, valid, validate, map[string]func(*Config){
		"no service account": func(c *Config) { c.ServiceAccountClientID = "" },
		"plain HTTP adapter": func(c *Config) { c.Adapter = "http://adapter.example" },
		"hook without redirect": func(c *Config) {
			c.SignIn = func(context.Context, SignInRequest) (*url.URL, error) { return nil, nil }
		},
	})
}

func TestPKCEChallengeMatchesTheRFCVector(t *testing.T) {
	if got := pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("challenge %q", got)
	}
}

func TestDiscoveryValidate(t *testing.T) {
	valid := discovery{
		Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/a", DeviceAuthorizationEndpoint: "https://issuer.example/d",
		TokenEndpoint: "https://issuer.example/t", RevocationEndpoint: "https://issuer.example/r", EndSessionEndpoint: "https://issuer.example/e", JWKSURI: "https://issuer.example/k",
		CodeChallengeMethods: []string{"plain", "S256"},
	}
	validate := func(d discovery) error { return d.validate("https://issuer.example") }
	wantRejected(t, valid, validate, map[string]func(*discovery){
		"another issuer":         func(d *discovery) { d.Issuer = "https://issuer.example/" },
		"no authorization":       func(d *discovery) { d.AuthorizationEndpoint = "" },
		"no device":              func(d *discovery) { d.DeviceAuthorizationEndpoint = "" },
		"no revocation":          func(d *discovery) { d.RevocationEndpoint = "" },
		"no end session":         func(d *discovery) { d.EndSessionEndpoint = "" },
		"no jwks":                func(d *discovery) { d.JWKSURI = "" },
		"plain HTTP token":       func(d *discovery) { d.TokenEndpoint = "http://issuer.example/t" },
		"plain PKCE only":        func(d *discovery) { d.CodeChallengeMethods = []string{"plain"} },
		"no client_secret_basic": func(d *discovery) { d.TokenEndpointAuth = []string{"private_key_jwt"} },
	})
}

func TestAuthorizationCode(t *testing.T) {
	const redirectURI, state = "https://holon.example/callback", "state"
	for name, raw := range map[string]string{
		"other target": "https://elsewhere.example/callback?code=abc&state=state",
		"wrong state":  "https://holon.example/callback?code=abc&state=other",
		"error":        "https://holon.example/callback?error=access_denied&state=state",
	} {
		t.Run(name, func(t *testing.T) {
			redirect, err := url.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if code, err := authorizationCode(redirect, redirectURI, state); err == nil {
				t.Fatalf("accepted code %q", code)
			}
		})
	}
}

func TestValidateResult(t *testing.T) {
	now := time.Unix(1000, 0)
	valid := invitation.Result{UserID: "u", Sent: true, ExpiresAt: now.Add(time.Hour)}
	validate := func(result invitation.Result) error {
		return validateResult(result, scim.Capabilities{Invitations: true}, time.Hour, now)
	}
	wantRejected(t, valid, validate, map[string]func(*invitation.Result){
		"no user":                      func(r *invitation.Result) { r.UserID = "" },
		"not sent with the capability": func(r *invitation.Result) { r.Sent = false },
		"already expired":              func(r *invitation.Result) { r.ExpiresAt = now },
		"outlives the lifetime":        func(r *invitation.Result) { r.ExpiresAt = now.Add(2 * time.Hour) },
	})
}
