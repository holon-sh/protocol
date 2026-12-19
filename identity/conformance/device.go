package conformance

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"testing"
	"time"
)

const (
	deviceGrantType    = "urn:ietf:params:oauth:grant-type:device_code"
	defaultPollSeconds = 5
	slowDownIncrement  = 5 * time.Second
)

// deviceAuthorization is the response of [RFC 8628 §3.2].
//
// [RFC 8628 §3.2]: https://www.rfc-editor.org/rfc/rfc8628.html#section-3.2
type deviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval,omitempty"`
}

func (d deviceAuthorization) validate() error {
	switch {
	case d.DeviceCode == "":
		return errors.New("device authorization has no device_code")
	case d.UserCode == "":
		return errors.New("device authorization has no user_code")
	case !httpsEndpoint(d.VerificationURI):
		return fmt.Errorf("verification_uri %q is not an HTTPS URL", d.VerificationURI)
	case d.ExpiresIn <= 0:
		return fmt.Errorf("expires_in %d is not positive", d.ExpiresIn)
	case d.Interval < 0:
		return fmt.Errorf("interval %d is negative", d.Interval)
	}
	return nil
}

// deviceToken drives the device authorization grant of [RFC 8628 §3] as the public cli client for person, naming no
// resource, with offline_access, which must yield a refresh token.
//
// [RFC 8628 §3]: https://www.rfc-editor.org/rfc/rfc8628.html#section-3
func (s *suite) deviceToken(t testing.TB, person SignInRequest) token {
	t.Helper()
	client := s.cliClient()
	var device deviceAuthorization
	request := url.Values{"scope": {"openid offline_access"}}
	err := s.post(t.Context(), s.discover(t).DeviceAuthorizationEndpoint, client, request, &device)
	wantSuccess(t, "device authorization request", err)
	wantSuccess(t, "device authorization response", device.validate())
	poll := url.Values{"grant_type": {deviceGrantType}, "device_code": {device.DeviceCode}}
	_, err = s.exchange(t, client, poll)
	wantRefused(t, "a poll before sign-in", err, "authorization_pending")
	person.AuthorizationURL, person.UserCode = cmp.Or(device.VerificationURIComplete, device.VerificationURI), device.UserCode
	_, err = s.cfg.SignIn(t.Context(), person)
	wantSuccess(t, "device sign-in", err)
	issued := s.pollDevice(t, client, device, poll)
	if issued.RefreshToken == "" {
		t.Fatalf("the device grant with offline_access issued no refresh token")
	}
	return issued
}

// checkCLIClient takes a device grant and refreshes it for the resource, which also shows that a refusal below can
// only come from revocation. It expects the person to hold the sub they hold at the browser client, the public
// subject type of [OpenID Connect Core 1.0 §8], then revokes the latest refresh token as [RFC 7009 §2.1] describes
// and expects the invalid_grant of [RFC 6749 §5.2] from using it.
//
// [OpenID Connect Core 1.0 §8]: https://openid.net/specs/openid-connect-core-1_0.html#SubjectIDTypes
// [RFC 6749 §5.2]: https://www.rfc-editor.org/rfc/rfc6749.html#section-5.2
// [RFC 7009 §2.1]: https://www.rfc-editor.org/rfc/rfc7009.html#section-2.1
func (s *suite) checkCLIClient(t testing.TB) {
	client, resource := s.cliClient(), s.cfg.Resource.Audience
	issued := s.deviceToken(t, SignInRequest{})
	refreshed, cli := s.wantRefreshed(in{t, "refresh before revocation"}, client, issued.RefreshToken, resource)
	signedIn := s.browserToken(t, SignInRequest{})
	browser := s.wantActive(t, signedIn.AccessToken, s.cfg.BrowserClientID, resource)
	if browser.Subject != cli.Subject {
		t.Fatalf("one person has sub %q at the cli client and %q at the browser client", cli.Subject, browser.Subject)
	}
	revocation := url.Values{"token": {refreshed.RefreshToken}, "token_type_hint": {"refresh_token"}}
	wantSuccess(t, "revocation request", s.post(t.Context(), s.discover(t).RevocationEndpoint, client, revocation, nil))
	_, err := s.refresh(t, client, refreshed.RefreshToken, resource)
	wantRefused(t, "a revoked refresh token", err, "invalid_grant")
}

// pollDevice repeats the request of [RFC 8628 §3.4], at the interval of [RFC 8628 §3.2] and backing off as
// [RFC 8628 §3.5] requires.
//
// [RFC 8628 §3.2]: https://www.rfc-editor.org/rfc/rfc8628.html#section-3.2
// [RFC 8628 §3.4]: https://www.rfc-editor.org/rfc/rfc8628.html#section-3.4
// [RFC 8628 §3.5]: https://www.rfc-editor.org/rfc/rfc8628.html#section-3.5
func (s *suite) pollDevice(t testing.TB, client oauthClient, device deviceAuthorization, poll url.Values) token {
	t.Helper()
	interval := time.Duration(cmp.Or(device.Interval, defaultPollSeconds)) * time.Second
	for remaining := time.Duration(device.ExpiresIn) * time.Second; remaining > 0; remaining -= interval {
		wantSuccess(t, "device token poll", s.wait(t.Context(), interval))
		issued, err := s.exchange(t, client, poll)
		if err == nil {
			return issued
		}
		var refused *rejection
		if errors.As(err, &refused) && refused.Code == "slow_down" {
			interval += slowDownIncrement
			continue
		}
		wantRefused(t, "device token poll", err, "authorization_pending")
	}
	t.Fatalf("the device code expired while polling")
	return token{}
}
