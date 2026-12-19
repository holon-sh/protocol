package conformance

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/holon-sh/protocol/identity/invitation"
	"github.com/holon-sh/protocol/identity/scim"
)

const (
	invitationLifetime = time.Hour
	expiringLifetime   = time.Second
)

func (s *suite) invite(t testing.TB, request invitation.Invitation) invitation.Result {
	t.Helper()
	result, err := s.invitations.Invite(t.Context(), request)
	wantSuccess(t, "invite", err)
	s.deleteAfter(t, result.UserID)
	return result
}

func (s *suite) checkInvitation(t testing.TB) {
	capabilities, err := s.users.Capabilities(t.Context())
	wantSuccess(t, "capabilities", err)
	group := s.permissionGroup(t)
	request := invitation.Invitation{Email: uniqueEmail(), Groups: []string{group.ID}, Lifetime: invitationLifetime}
	result := s.invite(t, request)
	wantSuccess(t, "invitation result", validateResult(result, capabilities, request.Lifetime, time.Now()))
	user, err := s.users.GetUser(t.Context(), result.UserID)
	wantSuccess(t, "get the invited user", err)
	if user.UserName != request.Email || !holdsRef(user.Groups, group.ID) {
		t.Fatalf("invited user %s holds groups %+v", user.UserName, user.Groups)
	}
	if repeated := s.invite(t, request); repeated.UserID != result.UserID {
		t.Fatalf("a repeat invited user %q, want %q", repeated.UserID, result.UserID)
	}
}

func validateResult(result invitation.Result, capabilities scim.Capabilities, lifetime time.Duration, now time.Time) error {
	switch {
	case result.UserID == "":
		return errors.New("result has no userId")
	case result.Sent != capabilities.Invitations:
		return fmt.Errorf("sent is %v but the capabilities say invitations %v", result.Sent, capabilities.Invitations)
	case result.Sent && !result.ExpiresAt.After(now):
		return fmt.Errorf("expiresAt %s is not in the future", result.ExpiresAt)
	case result.Sent && result.ExpiresAt.After(now.Add(lifetime+time.Minute)):
		return fmt.Errorf("expiresAt %s outlives the lifetime %s", result.ExpiresAt, lifetime)
	}
	return nil
}

func (s *suite) checkTemporaryPassword(t testing.TB) {
	person, signIn := s.createSignIn(t)
	reused := signIn
	reused.NewPassword = signIn.Password
	if _, err := s.authorize(t, reused); err == nil {
		t.Fatalf("the issuer accepted the temporary password as the new one")
	}
	_, err := s.authorize(t, signIn)
	wantSuccess(t, "first sign-in with a new password", err)
	s.wantSetUp(t, person.ID)
}

func (s *suite) wantSetUp(t testing.TB, userID string) {
	t.Helper()
	user, err := s.users.GetUser(t.Context(), userID)
	wantSuccess(t, "get", err)
	if user.Holon == nil || user.Holon.PendingSetup {
		t.Fatalf("the person finished setting up but pendingSetup is %+v", user.Holon)
	}
	if user.Name == nil || *user.Name != personName {
		t.Fatalf("the name collected at sign-in is %+v, want %+v", user.Name, personName)
	}
}

func (s *suite) checkInvitationLink(t testing.TB) {
	email := uniqueEmail()
	result := s.invite(t, invitation.Invitation{Email: email, Lifetime: invitationLifetime})
	if !result.Sent {
		t.Skip("the backend cannot send mail, so there is no link to follow")
	}
	link := SignInRequest{Invitation: true, UserName: email, NewPassword: temporaryPassword(), Name: &personName}
	_, err := s.cfg.SignIn(t.Context(), link)
	wantSuccess(t, "following the link", err)
	s.wantSetUp(t, result.UserID)
	link.NewPassword = temporaryPassword()
	if _, err := s.cfg.SignIn(t.Context(), link); err == nil {
		t.Fatalf("the link was accepted after the person finished setting up")
	}
	link.UserName = uniqueEmail()
	expiring := s.invite(t, invitation.Invitation{Email: link.UserName, Lifetime: expiringLifetime})
	wantSuccess(t, "wait for the link to expire", s.wait(t.Context(), time.Until(expiring.ExpiresAt)+time.Second))
	if _, err := s.cfg.SignIn(t.Context(), link); err == nil {
		t.Fatalf("the link was accepted after its lifetime")
	}
}
