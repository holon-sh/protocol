package conformance

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/holon-sh/protocol/identity"
	"github.com/holon-sh/protocol/identity/scim"
)

const (
	scimMediaType = "application/scim+json"
	maxCount      = 200
)

var personName = scim.Name{GivenName: "Conformance", FamilyName: "Test"}

func uniqueEmail() string {
	return "conformance-" + strings.ToLower(rand.Text()) + "@example.test"
}

func temporaryPassword() string {
	return "Conformance-1-" + rand.Text()
}

func (s *suite) createPerson(t testing.TB, password string) scim.User {
	t.Helper()
	email := uniqueEmail()
	created, err := s.users.CreateUser(t.Context(), scim.User{
		UserName: email, Emails: []scim.Email{{Value: email, Primary: true}}, Active: true, Password: password,
	})
	wantSuccess(t, "create "+email, err)
	s.deleteAfter(t, created.ID)
	return created
}

func (s *suite) deleteAfter(t testing.TB, id string) {
	t.Cleanup(func() { _ = s.users.DeleteUser(context.WithoutCancel(t.Context()), id) })
}

func (s *suite) permissionGroup(t testing.TB) scim.Group {
	t.Helper()
	groups, err := s.users.ListGroups(t.Context(), 1, 1)
	wantSuccess(t, "list groups", err)
	if len(groups.Resources) != 1 {
		t.Fatalf("no permission-set group exists: register Config.Resource with a binding")
	}
	return groups.Resources[0]
}

func (s *suite) joinGroup(t testing.TB, userID string) string {
	t.Helper()
	group := s.permissionGroup(t)
	_, err := s.users.PatchGroup(t.Context(), group.ID, addMember(userID))
	wantSuccess(t, "add members", err)
	t.Cleanup(func() {
		_, _ = s.users.PatchGroup(context.WithoutCancel(t.Context()), group.ID, removeMember(userID))
	})
	return group.ID
}

// replaceOperation, addMember and removeMember build the shapes of [RFC 7644 §3.5.2] that Holon sends.
//
// [RFC 7644 §3.5.2]: https://www.rfc-editor.org/rfc/rfc7644.html#section-3.5.2
func replaceOperation(path string, value any) scim.Patch {
	data, _ := json.Marshal(value)
	return scim.Patch{Operations: []scim.Operation{{Op: "replace", Path: path, Value: data}}}
}

func addMember(userID string) scim.Patch {
	data, _ := json.Marshal([]scim.Ref{{Value: userID}})
	return scim.Patch{Operations: []scim.Operation{{Op: "add", Path: "members", Value: data}}}
}

func removeMember(userID string) scim.Patch {
	literal, _ := json.Marshal(userID)
	return scim.Patch{Operations: []scim.Operation{{Op: "remove", Path: "members[value eq " + string(literal) + "]"}}}
}

func holdsRef(refs []scim.Ref, value string) bool {
	return slices.ContainsFunc(refs, func(ref scim.Ref) bool { return ref.Value == value })
}

func wantListed[T any](t testing.TB, id string, list func(context.Context, int, int) (scim.Page[T], error), identify func(T) string) T {
	t.Helper()
	for start := 1; ; start += maxCount {
		page, err := list(t.Context(), start, maxCount)
		wantSuccess(t, "list", err)
		if i := slices.IndexFunc(page.Resources, func(resource T) bool { return identify(resource) == id }); i >= 0 {
			return page.Resources[i]
		}
		if start+maxCount > page.TotalResults {
			t.Fatalf("the list does not include %s", id)
		}
	}
}

func (s *suite) checkSCIMList(t testing.TB) {
	for range 2 {
		s.createPerson(t, temporaryPassword())
	}
	first, err := s.users.ListUsers(t.Context(), 1, 1)
	wantSuccess(t, "first page", err)
	if first.TotalResults < 2 || first.StartIndex != 1 || first.ItemsPerPage != 1 || len(first.Resources) != 1 {
		t.Fatalf("first page of one: %+v", first)
	}
	second, err := s.users.ListUsers(t.Context(), 2, 1)
	wantSuccess(t, "second page", err)
	if second.StartIndex != 2 || len(second.Resources) != 1 || second.Resources[0].ID == first.Resources[0].ID {
		t.Fatalf("second page of one: %+v after %+v", second, first)
	}
	total, err := s.users.ListUsers(t.Context(), 1, 0)
	wantSuccess(t, "count 0", err)
	if total.TotalResults < 2 || len(total.Resources) != 0 {
		t.Fatalf("count 0 must report only the total: %+v", total)
	}
	capped, err := s.users.ListUsers(t.Context(), 1, maxCount+1)
	wantSuccess(t, "count above the cap", err)
	if len(capped.Resources) > maxCount || capped.ItemsPerPage > maxCount {
		t.Fatalf("count above the cap returned %d resources", len(capped.Resources))
	}
}

func (s *suite) checkSCIMListGroups(t testing.TB) {
	person := s.createPerson(t, temporaryPassword())
	groupID := s.joinGroup(t, person.ID)
	user := wantListed(t, person.ID, s.users.ListUsers, func(user scim.User) string { return user.ID })
	if !holdsRef(user.Groups, groupID) {
		t.Fatalf("the list answers groups %+v for a member of %s", user.Groups, groupID)
	}
}

func (s *suite) checkSCIMCreateGroup(t testing.TB) {
	kind, uid := "Conformance", strings.ToLower(rand.Text())
	set := identity.PermissionSet{Kind: kind, UID: uid}
	created, err := s.users.CreateGroup(t.Context(), set)
	wantSuccess(t, "create group", err)
	if created.ID == "" || created.ExternalID != kind+"/"+uid || created.DisplayName != kind+" "+uid || len(created.Members) != 0 {
		t.Fatalf("created %+v", created)
	}
	_, err = s.users.CreateGroup(t.Context(), set)
	wantError(t, "a second create of one externalId", err, scim.ErrConflict)
	wantListed(t, created.ID, s.users.ListGroups, func(group scim.Group) string { return group.ID })
	_, err = s.users.CreateGroup(t.Context(), identity.PermissionSet{Kind: kind})
	wantError(t, "an externalId without a uid", err, scim.ErrInvalid)
}

func (s *suite) checkSCIMFilter(t testing.TB) {
	person := s.createPerson(t, temporaryPassword())
	found, err := s.users.FindUser(t.Context(), person.UserName)
	if err != nil || found.ID != person.ID {
		t.Fatalf("filter on the userName of %s found %+v, %v", person.ID, found, err)
	}
	_, err = s.users.FindUser(t.Context(), uniqueEmail())
	wantError(t, "a filter matching nobody", err, scim.ErrNotFound)
	s.wantInvalidFilter(t)
}

// wantInvalidFilter sends a filter outside the subset and expects the error of [RFC 7644 §3.12].
//
// [RFC 7644 §3.12]: https://www.rfc-editor.org/rfc/rfc7644.html#section-3.12
func (s *suite) wantInvalidFilter(t testing.TB) {
	t.Helper()
	response, err := s.adapter.Do(t.Context(), http.MethodGet, "/scim/v2/Users?"+url.Values{"filter": {`displayName eq "x"`}}.Encode(), scimMediaType, "", nil)
	wantSuccess(t, "unsupported filter", err)
	defer func() { _ = response.Body.Close() }()
	var body struct {
		ScimType string `json:"scimType"`
	}
	wantSuccess(t, "error body", json.NewDecoder(io.LimitReader(response.Body, maxResponse)).Decode(&body))
	if response.StatusCode != http.StatusBadRequest || body.ScimType != "invalidFilter" || response.Header.Get("Content-Type") != scimMediaType {
		t.Fatalf("unsupported filter: status %d, scimType %q, content type %q", response.StatusCode, body.ScimType, response.Header.Get("Content-Type"))
	}
}

func (s *suite) checkSCIMCreate(t testing.TB) {
	created := s.createPerson(t, temporaryPassword())
	if created.ID == "" || !created.Active {
		t.Fatalf("created %+v", created)
	}
	fetched, err := s.users.GetUser(t.Context(), created.ID)
	wantSuccess(t, "get", err)
	for name, user := range map[string]scim.User{"create": created, "get": fetched} {
		if user.Password != "" {
			t.Fatalf("%s returned the password", name)
		}
		if user.Holon == nil || !user.Holon.PendingSetup {
			t.Fatalf("%s: a person with a temporary password must be pendingSetup: %+v", name, user.Holon)
		}
	}
	if fetched.UserName != created.UserName || fetched.ID != created.ID {
		t.Fatalf("get %+v after create %+v", fetched, created)
	}
	_, err = s.users.CreateUser(t.Context(), scim.User{UserName: created.UserName, Active: true})
	wantError(t, "a second user with one userName", err, scim.ErrConflict)
}

func (s *suite) checkSCIMPatch(t testing.TB) {
	person := s.createPerson(t, temporaryPassword())
	deactivated, err := s.users.PatchUser(t.Context(), person.ID, replaceOperation("active", false))
	wantSuccess(t, "replace active", err)
	if deactivated.Active {
		t.Fatalf("replace active left the user active")
	}
	named, err := s.users.PatchUser(t.Context(), person.ID, replaceOperation("name", personName))
	wantSuccess(t, "replace name", err)
	if named.Name == nil || *named.Name != personName {
		t.Fatalf("replace name returned %+v", named.Name)
	}
	changed, err := s.users.PatchUser(t.Context(), person.ID, replaceOperation("password", temporaryPassword()))
	wantSuccess(t, "replace password", err)
	if changed.Password != "" {
		t.Fatalf("replace password returned the password")
	}
	if changed.Holon == nil || !changed.Holon.PendingSetup {
		t.Fatalf("a password written through SCIM is temporary, but the user is not pendingSetup")
	}
	groupID := s.joinGroup(t, person.ID)
	s.wantMembership(t, person.ID, groupID, true)
	_, err = s.users.PatchGroup(t.Context(), groupID, removeMember(person.ID))
	wantSuccess(t, "remove members", err)
	s.wantMembership(t, person.ID, groupID, false)
}

func (s *suite) checkSCIMIDIsSubject(t testing.TB) {
	person, firstSignIn := s.createSignIn(t)
	issued := s.browserToken(t, firstSignIn)
	subject := s.wantActive(t, issued.AccessToken, s.cfg.BrowserClientID, s.cfg.Resource.Audience).Subject
	user, err := s.users.GetUser(t.Context(), subject)
	wantSuccess(t, fmt.Sprintf("get the person by sub %q", subject), err)
	if user.ID != subject || user.UserName != person.UserName {
		t.Fatalf("get by sub %q answered %s with id %q", subject, user.UserName, user.ID)
	}
	s.wantMembership(t, subject, s.joinGroup(t, subject), true)
}

func (s *suite) wantMembership(t testing.TB, userID, groupID string, want bool) {
	t.Helper()
	user, err := s.users.GetUser(t.Context(), userID)
	wantSuccess(t, "get", err)
	if holdsRef(user.Groups, groupID) != want {
		t.Fatalf("membership of %s in the user's groups %+v, want %v", groupID, user.Groups, want)
	}
}

func (s *suite) createSignIn(t testing.TB) (scim.User, SignInRequest) {
	t.Helper()
	password := temporaryPassword()
	person := s.createPerson(t, password)
	return person, SignInRequest{UserName: person.UserName, Password: password, NewPassword: temporaryPassword(), Name: &personName}
}

func (s *suite) holdSessions(t testing.TB, browser, cli SignInRequest) []session {
	t.Helper()
	sessions := []session{{s.browserClient(), s.browserToken(t, browser)}, {s.cliClient(), s.deviceToken(t, cli)}}
	for i, held := range sessions {
		sessions[i].latest, _ = s.wantRefreshed(t, held.client, held.latest.RefreshToken, s.cfg.Resource.Audience)
	}
	return sessions
}

// checkSCIMDeactivation sets a person inactive, the active attribute of [RFC 7643 §4.1.1], right after their sign-ins
// at both clients and expects every token they hold ended, then sets them active again and expects the same tokens
// still ended and new sign-ins to work. It then deletes them, [RFC 7644 §3.6], and expects those sign-ins ended too.
//
// [RFC 7643 §4.1.1]: https://www.rfc-editor.org/rfc/rfc7643.html#section-4.1.1
// [RFC 7644 §3.6]: https://www.rfc-editor.org/rfc/rfc7644.html#section-3.6
func (s *suite) checkSCIMDeactivation(t testing.TB) {
	person, firstSignIn := s.createSignIn(t)
	signIn := SignInRequest{UserName: person.UserName, Password: firstSignIn.NewPassword}
	sessions := s.holdSessions(t, firstSignIn, signIn)
	_, err := s.users.PatchUser(t.Context(), person.ID, replaceOperation("active", false))
	wantSuccess(t, "replace active with false", err)
	s.wantEnded(t, sessions, "of a deactivated person")
	_, err = s.users.PatchUser(t.Context(), person.ID, replaceOperation("active", true))
	wantSuccess(t, "replace active with true", err)
	s.wantEnded(t, sessions, "of a reactivated person")
	sessions = s.holdSessions(in{t, "sign-in after reactivation"}, signIn, signIn)
	wantSuccess(t, "delete", s.users.DeleteUser(t.Context(), person.ID))
	s.wantEnded(t, sessions, "of a deleted person")
}

func (s *suite) checkSCIMDelete(t testing.TB) {
	person := s.createPerson(t, temporaryPassword())
	wantSuccess(t, "delete", s.users.DeleteUser(t.Context(), person.ID))
	_, err := s.users.GetUser(t.Context(), person.ID)
	wantError(t, "get after delete", err, scim.ErrNotFound)
	wantError(t, "second delete", s.users.DeleteUser(t.Context(), person.ID), scim.ErrNotFound)
}
