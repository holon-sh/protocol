package scim

import (
	"cmp"
	"context"

	"github.com/holon-sh/protocol/identity"
)

var _ Backend = (*Client)(nil)

type fakeBackend struct {
	err          error
	user         User
	capabilities Capabilities
	created      User
	createdSet   identity.PermissionSet
	start        int
	count        int
}

func (b *fakeBackend) Capabilities(context.Context) (Capabilities, error) {
	return b.capabilities, b.err
}

func (b *fakeBackend) FindUser(_ context.Context, userName string) (User, error) {
	if userName != b.user.UserName {
		return User{}, cmp.Or(b.err, ErrNotFound)
	}
	return b.user, b.err
}

func (b *fakeBackend) ListUsers(_ context.Context, start, count int) (Page[User], error) {
	b.start, b.count = start, count
	return Page[User]{}, b.err
}

func (b *fakeBackend) GetUser(_ context.Context, id string) (User, error) {
	if id != b.user.ID {
		return User{}, cmp.Or(b.err, ErrNotFound)
	}
	return b.user, b.err
}

func (b *fakeBackend) CreateUser(_ context.Context, user User) (User, error) {
	b.created = user
	user.ID, user.Holon = "u1", &UserExtension{PendingSetup: user.Password != ""}
	return user, b.err
}

func (b *fakeBackend) PatchUser(context.Context, string, Patch) (User, error) { return b.user, b.err }

func (b *fakeBackend) DeleteUser(context.Context, string) error { return b.err }

func (b *fakeBackend) ListGroups(_ context.Context, start, count int) (Page[Group], error) {
	b.start, b.count = start, count
	return Page[Group]{TotalResults: 2, Resources: []Group{{ID: "g1", ExternalID: "Session/one", DisplayName: "Session one"}}}, b.err
}

func (b *fakeBackend) CreateGroup(_ context.Context, set identity.PermissionSet) (Group, error) {
	b.createdSet = set
	return Group{ID: "g3", ExternalID: set.Kind + "/" + set.UID, DisplayName: "derived"}, b.err
}

func (b *fakeBackend) PatchGroup(context.Context, string, Patch) (Group, error) {
	return Group{}, b.err
}
