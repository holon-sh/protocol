package scim

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/holon-sh/protocol/identity"
)

const (
	bearer      = "secret"
	userSchema  = `"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"]`
	groupSchema = `"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"]`
	patchSchema = `"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"]`
)

var unreachable = &fakeBackend{err: errors.New("backend reached")}

func do(t *testing.T, handler http.Handler, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), method, "https://adapter.example"+target, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+bearer)
	if body != "" {
		request.Header.Set("Content-Type", "application/scim+json; charset=utf-8")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func decode(t *testing.T, response *httptest.ResponseRecorder, code int) map[string]any {
	t.Helper()
	if got := response.Header().Get("Content-Type"); response.Code != code || got != "application/scim+json" {
		t.Fatalf("status %d, content type %q: %s", response.Code, got, response.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("%s: %v", response.Body, err)
	}
	return body
}

func checkError(t *testing.T, response *httptest.ResponseRecorder, code int, scimType string) {
	t.Helper()
	body := decode(t, response, code)
	if got, _ := body["scimType"].(string); got != scimType || body["status"] != strconv.Itoa(code) ||
		!reflect.DeepEqual(body["schemas"], []any{"urn:ietf:params:scim:api:messages:2.0:Error"}) {
		t.Errorf("error %v, want status %d and scimType %q", body, code, scimType)
	}
}

func TestUnauthorizedRequestGetsTheErrorEnvelope(t *testing.T) {
	response := do(t, Handler(unreachable, "other"), "GET", "/scim/v2/Users", "")
	if got := response.Header().Get("WWW-Authenticate"); got != `Bearer realm="scim"` {
		t.Errorf("challenge %q", got)
	}
	checkError(t, response, 401, "")
}

func TestErrorEnvelope(t *testing.T) {
	for _, test := range []struct {
		name     string
		err      error
		code     int
		scimType string
	}{
		{"invalid", ErrInvalid, 400, "invalidValue"},
		{"not found", ErrNotFound, 404, ""},
		{"conflict", ErrConflict, 409, "uniqueness"},
		{"unavailable", errors.New("private provider failure"), 503, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := do(t, Handler(&fakeBackend{err: test.err}, bearer), "GET", "/scim/v2/Users/u1", "")
			if strings.Contains(response.Body.String(), "private") {
				t.Errorf("backend error leaked: %s", response.Body)
			}
			checkError(t, response, test.code, test.scimType)
		})
	}
}

func TestFilters(t *testing.T) {
	for _, test := range []struct {
		name, expression, paging string
		total, resources         int
	}{
		{name: "names ignore case", expression: `USERNAME EQ "a"`, total: 1, resources: 1},
		{name: "nobody", expression: `userName eq "nobody"`},
		{name: "count 0 reports the total", expression: `userName eq "a"`, paging: "&count=0", total: 1},
		{name: "past the only result", expression: `userName eq "a"`, paging: "&startIndex=2", total: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			backend := &fakeBackend{user: User{ID: "u1", UserName: "a"}}
			response := do(t, Handler(backend, bearer), "GET", "/scim/v2/Users?filter="+url.QueryEscape(test.expression)+test.paging, "")
			var page Page[User]
			if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || response.Code != http.StatusOK {
				t.Fatalf("status %d: %s", response.Code, response.Body)
			}
			if page.TotalResults != test.total || len(page.Resources) != test.resources {
				t.Fatalf("page %+v", page)
			}
		})
	}
	const users, groups = "/scim/v2/Users", "/scim/v2/Groups"
	for _, test := range []struct{ name, target, expression string }{
		{"another attribute", users, `displayName eq "a"`},
		{"an email", users, `emails.value eq "a"`},
		{"a group", users, `groups.value eq "a"`},
		{"another operator", users, `userName ne "a"`},
		{"no value", users, `userName eq`},
		{"unquoted value", users, `userName eq a`},
		{"empty value", users, `userName eq ""`},
		{"two spaces before the value", users, `userName eq  "a"`},
		{"compound", users, `userName eq "a" and active eq true`},
		{"value path", users, `emails[value eq "a"]`},
		{"a user attribute on groups", groups, `userName eq "a"`},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkError(t, do(t, Handler(unreachable, bearer), "GET", test.target+"?filter="+url.QueryEscape(test.expression), ""), 400, "invalidFilter")
		})
	}
}

func TestPaginationBounds(t *testing.T) {
	for _, test := range []struct {
		name, query string
		start       int
		count       int
		rejected    bool
	}{
		{name: "defaults", start: 1, count: 200},
		{name: "explicit", query: "?startIndex=3&count=50", start: 3, count: 50},
		{name: "start below one", query: "?startIndex=0", start: 1, count: 200},
		{name: "count over cap", query: "?count=201", start: 1, count: 200},
		{name: "zero count", query: "?count=0", start: 1, count: 0},
		{name: "negative count", query: "?count=-1", start: 1, count: 0},
		{name: "text start", query: "?startIndex=one", rejected: true},
		{name: "text count", query: "?count=one", rejected: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			backend := &fakeBackend{}
			response := do(t, Handler(backend, bearer), "GET", "/scim/v2/Users"+test.query, "")
			if test.rejected {
				checkError(t, response, 400, "invalidValue")
				return
			}
			if decode(t, response, 200); backend.start != test.start || backend.count != test.count {
				t.Fatalf("start %d, count %d", backend.start, backend.count)
			}
		})
	}
}

func TestListResponseEnvelope(t *testing.T) {
	handler := Handler(&fakeBackend{}, bearer)
	want := map[string]any{
		"schemas":      []any{"urn:ietf:params:scim:api:messages:2.0:ListResponse"},
		"totalResults": float64(0), "startIndex": float64(4), "itemsPerPage": float64(0), "Resources": []any{},
	}
	if body := decode(t, do(t, handler, "GET", "/scim/v2/Users?startIndex=4", ""), 200); !reflect.DeepEqual(body, want) {
		t.Fatalf("empty list %v", body)
	}
	body := decode(t, do(t, handler, "GET", "/scim/v2/Groups?count=1", ""), 200)
	resources := body["Resources"].([]any)
	group := resources[0].(map[string]any)
	if body["totalResults"] != float64(2) || body["itemsPerPage"] != float64(1) || len(resources) != 1 ||
		!reflect.DeepEqual(group["schemas"], []any{"urn:ietf:params:scim:schemas:core:2.0:Group"}) ||
		group["externalId"] != "Session/one" || group["displayName"] != "Session one" ||
		!reflect.DeepEqual(group["meta"], map[string]any{"resourceType": "Group"}) {
		t.Fatalf("group list %v", body)
	}
}

func TestCreateUser(t *testing.T) {
	t.Run("password is written and never returned", func(t *testing.T) {
		backend := &fakeBackend{}
		response := do(t, Handler(backend, bearer), "POST", "/scim/v2/Users",
			`{`+userSchema+`,"userName":"a@example.test","active":true,"password":"temporary"}`)
		if got := response.Header().Get("Location"); got != "/scim/v2/Users/u1" {
			t.Errorf("location %q", got)
		}
		if backend.created.Password != "temporary" {
			t.Errorf("backend password %q", backend.created.Password)
		}
		want := map[string]any{
			"schemas": []any{"urn:ietf:params:scim:schemas:core:2.0:User", "urn:holon:params:scim:schemas:extension:user:1.0"},
			"id":      "u1", "userName": "a@example.test", "active": true, "meta": map[string]any{"resourceType": "User"},
			"urn:holon:params:scim:schemas:extension:user:1.0": map[string]any{"pendingSetup": true},
		}
		if body := decode(t, response, 201); !reflect.DeepEqual(body, want) {
			t.Errorf("created %v", body)
		}
	})
	t.Run("read-only attributes are ignored", func(t *testing.T) {
		backend := &fakeBackend{}
		decode(t, do(t, Handler(backend, bearer), "POST", "/scim/v2/Users", `{`+userSchema+`,"id":"chosen","userName":"a",`+
			`"groups":[{"value":"g1"}],"urn:holon:params:scim:schemas:extension:user:1.0":{"pendingSetup":false},"meta":{"resourceType":"Forged"}}`), 201)
		if want := (User{UserName: "a"}); !reflect.DeepEqual(backend.created, want) {
			t.Fatalf("backend saw %+v", backend.created)
		}
	})
	t.Run("media type", func(t *testing.T) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Set("Content-Type", "application/json")
			Handler(unreachable, bearer).ServeHTTP(w, r)
		})
		checkError(t, do(t, handler, "POST", "/scim/v2/Users", `{`+userSchema+`,"userName":"a"}`), 415, "")
	})
}

func TestCreateGroup(t *testing.T) {
	backend := &fakeBackend{}
	response := do(t, Handler(backend, bearer), "POST", "/scim/v2/Groups", `{`+groupSchema+`,"id":"chosen","externalId":"production/orders:read/install",`+
		`"displayName":"Forged","members":[{"value":"u1"}],"meta":{"resourceType":"Forged"}}`)
	if got := response.Header().Get("Location"); got != "/scim/v2/Groups/g3" {
		t.Errorf("location %q", got)
	}
	if seen := backend.createdSet; seen != (identity.PermissionSet{Kind: "production/orders:read", UID: "install"}) {
		t.Fatalf("backend saw %+v", seen)
	}
	want := map[string]any{
		"schemas": []any{"urn:ietf:params:scim:schemas:core:2.0:Group"}, "id": "g3", "externalId": "production/orders:read/install",
		"displayName": "derived", "meta": map[string]any{"resourceType": "Group"},
	}
	if body := decode(t, response, 201); !reflect.DeepEqual(body, want) {
		t.Errorf("created %v", body)
	}
}

func TestGroupPermissionSet(t *testing.T) {
	for _, test := range []struct {
		externalID string
		want       identity.PermissionSet
		err        error
	}{
		{externalID: "production/orders:read/install", want: identity.PermissionSet{Kind: "production/orders:read", UID: "install"}},
		{externalID: "", err: ErrInvalid},
		{externalID: "install", err: ErrInvalid},
		{externalID: "/install", err: ErrInvalid},
		{externalID: "production/orders:read/", err: ErrInvalid},
		{externalID: strings.Repeat("k", 257) + "/install", err: ErrInvalid},
	} {
		t.Run(test.externalID, func(t *testing.T) {
			set, err := Group{ExternalID: test.externalID}.PermissionSet()
			if set != test.want || !errors.Is(err, test.err) {
				t.Fatalf("PermissionSet() = %+v, %v", set, err)
			}
		})
	}
}

func TestRequestsAreValidatedBeforeTheBackend(t *testing.T) {
	for _, test := range []struct{ name, method, target, body, scimType string }{
		{"create without a schema", "POST", "/scim/v2/Users", `{"userName":"a"}`, "invalidSyntax"},
		{"create with an unknown attribute", "POST", "/scim/v2/Users", `{` + userSchema + `,"userName":"a","nickName":"b"}`, "invalidSyntax"},
		{"create over the body limit", "POST", "/scim/v2/Users", `{` + userSchema + `,"userName":"` + strings.Repeat("a", maxBody) + `"}`, "invalidSyntax"},
		{"create without a userName", "POST", "/scim/v2/Users", `{` + userSchema + `}`, "invalidValue"},
		{"create group without a set", "POST", "/scim/v2/Groups", `{` + groupSchema + `,"externalId":"install"}`, "invalidValue"},
		{"patch without operations", "PATCH", "/scim/v2/Users/u1", `{` + patchSchema + `,"Operations":[]}`, "invalidSyntax"},
		{"patch with an unknown op", "PATCH", "/scim/v2/Users/u1", `{` + patchSchema + `,"Operations":[{"op":"move","path":"active","value":true}]}`, "invalidSyntax"},
		{"remove without a path", "PATCH", "/scim/v2/Users/u1", `{` + patchSchema + `,"Operations":[{"op":"remove"}]}`, "noTarget"},
		{"replace without a value", "PATCH", "/scim/v2/Users/u1", `{` + patchSchema + `,"Operations":[{"op":"replace","path":"active"}]}`, "invalidValue"},
	} {
		t.Run(test.name, func(t *testing.T) {
			checkError(t, do(t, Handler(unreachable, bearer), test.method, test.target, test.body), 400, test.scimType)
		})
	}
}

func TestServiceProviderConfigDocument(t *testing.T) {
	backend := &fakeBackend{capabilities: Capabilities{Invitations: true, Provider: "holon-cloud"}}
	unsupported := map[string]any{"supported": false}
	want := map[string]any{
		"schemas": []any{
			"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig",
			"urn:holon:params:scim:schemas:extension:capabilities:1.0",
		},
		"patch": map[string]any{"supported": true}, "bulk": unsupported, "changePassword": unsupported, "sort": unsupported, "etag": unsupported,
		"filter": map[string]any{"supported": true, "maxResults": float64(200)},
		"urn:holon:params:scim:schemas:extension:capabilities:1.0": map[string]any{"invitations": true, "provider": "holon-cloud"},
	}
	if body := decode(t, do(t, Handler(backend, bearer), "GET", "/scim/v2/ServiceProviderConfig", ""), 200); !reflect.DeepEqual(body, want) {
		t.Fatalf("document %v", body)
	}
}

func TestUnservedOperationsAre501(t *testing.T) {
	for _, target := range []string{"/scim/v2/Schemas", "/scim/v2/Groups/g1"} {
		checkError(t, do(t, Handler(unreachable, bearer), "GET", target, ""), 501, "")
	}
}
