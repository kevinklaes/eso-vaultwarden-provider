package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/metrics"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/policy"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/vault"
)

const (
	orgA  = "0a1b2c3d-1111-4222-8333-444455556666"
	collA = "aaaaaaaa-0000-4000-8000-000000000001"
	collB = "bbbbbbbb-0000-4000-8000-000000000002"

	idDB       = "11111111-0000-4000-8000-000000000001"
	idOther    = "22222222-0000-4000-8000-000000000002"
	idPersonal = "33333333-0000-4000-8000-000000000003"
	idDup1     = "44444444-0000-4000-8000-000000000004"
	idDup2     = "55555555-0000-4000-8000-000000000005"

	tokenA   = "token-a-0123456789abcdef0123456789abcdef"
	tokenAll = "token-all-0123456789abcdef0123456789abcd"
	tokenNS  = "token-ns-0123456789abcdef0123456789abcde"

	secretValue = "s3cr3t-value-that-must-never-be-logged"
)

// fakeVault is a scriptable Vault.
type fakeVault struct {
	mu         sync.Mutex
	snap       *vault.Snapshot
	verified   time.Time
	reads      int // calls of Snapshot
	refreshes  int
	onRefresh  func(*fakeVault)
	refreshErr error
}

func (f *fakeVault) Snapshot() *vault.Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	return f.snap
}

func (f *fakeVault) LastVerified() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.verified
}

func (f *fakeVault) Refresh(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refreshes++
	if f.onRefresh != nil {
		f.onRefresh(f)
	}
	return f.refreshErr
}

func testItems() []*vault.Item {
	return []*vault.Item{
		vault.NewItem(idDB, orgA, []string{collA}, vault.TypeLogin, "db",
			map[string]string{"username": "app", "password": secretValue},
			map[string]string{"port": "5432", "password": "custom"}),
		vault.NewItem(idOther, orgA, []string{collB}, vault.TypeLogin, "other", map[string]string{"password": "other-pw"}, nil),
		vault.NewItem(idPersonal, "", nil, vault.TypeSecureNote, "personal", map[string]string{"notes": "mine"}, nil),
		vault.NewItem(idDup1, orgA, []string{collA}, vault.TypeSecureNote, "dup", map[string]string{"notes": "one"}, nil),
		vault.NewItem(idDup2, orgA, []string{collA}, vault.TypeSecureNote, "dup", map[string]string{"notes": "two"}, nil),
		// Shares its name with an item in another collection: unique within
		// tokenA's scope, ambiguous for tokenAll.
		vault.NewItem("66666666-0000-4000-8000-000000000006", orgA, []string{collB}, vault.TypeLogin, "db", map[string]string{"password": "b-side"}, nil),
	}
}

func testPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(`
stores:
  - name: team-a
    tokenHash: "`+policy.HashToken(tokenA)+`"
    grants:
      - organizations: [{id: "`+orgA+`", collections: ["`+collA+`"]}]
  - name: everything
    tokenHash: "`+policy.HashToken(tokenAll)+`"
    grants:
      - personal: true
        organizations: [{id: "`+orgA+`", collections: ["*"]}]
  - name: namespaced
    tokenHash: "`+policy.HashToken(tokenNS)+`"
    grants:
      - namespaces: ["prod-*"]
        organizations: [{id: "`+orgA+`", collections: ["`+collA+`"]}]
`), "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type harness struct {
	t     *testing.T
	vault *fakeVault
	srv   *Server
	logs  *bytes.Buffer
	reg   *metrics.Registry
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{
		t:     t,
		vault: &fakeVault{snap: vault.NewSnapshot(time.Now(), testItems()...), verified: time.Now()},
		logs:  &bytes.Buffer{},
		reg:   metrics.NewRegistry(),
	}
	pol := testPolicy(t)
	h.srv = New(Config{
		Vault:    h.vault,
		Policy:   func() *policy.Policy { return pol },
		MaxStale: time.Minute,
		Logger:   slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Metrics:  h.reg,
	})
	return h
}

// get performs a request and returns the status, the decoded "value" and the
// decoded "error".
func (h *harness) get(token string, kv ...string) (int, any, string) {
	h.t.Helper()
	q := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		q.Set(kv[i], kv[i+1])
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/secret?"+q.Encode(), nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.srv.APIHandler().ServeHTTP(rec, req)
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		h.t.Errorf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		h.t.Errorf("Cache-Control = %q", cc)
	}
	var body struct {
		Value any    `json:"value"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		h.t.Fatalf("response is not JSON: %q", rec.Body.String())
	}
	return rec.Code, body.Value, body.Error
}

func TestSecretAPI(t *testing.T) {
	h := newHarness(t)
	whole := map[string]any{"name": "db", "username": "app", "password": secretValue, "port": "5432"}
	cases := []struct {
		name   string
		token  string
		params []string
		status int
		value  any
	}{
		{"property by name", tokenA, []string{"key", "db", "property", "password"}, 200, secretValue},
		{"property by id", tokenA, []string{"key", idDB, "property", "username"}, 200, "app"},
		{"id is case-insensitive", tokenA, []string{"key", strings.ToUpper(idDB), "property", "username"}, 200, "app"},
		{"custom field", tokenA, []string{"key", "db", "property", "port"}, 200, "5432"},
		{"built-in wins over custom field", tokenA, []string{"key", "db", "property", "password"}, 200, secretValue},
		{"explicit custom field", tokenA, []string{"key", "db", "property", "fields.password"}, 200, "custom"},
		{"whole item", tokenA, []string{"key", "db"}, 200, whole},
		{"empty property is the whole item", tokenA, []string{"key", "db", "property", ""}, 200, whole},
		{"unknown property", tokenA, []string{"key", "db", "property", "nope"}, 404, nil},
		{"unknown item", tokenA, []string{"key", "nope"}, 404, nil},
		{"name is case-sensitive", tokenA, []string{"key", "DB"}, 404, nil},
		{"out of scope by name", tokenA, []string{"key", "other"}, 404, nil},
		{"out of scope by id", tokenA, []string{"key", idOther}, 404, nil},
		{"personal out of scope", tokenA, []string{"key", "personal"}, 404, nil},
		{"duplicate name", tokenA, []string{"key", "dup"}, 409, nil},
		{"duplicate by id", tokenA, []string{"key", idDup2, "property", "notes"}, 200, "two"},
		{"wider scope sees more", tokenAll, []string{"key", "other", "property", "password"}, 200, "other-pw"},
		{"wider scope makes a name ambiguous", tokenAll, []string{"key", "db"}, 409, nil},
		{"personal in scope", tokenAll, []string{"key", "personal", "property", "notes"}, 200, "mine"},
		{"namespaced grant, no namespace", tokenNS, []string{"key", "db"}, 400, nil},
		{"namespaced grant, empty namespace", tokenNS, []string{"key", "db", "namespace", ""}, 400, nil},
		{"namespaced grant, other namespace", tokenNS, []string{"key", "db", "namespace", "dev"}, 404, nil},
		{"namespaced grant, match", tokenNS, []string{"key", "db", "namespace", "prod-eu", "property", "username"}, 200, "app"},
		{"missing key", tokenA, nil, 400, nil},
		{"no token", "", []string{"key", "db"}, 401, nil},
		{"unknown token", "wrong-0123456789abcdef0123456789abcdef", []string{"key", "db"}, 401, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, value, errMsg := h.get(tc.token, tc.params...)
			if status != tc.status || !reflect.DeepEqual(value, tc.value) {
				t.Errorf("got %d %v (%s), want %d %v", status, value, errMsg, tc.status, tc.value)
			}
			if (status == 200) != (errMsg == "") {
				t.Errorf("status %d with error %q", status, errMsg)
			}
		})
	}
}

func TestOutOfScopeLooksExactlyLikeMissing(t *testing.T) {
	h := newHarness(t)
	raw := func(key string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/v1/secret?key="+url.QueryEscape(key), nil)
		req.Header.Set("Authorization", "Bearer "+tokenA)
		rec := httptest.NewRecorder()
		h.srv.APIHandler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	missingCode, missingBody := raw("does-not-exist")
	for _, key := range []string{"other", idOther, "personal", idPersonal} {
		code, body := raw(key)
		if code != missingCode || body != missingBody {
			t.Errorf("key %q: %d %q differs from a missing item: %d %q", key, code, body, missingCode, missingBody)
		}
	}
}

// An organization the store has no grant for, and a namespace no grant names,
// must not be told apart from an item that does not exist either.
func TestUngrantedOrganizationLooksExactlyLikeMissing(t *testing.T) {
	const (
		orgB  = "0b1b2c3d-1111-4222-8333-444455556666"
		idInB = "88888888-0000-4000-8000-000000000008"
	)
	h := newHarness(t)
	h.vault.snap = vault.NewSnapshot(time.Now(), append(testItems(),
		vault.NewItem(idInB, orgB, []string{collA}, vault.TypeLogin, "in-org-b", map[string]string{"password": "b-pw"}, nil))...)
	raw := func(token, key, namespace string) string {
		q := url.Values{"key": {key}, "property": {"password"}, "namespace": {namespace}}
		req := httptest.NewRequest(http.MethodGet, "/v1/secret?"+q.Encode(), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.srv.APIHandler().ServeHTTP(rec, req)
		return fmt.Sprintf("%d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	for _, tc := range []struct{ store, token, namespace, key string }{
		{"one collection, by name", tokenA, "", "in-org-b"},
		{"one collection, by id", tokenA, "", idInB},
		{"every collection of another organization, by name", tokenAll, "", "in-org-b"},
		{"every collection of another organization, by id", tokenAll, "", idInB},
		{"other namespace, by name", tokenNS, "dev", "db"},
		{"other namespace, by id", tokenNS, "dev", idDB},
	} {
		missing := raw(tc.token, "does-not-exist", tc.namespace)
		if !strings.HasPrefix(missing, "404 ") {
			t.Fatalf("%s: a missing item gives %s", tc.store, missing)
		}
		if got := raw(tc.token, tc.key, tc.namespace); got != missing {
			t.Errorf("%s: %s differs from a missing item: %s", tc.store, got, missing)
		}
	}
}

func TestIDWinsOverName(t *testing.T) {
	const idA, idB = "88888888-0000-4000-8000-000000000008", "99999999-0000-4000-8000-000000000009"
	for _, tc := range []struct {
		name        string
		collectionB string
		want        string
	}{
		{"both in scope", collA, "from b"},
		{"the item with the id is out of scope", collB, "from a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.vault.snap = vault.NewSnapshot(time.Now(),
				vault.NewItem(idA, orgA, []string{collA}, vault.TypeSecureNote, idB, map[string]string{"notes": "from a"}, nil),
				vault.NewItem(idB, orgA, []string{tc.collectionB}, vault.TypeSecureNote, "b", map[string]string{"notes": "from b"}, nil))
			if status, value, msg := h.get(tokenA, "key", idB, "property", "notes"); status != 200 || value != tc.want {
				t.Errorf("got %d %v (%s), want 200 %q", status, value, msg, tc.want)
			}
		})
	}
}

// A property that the item lacks may have been added since the last check, so
// it is treated like a missing item: 404 only after asking Vaultwarden.
func TestMissingPropertyIsAskedFor(t *testing.T) {
	const (
		noProperty = "the item has no such property"
		cannotAsk  = "the item has no such property in the copy of the vault, and Vaultwarden could not be asked whether it has one now"
	)
	item := func(id, name string, values map[string]string) *vault.Item {
		return vault.NewItem(id, orgA, []string{collA}, vault.TypeLogin, name, values, nil)
	}
	becomes := func(items ...*vault.Item) func(*fakeVault) {
		return func(f *fakeVault) { f.snap = vault.NewSnapshot(time.Now(), items...) }
	}
	missing := []string{"key", "db", "property", "region"}
	down := errors.New("vaultwarden down")

	for _, tc := range []struct {
		name       string
		token      string
		params     []string
		onRefresh  func(*fakeVault)
		refreshErr error
		status     int
		value      any
		err        string // a part of the error, or all of it if it is one of the constants
		checks     int
	}{
		{"nothing changed", tokenA, missing, nil, nil, 404, nil, noProperty, 1},
		{"Vaultwarden down", tokenA, missing, nil, down, 503, nil, cannotAsk, 1},
		{"property added", tokenA, missing, becomes(item(idDB, "db", map[string]string{"region": "north"})), nil, 200, "north", "", 1},
		{"item gone", tokenA, missing, becomes(), nil, 404, nil, "no such item", 1},
		{"second item with the name", tokenA, missing,
			becomes(item(idDB, "db", nil), item(idDup1, "db", map[string]string{"region": "north"})), nil, 409, nil, "more than one item", 1},
		{"item now unreadable", tokenA, missing, func(f *fakeVault) {
			f.snap = vault.NewSnapshot(time.Now())
			f.snap.Skipped = []vault.SkippedItem{{ID: idDB, OrganizationID: orgA, CollectionIDs: []string{collA}}}
		}, nil, 503, nil, "could not be decrypted", 1},
		{"copy too old after the check", tokenA, missing,
			func(f *fakeVault) { f.verified = time.Now().Add(-time.Hour) }, nil, 503, nil, "too old", 1},
		{"item added without the property", tokenA, []string{"key", "fresh", "property", "region"},
			becomes(item(idOther, "fresh", nil)), nil, 404, nil, noProperty, 1},

		{"found property", tokenA, []string{"key", "db", "property", "username"}, nil, down, 200, "app", "", 0},
		{"no property asked for", tokenA, []string{"key", idDup1}, nil, down, 200, map[string]any{"name": "dup", "notes": "one"}, "", 0},
		{"shared name", tokenA, []string{"key", "dup", "property", "region"}, nil, down, 409, nil, "more than one item", 0},
		{"nothing granted", tokenNS, append([]string{"namespace", "dev"}, missing...), nil, down, 404, nil, "no such item", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.vault.onRefresh, h.vault.refreshErr = tc.onRefresh, tc.refreshErr
			status, value, msg := h.get(tc.token, tc.params...)
			if status != tc.status || !reflect.DeepEqual(value, tc.value) {
				t.Errorf("got %d %v (%s), want %d %v", status, value, msg, tc.status, tc.value)
			}
			exact := tc.err == "" || tc.err == noProperty || tc.err == cannotAsk
			if (exact && msg != tc.err) || !strings.Contains(msg, tc.err) {
				t.Errorf("error %q, want %q", msg, tc.err)
			}
			if h.vault.refreshes != tc.checks {
				t.Errorf("Vaultwarden was asked %d times, want %d", h.vault.refreshes, tc.checks)
			}
		})
	}
}

// countingSource is a Vaultwarden whose vault never changes. It counts how
// often it is asked.
type countingSource struct {
	asked int
	err   error
}

func (c *countingSource) RevisionDate(context.Context) (int64, error) {
	c.asked++
	return 1, c.err
}

func (c *countingSource) Sync(context.Context) (*vault.Snapshot, error) {
	return vault.NewSnapshot(time.Now(), testItems()...), c.err
}

// The result of a check is used for 10 seconds, for a property as for an item.
func TestMissingPropertyWithinTenSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		src := &countingSource{}
		syncer := vault.NewSyncer(src, vault.SyncerConfig{Logger: slog.New(slog.DiscardHandler)})
		if err := syncer.Refresh(t.Context()); err != nil {
			t.Fatal(err)
		}
		h := newHarness(t)
		h.srv.cfg.Vault = syncer

		for _, step := range []struct {
			name   string
			wait   time.Duration
			err    error
			status int
			asked  int
		}{
			{"soon after a check", 3 * time.Second, nil, 404, 1},
			{"later", 11 * time.Second, nil, 404, 2},
			{"Vaultwarden down", 11 * time.Second, errors.New("vaultwarden down"), 503, 3},
			{"soon after the failed check", 3 * time.Second, nil, 503, 3},
		} {
			time.Sleep(step.wait)
			src.err = step.err
			status, _, msg := h.get(tokenA, "key", "db", "property", "nope")
			if status != step.status || src.asked != step.asked {
				t.Errorf("%s: %d (%s) with %d checks in all, want %d with %d", step.name, status, msg, src.asked, step.status, step.asked)
			}
		}
	})
}

// "Hide passwords" leaves the item without its password, so a request for it is
// one for a property that the item lacks.
func TestWithheldPropertyLooksMissing(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"Vaultwarden answers", nil, 404},
		{"Vaultwarden down", errors.New("vaultwarden down"), 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			// The same login in a collection that shows it, outside the grants.
			h.vault.snap = vault.NewSnapshot(time.Now(),
				vault.NewItem(idDB, orgA, []string{collA}, vault.TypeLogin, "masked", map[string]string{"username": "app"}, nil),
				vault.NewItem(idOther, orgA, []string{collB}, vault.TypeLogin, "masked", map[string]string{"password": secretValue}, nil))
			h.vault.refreshErr = tc.err
			status, value, msg := h.get(tokenA, "key", "masked", "property", "password")
			if status != tc.want || value != nil {
				t.Errorf("got %d %v (%s), want %d", status, value, msg, tc.want)
			}
			if h.vault.refreshes != 1 {
				t.Errorf("Vaultwarden was asked %d times", h.vault.refreshes)
			}
			if strings.Contains(msg+h.logs.String(), secretValue) {
				t.Error("the answer or the log holds the value")
			}
		})
	}
}

func TestErrorAnswersNeverContainSecretsOrTokens(t *testing.T) {
	const unknownToken = "unknown-token-0123456789abcdef0123456789"
	for _, tc := range []struct {
		name          string
		method, token string
		query         string
		down          bool
		want          int
	}{
		{"unreadable query", http.MethodGet, tokenA, "key=db&property=password&x=" + tokenAll + "%zz", false, 400},
		{"no key", http.MethodGet, tokenA, "", false, 400},
		{"key twice", http.MethodGet, tokenA, "key=db&key=other", false, 400},
		{"property twice", http.MethodGet, tokenA, "key=db&property=username&property=password", false, 400},
		{"namespace twice", http.MethodGet, tokenA, "key=db&namespace=dev&namespace=prod-eu", false, 400},
		{"unknown token", http.MethodGet, unknownToken, "key=db", false, 401},
		{"unknown item", http.MethodGet, tokenA, "key=nope", false, 404},
		{"item out of scope", http.MethodGet, tokenA, "key=other", false, 404},
		{"unknown property", http.MethodGet, tokenA, "key=db&property=nope", false, 404},
		{"method", http.MethodPost, tokenA, "key=db&property=password", false, 405},
		{"shared name", http.MethodGet, tokenAll, "key=db&property=password", false, 409},
		{"cannot tell", http.MethodGet, tokenA, "key=nope", true, 503},
		{"cannot tell about a property", http.MethodGet, tokenA, "key=db&property=nope", true, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			if tc.down {
				h.vault.refreshErr = errors.New("vaultwarden down")
			}
			req := httptest.NewRequest(tc.method, "/v1/secret?"+tc.query, nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			h.srv.APIHandler().ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d", rec.Code, tc.want)
			}
			for header, want := range map[string]string{
				"Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
			} {
				if got := rec.Header().Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body) != 1 || body["error"] == "" {
				t.Errorf("body is not just an error: %s", rec.Body)
			}
			answer := fmt.Sprint(rec.Header(), rec.Body)
			for _, secret := range []string{secretValue, "other-pw", "b-side", "5432", tokenA, tokenAll, unknownToken} {
				if strings.Contains(answer, secret) {
					t.Errorf("the answer contains %q: %s", secret, answer)
				}
			}
		})
	}
}

func TestAuthorizationHeaderForms(t *testing.T) {
	h := newHarness(t)
	for header, want := range map[string]int{
		"Bearer " + tokenA:         200,
		"bearer " + tokenA:         200,
		"BEARER   " + tokenA + " ": 200,
		tokenA:                     401,
		"Basic " + tokenA:          401,
		"Bearer ":                  401,
		"Bearer":                   401,
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/secret?key=db&property=username", nil)
		req.Header.Set("Authorization", header)
		rec := httptest.NewRecorder()
		h.srv.APIHandler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("Authorization %q: %d, want %d", header, rec.Code, want)
		}
		if rec.Code == 401 && !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("401 without WWW-Authenticate")
		}
	}
}

func TestDuplicateParametersAreRefused(t *testing.T) {
	h := newHarness(t)
	for _, query := range []string{
		"key=db&key=other",
		"key=db&property=username&property=password",
		// A second namespace must not be able to widen a namespaced grant.
		"key=db&namespace=dev&namespace=prod-eu",
		"namespace=prod-eu&key=db&namespace=dev",
	} {
		req := httptest.NewRequest(http.MethodGet, "/v1/secret?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+tokenNS)
		rec := httptest.NewRecorder()
		h.srv.APIHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", query, rec.Code)
		}
	}
}

func TestMethods(t *testing.T) {
	h := newHarness(t)
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		req := httptest.NewRequest(method, "/v1/secret?key=db", nil)
		req.Header.Set("Authorization", "Bearer "+tokenA)
		rec := httptest.NewRecorder()
		h.srv.APIHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", method, rec.Code)
		}
	}
}

// A wrong path is a mistake in the store's URL. A 404 would tell External
// Secrets that the secret does not exist.
func TestUnknownPaths(t *testing.T) {
	h := newHarness(t)
	const wantBody = `{"error":"unknown path: only /v1/secret is served"}` + "\n"
	do := func(method, target, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.srv.APIHandler().ServeHTTP(rec, req)
		return rec
	}
	refused := func(method, target, token string) {
		t.Helper()
		rec := do(method, target, token)
		// The same text for every path: none is repeated.
		if rec.Code != http.StatusBadRequest || rec.Body.String() != wantBody {
			t.Errorf("%s %s (token %t): %d %q", method, target, token != "", rec.Code, rec.Body)
		}
		for header, want := range map[string]string{
			"Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
		} {
			if got := rec.Header().Get(header); got != want {
				t.Errorf("%s %s: %s = %q, want %q", method, target, header, got, want)
			}
		}
	}
	for _, path := range []string{"/", "/v1/secrets?key=db", "/v1/secret/", "/healthz", "/metrics", "/v1/nope-path"} {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			for _, token := range []string{"", tokenA} {
				refused(method, path, token)
			}
		}
	}

	// Go's router first sends a path with doubled slashes to its clean form.
	rec := do(http.MethodGet, "/v1//secrets", tokenA)
	if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "/v1/secrets" {
		t.Errorf("doubled slash: %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	refused(http.MethodGet, "/v1/secrets", tokenA)

	if h.vault.reads != 0 || h.vault.refreshes != 0 {
		t.Errorf("the vault was used: %d reads, %d checks", h.vault.reads, h.vault.refreshes)
	}
}

func TestUnreadableQueryIsRefused(t *testing.T) {
	const unknownToken = "unknown-token-0123456789abcdef0123456789"
	for _, query := range []string{"key=db&property=%zz", "key=db&property=a;b", "key=db&x=%zz"} {
		for _, tc := range []struct {
			name, method, token string
			want                int
		}{
			{"valid token", http.MethodGet, tokenA, 400},
			{"unknown token", http.MethodGet, unknownToken, 401},
			{"another method", http.MethodPost, tokenA, 405},
		} {
			t.Run(query+" "+tc.name, func(t *testing.T) {
				h := newHarness(t)
				req := httptest.NewRequest(tc.method, "/v1/secret", nil)
				req.URL.RawQuery = query
				req.Header.Set("Authorization", "Bearer "+tc.token)
				rec := httptest.NewRecorder()
				h.srv.APIHandler().ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("status %d, want %d", rec.Code, tc.want)
				}
				var body map[string]string
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body) != 1 || body["error"] == "" {
					t.Errorf("body is not just an error: %s", rec.Body)
				}
				for _, leak := range []string{secretValue, "zz", "a;b", "key=db"} {
					if strings.Contains(rec.Body.String(), leak) {
						t.Errorf("the answer contains %q: %s", leak, rec.Body)
					}
				}
				if h.vault.reads != 0 || h.vault.refreshes != 0 {
					t.Errorf("the vault was used: %d reads, %d checks", h.vault.reads, h.vault.refreshes)
				}
			})
		}
	}
}

func TestNotReady(t *testing.T) {
	h := newHarness(t)
	ready := func() int {
		rec := httptest.NewRecorder()
		h.srv.OpsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		return rec.Code
	}
	if ready() != 200 {
		t.Fatal("not ready with a fresh snapshot")
	}

	// A copy that is too old must yield 503, never 404: External Secrets
	// treats 404 as "the secret was deleted".
	h.vault.mu.Lock()
	h.vault.verified = time.Now().Add(-2 * time.Minute)
	h.vault.mu.Unlock()
	if status, _, msg := h.get(tokenA, "key", "db"); status != 503 || !strings.Contains(msg, "too old") {
		t.Errorf("stale: %d %q", status, msg)
	}
	if status, _, _ := h.get(tokenA, "key", "does-not-exist"); status != 503 {
		t.Errorf("stale and missing: %d, want 503", status)
	}
	if ready() != 503 {
		t.Error("ready while stale")
	}
	// Authentication still comes first.
	if status, _, _ := h.get("", "key", "db"); status != 401 {
		t.Errorf("stale without token: %d", status)
	}

	h.vault.mu.Lock()
	h.vault.snap, h.vault.verified = nil, time.Time{}
	h.vault.mu.Unlock()
	if status, _, msg := h.get(tokenA, "key", "db"); status != 503 || !strings.Contains(msg, "not been synced") {
		t.Errorf("no snapshot: %d %q", status, msg)
	}
	if ready() != 503 {
		t.Error("ready without a snapshot")
	}
}

func TestMaxStaleZeroDisablesTheLimit(t *testing.T) {
	h := newHarness(t)
	h.srv.cfg.MaxStale = 0
	h.vault.verified = time.Now().Add(-1000 * time.Hour)
	if status, _, _ := h.get(tokenA, "key", "db", "property", "username"); status != 200 {
		t.Errorf("status %d", status)
	}
}

func TestMissTriggersOneRefresh(t *testing.T) {
	h := newHarness(t)
	fresh := vault.NewItem("77777777-0000-4000-8000-000000000007", orgA, []string{collA}, vault.TypeLogin, "fresh", map[string]string{"password": "new"}, nil)
	h.vault.onRefresh = func(f *fakeVault) {
		f.snap = vault.NewSnapshot(time.Now(), append(testItems(), fresh)...)
	}
	if status, value, _ := h.get(tokenA, "key", "fresh", "property", "password"); status != 200 || value != "new" {
		t.Errorf("got %d %v", status, value)
	}
	if h.vault.refreshes != 1 {
		t.Errorf("refreshes = %d", h.vault.refreshes)
	}
	// A hit does not refresh.
	h.get(tokenA, "key", "db", "property", "username")
	if h.vault.refreshes != 1 {
		t.Errorf("a hit refreshed the vault")
	}
	// An empty scope never refreshes: there is nothing it could find.
	h.get(tokenNS, "key", "db")
	if h.vault.refreshes != 1 {
		t.Errorf("an empty scope refreshed the vault")
	}
}

// External Secrets may delete a Kubernetes Secret on a 404. The tests below
// pin down that a miss is a 404 only when the provider is sure.

func TestMissWithFailedRefreshIsUnavailable(t *testing.T) {
	h := newHarness(t)
	h.vault.refreshErr = errors.New("vaultwarden down")
	if status, _, _ := h.get(tokenA, "key", "nope"); status != 503 {
		t.Errorf("miss with a failed refresh: status %d, want 503", status)
	}
	// What the copy has is still served.
	if status, value, _ := h.get(tokenA, "key", "db", "property", "username"); status != 200 || value != "app" {
		t.Errorf("hit with Vaultwarden down: %d %v", status, value)
	}
	// Outside the scope nothing is asked, and the answer stays "missing".
	if status, _, _ := h.get(tokenNS, "key", "db", "namespace", "dev"); status != 404 {
		t.Errorf("empty scope: status %d, want 404", status)
	}
	if strings.Contains(h.logs.String(), secretValue) {
		t.Error("logs contain a secret")
	}
}

func TestMissThatCrossesMaxStaleIsUnavailable(t *testing.T) {
	h := newHarness(t)
	h.vault.onRefresh = func(f *fakeVault) { f.verified = time.Now().Add(-time.Hour) }
	if status, _, _ := h.get(tokenA, "key", "nope"); status != 503 {
		t.Errorf("status %d, want 503", status)
	}
}

func TestMissWithUndecryptableItemInScopeIsUnavailable(t *testing.T) {
	skippedInA := vault.SkippedItem{ID: "99999999-0000-4000-8000-000000000009", OrganizationID: orgA, CollectionIDs: []string{collA}}
	skippedInB := vault.SkippedItem{ID: "88888888-0000-4000-8000-000000000008", OrganizationID: orgA, CollectionIDs: []string{collB}}
	skippedPersonal := vault.SkippedItem{ID: "77777777-0000-4000-8000-000000000007"}

	cases := []struct {
		name    string
		skipped vault.SkippedItem
		token   string
		kv      []string
		want    int
	}{
		{"by its id, in scope", skippedInA, tokenA, []string{"key", skippedInA.ID}, 503},
		{"by a name, in scope", skippedInA, tokenA, []string{"key", "whatever"}, 503},
		{"other collection: invisible", skippedInB, tokenA, []string{"key", skippedInB.ID}, 404},
		{"other collection, by name: invisible", skippedInB, tokenA, []string{"key", "whatever"}, 404},
		{"other collection, wider store", skippedInB, tokenAll, []string{"key", "whatever"}, 503},
		{"personal: invisible to an org-only store", skippedPersonal, tokenA, []string{"key", "whatever"}, 404},
		{"personal, store with personal access", skippedPersonal, tokenAll, []string{"key", "whatever"}, 503},
		{"namespaced store, wrong namespace: invisible", skippedInA, tokenNS, []string{"key", "whatever", "namespace", "dev"}, 404},
		{"namespaced store, right namespace", skippedInA, tokenNS, []string{"key", "whatever", "namespace", "prod-eu"}, 503},
		{"a hit is still served", skippedInA, tokenA, []string{"key", "db", "property", "username"}, 200},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			snap := vault.NewSnapshot(time.Now(), testItems()...)
			snap.Undecryptable = 1
			snap.Skipped = []vault.SkippedItem{tc.skipped}
			h.vault.snap = snap
			if status, _, reason := h.get(tc.token, tc.kv...); status != tc.want {
				t.Errorf("status %d (%s), want %d", status, reason, tc.want)
			}
		})
	}
}

func TestMissWithLockedOrganizationInScopeIsUnavailable(t *testing.T) {
	const otherOrg = "ffffffff-1111-4222-8333-444455556666"
	for _, tc := range []struct {
		name   string
		locked string
		want   int
	}{
		{"an organization the store may read", strings.ToUpper(orgA), 503},
		{"an organization outside the store's grants", otherOrg, 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			snap := vault.NewSnapshot(time.Now(), testItems()...)
			snap.LockedOrganizations = []string{tc.locked}
			h.vault.snap = snap
			if status, _, reason := h.get(tokenA, "key", "nope"); status != tc.want {
				t.Errorf("status %d (%s), want %d", status, reason, tc.want)
			}
		})
	}
}

func TestNoPolicy(t *testing.T) {
	h := newHarness(t)
	h.srv.cfg.Policy = func() *policy.Policy { return nil }
	if status, _, _ := h.get(tokenA, "key", "db"); status != 503 {
		t.Errorf("status %d", status)
	}
}

func TestLogsNeverContainSecretsOrTokens(t *testing.T) {
	h := newHarness(t)
	h.get(tokenA, "key", "db", "property", "password")
	h.get(tokenA, "key", "db")
	h.get(tokenA, "key", "nope")
	h.get("unknown-token-0123456789abcdef0123456789", "key", "db")
	logs := h.logs.String()
	if logs == "" {
		t.Fatal("nothing logged")
	}
	for _, secret := range []string{secretValue, tokenA, "unknown-token-0123456789abcdef0123456789", "custom", "5432"} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs contain %q:\n%s", secret, logs)
		}
	}
	for _, want := range []string{`"store":"team-a"`, `"key":"db"`, `"status":404`, `"status":401`, `"reason":"no such item"`,
		`"level":"DEBUG","msg":"secret request","status":200`, `"level":"INFO","msg":"secret request","status":404`} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %s:\n%s", want, logs)
		}
	}
}

func TestMetricsAndOpsEndpoints(t *testing.T) {
	h := newHarness(t)
	h.get(tokenA, "key", "db", "property", "password")
	h.get(tokenA, "key", "nope")
	h.get("", "key", "db")

	ops := func(path string) (int, string) {
		rec := httptest.NewRecorder()
		h.srv.OpsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		body, _ := io.ReadAll(rec.Body)
		return rec.Code, string(body)
	}
	if code, body := ops("/healthz"); code != 200 || body != "ok\n" {
		t.Errorf("/healthz: %d %q", code, body)
	}
	code, body := ops("/metrics")
	if code != 200 {
		t.Fatalf("/metrics: %d", code)
	}
	for _, want := range []string{
		`eso_vaultwarden_provider_requests_total{store="team-a",code="200"} 1`,
		`eso_vaultwarden_provider_requests_total{store="team-a",code="404"} 1`,
		`eso_vaultwarden_provider_requests_total{store="",code="401"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics lack %s:\n%s", want, body)
		}
	}
	if strings.Contains(body, secretValue) {
		t.Error("metrics contain a secret")
	}
	// The ops handler must not serve secrets.
	if code, _ := ops("/v1/secret?key=db"); code != 404 {
		t.Errorf("ops handler serves the secret API: %d", code)
	}
}

func TestWithoutMetricsOrLogger(t *testing.T) {
	pol := testPolicy(t)
	s := New(Config{
		Vault:  &fakeVault{snap: vault.NewSnapshot(time.Now(), testItems()...), verified: time.Now()},
		Policy: func() *policy.Policy { return pol },
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/secret?key=db&property=username", nil)
	req.Header.Set("Authorization", "Bearer "+tokenA)
	rec := httptest.NewRecorder()
	s.APIHandler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Errorf("status %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	s.OpsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != 404 {
		t.Errorf("/metrics without a registry: %d", rec.Code)
	}
}
