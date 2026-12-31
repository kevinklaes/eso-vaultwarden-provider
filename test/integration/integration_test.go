//go:build integration

// Package integration runs the provider against a real Vaultwarden server.
//
// The tests register throwaway accounts, so the server must allow sign-ups and
// must not hold real data:
//
//	VW_URL=http://127.0.0.1:8222 go test -tags integration ./test/integration/
//
// See docs/development.md for how to start a suitable server.
package integration

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/bwcrypto"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/policy"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/server"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/vault"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/vwtest"
)

var kdfs = map[string]bwcrypto.KDFConfig{
	"pbkdf2":   {Type: bwcrypto.KDFPBKDF2SHA256, Iterations: 600000},
	"argon2id": {Type: bwcrypto.KDFArgon2id, Iterations: 3, MemoryMiB: 64, Parallelism: 4},
}

const servicePassword = "service account master password ✓ 1"

func baseURL(t *testing.T) string {
	t.Helper()
	u := os.Getenv("VW_URL")
	if u == "" {
		t.Skip("VW_URL is not set; skipping tests that need a Vaultwarden server")
	}
	return u
}

// fixture is a vault seeded with known data, as seen by a service account.
type fixture struct {
	owner, service *vwtest.Account
	org            *vwtest.Organization
	payments       string // collection the service account can read
	masked         string // collection shared with "hide passwords"
	ids            map[string]string
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// jsonNote is the text of a secure note that holds JSON. The provider serves
// a note as the text it is; it does not parse it.
const jsonNote = `{"API_URL":"https://pay.example","API_KEY":"k-123"}`

func seed(t *testing.T, ctx context.Context, base string, kdf bwcrypto.KDFConfig) *fixture {
	t.Helper()
	acct := must[*vwtest.Account](t)
	str := must[string](t)

	f := &fixture{ids: map[string]string{}}
	f.owner = acct(vwtest.Register(ctx, base, vwtest.RandomEmail("owner"), "owner master password 1", kdfs["pbkdf2"]))
	f.service = acct(vwtest.Register(ctx, base, vwtest.RandomEmail("svc"), servicePassword, kdf))
	f.org = must[*vwtest.Organization](t)(f.owner.CreateOrganization(ctx, "Acme"))
	f.payments = str(f.owner.CreateCollection(ctx, f.org, "payments"))
	f.masked = str(f.owner.CreateCollection(ctx, f.org, "masked"))
	if err := f.owner.InviteAndConfirm(ctx, f.org, f.service, []vwtest.CollectionAccess{
		{ID: f.payments, ReadOnly: true},
		{ID: f.masked, ReadOnly: true, HidePasswords: true},
	}); err != nil {
		t.Fatal(err)
	}

	in := func(coll string) []string { return []string{coll} }
	f.ids["db"] = str(f.owner.CreateItem(ctx, vwtest.Item{
		Type: 1, Name: "db", Username: "app", Password: "s3cr3t/üñí", TOTP: "JBSWY3DPEHPK3PXP",
		URIs: []string{"postgres://db.internal:5432/app"}, Notes: "line one\nline two",
		Fields: []vwtest.Field{{Name: "port", Value: "5432"}, {Name: "password", Value: "shadowed"}, {Name: "hidden", Value: "h", Type: 1}},
		Org:    f.org, CollectionIDs: in(f.payments), UseItemKey: true,
	}))
	f.ids["no-item-key"] = str(f.owner.CreateItem(ctx, vwtest.Item{
		Type: 1, Name: "no-item-key", Username: "u", Password: "p", Org: f.org, CollectionIDs: in(f.payments),
	}))
	f.ids["deploy-key"] = str(f.owner.CreateItem(ctx, vwtest.Item{
		Type: 5, Name: "deploy-key", SSHPrivateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
		SSHPublicKey: "ssh-ed25519 AAAA test", SSHFingerprint: "SHA256:abc", Org: f.org, CollectionIDs: in(f.payments),
	}))
	f.ids["dup-1"] = str(f.owner.CreateItem(ctx, vwtest.Item{Type: 2, Name: "dup", Notes: "one", Org: f.org, CollectionIDs: in(f.payments)}))
	f.ids["dup-2"] = str(f.owner.CreateItem(ctx, vwtest.Item{Type: 2, Name: "dup", Notes: "two", Org: f.org, CollectionIDs: in(f.payments)}))
	f.ids["masked"] = str(f.owner.CreateItem(ctx, vwtest.Item{
		Type: 1, Name: "masked", Username: "visible", Password: "withheld", Org: f.org, CollectionIDs: in(f.masked),
		Fields: []vwtest.Field{{Name: "region", Value: "eu"}, {Name: "pin", Value: "also withheld", Type: 1}},
	}))
	// A secure note whose text happens to be JSON. It is served as written.
	f.ids["json-note"] = str(f.owner.CreateItem(ctx, vwtest.Item{
		Type: 2, Name: "json-note", Notes: jsonNote, Org: f.org, CollectionIDs: in(f.payments),
	}))
	// Not shared with the service account at all.
	f.ids["out-of-reach"] = str(f.owner.CreateItem(ctx, vwtest.Item{
		Type: 1, Name: "out-of-reach", Username: "u", Password: "p", Org: f.org, CollectionIDs: in(f.org.DefaultCollectionID),
	}))
	f.ids["trashed"] = str(f.owner.CreateItem(ctx, vwtest.Item{Type: 2, Name: "trashed", Notes: "gone", Org: f.org, CollectionIDs: in(f.payments)}))
	if err := f.owner.TrashItem(ctx, f.ids["trashed"]); err != nil {
		t.Fatal(err)
	}
	f.ids["personal"] = str(f.service.CreateItem(ctx, vwtest.Item{Type: 2, Name: "personal", Notes: "mine", UseItemKey: true}))
	return f
}

func newClient(t *testing.T, base string, a *vwtest.Account, password string) *vault.Client {
	t.Helper()
	c, err := vault.New(vault.Config{
		BaseURL:     base,
		Credentials: vault.Credentials{ClientID: a.ClientID, ClientSecret: a.ClientSecret, MasterPassword: []byte(password)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestSyncDecryptsRealVault(t *testing.T) {
	base := baseURL(t)
	for name, kdf := range kdfs {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			f := seed(t, ctx, base, kdf)
			snap, err := newClient(t, base, f.service, servicePassword).Sync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if snap.Undecryptable != 0 || len(snap.LockedOrganizations) != 0 {
				t.Fatalf("undecryptable=%d (%v) locked=%v", snap.Undecryptable, snap.UndecryptableIDs, snap.LockedOrganizations)
			}

			got := map[string]map[string]string{}
			for _, it := range snap.Items {
				got[it.ID] = it.Values()
			}
			want := map[string]map[string]string{
				f.ids["db"]: {
					"name": "db", "username": "app", "password": "s3cr3t/üñí", "totp": "JBSWY3DPEHPK3PXP",
					"uri": "postgres://db.internal:5432/app", "notes": "line one\nline two", "port": "5432", "hidden": "h",
				},
				f.ids["no-item-key"]: {"name": "no-item-key", "username": "u", "password": "p"},
				f.ids["deploy-key"]: {
					"name": "deploy-key", "publicKey": "ssh-ed25519 AAAA test", "fingerprint": "SHA256:abc",
					"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n",
				},
				f.ids["dup-1"]: {"name": "dup", "notes": "one"},
				f.ids["dup-2"]: {"name": "dup", "notes": "two"},
				// Shared with "hide passwords": the password and the
				// hidden custom field are withheld, the rest is served.
				f.ids["masked"]:    {"name": "masked", "username": "visible", "region": "eu"},
				f.ids["json-note"]: {"name": "json-note", "notes": jsonNote},
				f.ids["personal"]:  {"name": "personal", "notes": "mine"},
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("decrypted vault differs\n got: %v\nwant: %v", got, want)
			}

			db, _ := snap.ByID(f.ids["db"])
			if v, _ := db.Property("fields.password"); v != "shadowed" {
				t.Errorf(`custom field behind "fields." = %q`, v)
			}
			if db.OrganizationID != f.org.ID || !reflect.DeepEqual(db.CollectionIDs, []string{f.payments}) {
				t.Errorf("db ownership = %q %v", db.OrganizationID, db.CollectionIDs)
			}
			if p, _ := snap.ByID(f.ids["personal"]); p.OrganizationID != "" {
				t.Errorf("personal item has organization %q", p.OrganizationID)
			}
		})
	}
}

func TestWrongCredentials(t *testing.T) {
	base := baseURL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	svc, err := vwtest.Register(ctx, base, vwtest.RandomEmail("svc"), servicePassword, kdfs["argon2id"])
	if err != nil {
		t.Fatal(err)
	}

	if _, err := newClient(t, base, svc, "not the master password").Sync(ctx); !errors.Is(err, vault.ErrUnlock) {
		t.Errorf("wrong master password: got %v, want ErrUnlock", err)
	}
	bad := *svc
	bad.ClientSecret = "wrong-secret"
	if _, err := newClient(t, base, &bad, servicePassword).Sync(ctx); !errors.Is(err, vault.ErrAuth) {
		t.Errorf("wrong API key: got %v, want ErrAuth", err)
	}
}

// TestEndToEnd drives the whole provider the way External Secrets does: HTTP
// requests with a store token, answered from a vault synced from Vaultwarden.
func TestEndToEnd(t *testing.T) {
	base := baseURL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	f := seed(t, ctx, base, kdfs["argon2id"])

	const (
		paymentsToken = "payments-token-0123456789abcdef0123456789abcdef"
		platformToken = "platform-token-0123456789abcdef0123456789abcdef"
	)
	pol, err := policy.Parse([]byte(`
stores:
  - name: payments
    tokenHash: "`+policy.HashToken(paymentsToken)+`"
    grants:
      - organizations:
          - id: "`+f.org.ID+`"
            collections: ["`+f.payments+`"]
  - name: platform
    tokenHash: "`+policy.HashToken(platformToken)+`"
    grants:
      - namespaces: ["platform-*"]
        personal: true
        organizations:
          - id: "`+f.org.ID+`"
            collections: ["*"]
`), "")
	if err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	syncer := vault.NewSyncer(newClient(t, base, f.service, servicePassword), vault.SyncerConfig{
		CheckInterval:      time.Hour, // the test triggers refreshes itself
		MinRefreshInterval: time.Millisecond,
		Logger:             logger,
	})
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { _ = syncer.Run(runCtx) }()
	for syncer.Snapshot() == nil {
		if ctx.Err() != nil {
			t.Fatal("no first sync")
		}
		time.Sleep(50 * time.Millisecond)
	}

	srv := httptest.NewServer(server.New(server.Config{
		Vault: syncer, Policy: func() *policy.Policy { return pol }, MaxStale: time.Hour, Logger: logger,
	}).APIHandler())
	defer srv.Close()

	get := func(token string, params url.Values) (int, any) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v1/secret?"+params.Encode(), nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var body struct {
			Value any `json:"value"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body.Value
	}
	q := func(kv ...string) url.Values {
		v := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}

	tests := []struct {
		name   string
		token  string
		params url.Values
		status int
		value  any
	}{
		{"by name with property", paymentsToken, q("key", "db", "property", "password"), 200, "s3cr3t/üñí"},
		{"by id with property", paymentsToken, q("key", f.ids["db"], "property", "username"), 200, "app"},
		{"custom field", paymentsToken, q("key", "db", "property", "port"), 200, "5432"},
		{"ssh key", paymentsToken, q("key", "deploy-key", "property", "publicKey"), 200, "ssh-ed25519 AAAA test"},
		{"whole item", paymentsToken, q("key", "no-item-key"), 200, map[string]any{"name": "no-item-key", "username": "u", "password": "p"}},
		{"empty property means whole item", paymentsToken, q("key", "no-item-key", "property", ""), 200, map[string]any{"name": "no-item-key", "username": "u", "password": "p"}},
		{"missing property", paymentsToken, q("key", "db", "property", "nope"), 404, nil},
		{"missing item", paymentsToken, q("key", "nope"), 404, nil},
		{"trashed item", paymentsToken, q("key", f.ids["trashed"]), 404, nil},
		{"duplicate name", paymentsToken, q("key", "dup"), 409, nil},
		{"duplicate resolved by id", paymentsToken, q("key", f.ids["dup-2"], "property", "notes"), 200, "two"},
		{"other collection is out of scope", paymentsToken, q("key", "masked"), 404, nil},
		{"other collection by id is out of scope", paymentsToken, q("key", f.ids["masked"]), 404, nil},
		{"personal vault is out of scope", paymentsToken, q("key", "personal"), 404, nil},
		{"item the service account cannot see", paymentsToken, q("key", f.ids["out-of-reach"]), 404, nil},
		{"no token", "", q("key", "db"), 401, nil},
		{"unknown token", "wrong-token-0123456789abcdef0123456789abcdef", q("key", "db"), 401, nil},
		{"no key", paymentsToken, q(), 400, nil},
		{"secure note is plain text, even when it is JSON", paymentsToken, q("key", "json-note", "property", "notes"), 200, jsonNote},
		{"namespaced grant without namespace", platformToken, q("key", "db"), 400, nil},
		{"namespaced grant, wrong namespace", platformToken, q("key", "db", "namespace", "payments"), 404, nil},
		{"namespaced grant, matching namespace", platformToken, q("key", "db", "namespace", "platform-prod", "property", "username"), 200, "app"},
		{"personal item through namespaced grant", platformToken, q("key", "personal", "namespace", "platform-prod", "property", "notes"), 200, "mine"},
		{"hidden password is withheld", platformToken, q("key", "masked", "namespace", "platform-prod", "property", "password"), 404, nil},
		{"hidden custom field is withheld with it", platformToken, q("key", "masked", "namespace", "platform-prod", "property", "pin"), 404, nil},
		{"hidden password item still serves the rest", platformToken, q("key", "masked", "namespace", "platform-prod", "property", "username"), 200, "visible"},
		{"hidden password item still serves text fields", platformToken, q("key", "masked", "namespace", "platform-prod", "property", "region"), 200, "eu"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			status, value := get(tc.token, tc.params)
			if status != tc.status || !reflect.DeepEqual(value, tc.value) {
				t.Errorf("got %d %v, want %d %v", status, value, tc.status, tc.value)
			}
		})
	}

	t.Run("new item is served without waiting for the next poll", func(t *testing.T) {
		if _, err := f.owner.CreateItem(ctx, vwtest.Item{
			Type: 1, Name: "fresh", Username: "new", Password: "just created", Org: f.org, CollectionIDs: []string{f.payments},
		}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond) // let the refresh rate limit pass
		status, value := get(paymentsToken, q("key", "fresh", "property", "password"))
		if status != 200 || value != "just created" {
			t.Errorf("got %d %v", status, value)
		}
	})

	t.Run("trashing an item removes it", func(t *testing.T) {
		if err := f.owner.TrashItem(ctx, f.ids["no-item-key"]); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
		// A lookup that still hits does not refresh; the miss on another key does.
		get(paymentsToken, q("key", "force-a-refresh"))
		if status, _ := get(paymentsToken, q("key", "no-item-key")); status != 404 {
			t.Errorf("got %d, want 404", status)
		}
	})
}
