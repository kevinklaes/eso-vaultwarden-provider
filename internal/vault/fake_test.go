package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/bwcrypto"
)

// fakeServer is an in-process stand-in for Vaultwarden. It serves the three
// endpoints the client uses, with data encrypted by the test itself.
type fakeServer struct {
	t   *testing.T
	srv *httptest.Server

	// Account.
	email      string
	password   string
	kdf        bwcrypto.KDFConfig
	userKey    bwcrypto.SymmetricKey
	privateKey *bwcrypto.PrivateKey
	orgKeys    map[string]bwcrypto.SymmetricKey

	mu sync.Mutex
	// Behaviour switches, guarded by mu.
	clientSecret     string
	legacyToken      bool // only top-level Kdf fields, no UserDecryptionOptions
	omitCiphers      bool // answer /api/sync without an item list
	tokenLifetime    int
	revision         int64
	ciphers          []map[string]any
	orgs             []map[string]any
	protectedUserKey string // override; "" derives it from the password
	tokenStatus      int    // override the status of the token endpoint
	rejectAll        bool   // answer 401 to every API request
	// Counters.
	tokens, syncs, revisions int
	validToken               string
	lastHeaders              http.Header
	requests                 []recordedRequest
}

// recordedRequest is one request as the server received it.
type recordedRequest struct {
	method, path string
	header       http.Header
	form         url.Values // the query and the body together
	body         string
}

const (
	fakeClientID = "user.3f1b5c0e-7c2e-4a55-9d0b-2f6f1a9d0e11"
	fakeSecret   = "api-key-secret"
	fakeOrgID    = "0a1b2c3d-1111-4222-8333-444455556666"
	fakeCollA    = "aaaaaaaa-0000-4000-8000-000000000001"
	fakeCollB    = "bbbbbbbb-0000-4000-8000-000000000002"
)

// The RSA key is generated once: key generation dominates the test runtime.
var (
	fakeKeyOnce sync.Once
	fakeRSAKey  *bwcrypto.PrivateKey
)

func newFakeServer(t *testing.T) *fakeServer {
	t.Helper()
	fakeKeyOnce.Do(func() {
		k, err := bwcrypto.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		fakeRSAKey = k
	})
	userKey, err := bwcrypto.GenerateSymmetricKey()
	if err != nil {
		t.Fatal(err)
	}
	orgKey, err := bwcrypto.GenerateSymmetricKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{
		t:             t,
		email:         "Service@Example.test",
		password:      "correct horse battery",
		kdf:           bwcrypto.KDFConfig{Type: bwcrypto.KDFPBKDF2SHA256, Iterations: 5000},
		userKey:       userKey,
		privateKey:    fakeRSAKey,
		orgKeys:       map[string]bwcrypto.SymmetricKey{fakeOrgID: orgKey},
		clientSecret:  fakeSecret,
		tokenLifetime: 7200,
		revision:      1,
		validToken:    "token-1",
	}
	f.orgs = []map[string]any{{"id": fakeOrgID, "name": "Acme", "key": f.wrapOrgKey(orgKey)}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) wrapOrgKey(k bwcrypto.SymmetricKey) string {
	pub, err := f.privateKey.PublicKeyDER()
	if err != nil {
		f.t.Fatal(err)
	}
	e, err := bwcrypto.EncryptToPublicKey(pub, k.Bytes())
	if err != nil {
		f.t.Fatal(err)
	}
	return e.String()
}

func (f *fakeServer) enc(key bwcrypto.SymmetricKey, s string) string {
	e, err := key.Encrypt([]byte(s))
	if err != nil {
		f.t.Fatal(err)
	}
	return e.String()
}

// protectedKeys returns the user key wrapped by the master password and the
// private key wrapped by the user key.
func (f *fakeServer) protectedKeys() (string, string) {
	mk, err := bwcrypto.DeriveMasterKey([]byte(f.password), f.email, f.kdf)
	if err != nil {
		f.t.Fatal(err)
	}
	stretched, err := bwcrypto.StretchMasterKey(mk)
	if err != nil {
		f.t.Fatal(err)
	}
	protUser := f.protectedUserKey
	if protUser == "" {
		protUser = f.enc(stretched, string(f.userKey.Bytes()))
	}
	protPriv, err := bwcrypto.EncryptPrivateKey(f.userKey, f.privateKey)
	if err != nil {
		f.t.Fatal(err)
	}
	return protUser, protPriv.String()
}

// login builds an encrypted login item. key is the owner's key.
func (f *fakeServer) login(id, name, user, pass string, orgID string, colls []string) map[string]any {
	key := f.userKey
	var org any
	if orgID != "" {
		key = f.orgKeys[orgID]
		org = orgID
	}
	return map[string]any{
		"id": id, "type": 1, "organizationId": org, "collectionIds": colls,
		"name":  f.enc(key, name),
		"login": map[string]any{"username": f.enc(key, user), "password": f.enc(key, pass)},
	}
}

func (f *fakeServer) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastHeaders = r.Header.Clone()
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	_ = r.ParseForm()
	f.requests = append(f.requests, recordedRequest{r.Method, r.URL.Path, r.Header.Clone(), r.Form, string(body)})
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	authed := func() bool {
		if f.rejectAll || r.Header.Get("Authorization") != "Bearer "+f.validToken {
			writeJSON(http.StatusUnauthorized, map[string]any{"message": "invalid token"})
			return false
		}
		return true
	}

	switch r.URL.Path {
	case "/identity/connect/token":
		f.tokens++
		if f.tokenStatus != 0 {
			writeJSON(f.tokenStatus, map[string]any{"message": "overridden"})
			return
		}
		if r.PostForm.Get("grant_type") != "client_credentials" || r.PostForm.Get("client_id") != fakeClientID ||
			r.PostForm.Get("client_secret") != f.clientSecret || r.PostForm.Get("scope") != "api" ||
			r.PostForm.Get("deviceIdentifier") == "" || r.PostForm.Get("deviceType") == "" {
			writeJSON(http.StatusBadRequest, map[string]any{
				"error": "invalid_client", "error_description": "",
				"errorModel": map[string]any{"message": "Incorrect client_secret"},
			})
			return
		}
		protUser, protPriv := f.protectedKeys()
		resp := map[string]any{
			"access_token": f.validToken, "expires_in": f.tokenLifetime, "token_type": "Bearer", "scope": "api",
			"Key": protUser, "PrivateKey": protPriv,
			"Kdf": int(f.kdf.Type), "KdfIterations": f.kdf.Iterations,
		}
		if f.kdf.Type == bwcrypto.KDFArgon2id {
			resp["KdfMemory"] = f.kdf.MemoryMiB
			resp["KdfParallelism"] = f.kdf.Parallelism
		}
		if !f.legacyToken {
			kdf := map[string]any{"KdfType": int(f.kdf.Type), "Iterations": f.kdf.Iterations}
			if f.kdf.Type == bwcrypto.KDFArgon2id {
				kdf["Memory"] = f.kdf.MemoryMiB
				kdf["Parallelism"] = f.kdf.Parallelism
			}
			resp["UserDecryptionOptions"] = map[string]any{
				"HasMasterPassword": true,
				"MasterPasswordUnlock": map[string]any{
					"Kdf": kdf, "Salt": bwcrypto.NormalizeSalt(f.email), "MasterKeyEncryptedUserKey": protUser,
				},
			}
		}
		writeJSON(http.StatusOK, resp)

	case "/api/accounts/revision-date":
		f.revisions++
		if authed() {
			writeJSON(http.StatusOK, f.revision)
		}

	case "/api/sync":
		f.syncs++
		if !authed() {
			return
		}
		protUser, protPriv := f.protectedKeys()
		resp := map[string]any{
			"object": "sync",
			"profile": map[string]any{
				"id": "user-id", "email": f.email, "key": protUser, "privateKey": protPriv,
				"organizations": f.orgs,
			},
		}
		if !f.omitCiphers {
			// A real server sends an empty list, never null, for an empty vault.
			ciphers := f.ciphers
			if ciphers == nil {
				ciphers = []map[string]any{}
			}
			resp["ciphers"] = ciphers
		}
		writeJSON(http.StatusOK, resp)

	default:
		http.NotFound(w, r)
	}
}

func (f *fakeServer) client(password string) *Client {
	f.t.Helper()
	c, err := New(Config{
		BaseURL:     f.srv.URL + "/",
		Credentials: Credentials{ClientID: fakeClientID, ClientSecret: fakeSecret, MasterPassword: []byte(password)},
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

// b64 is a helper for hand-built EncStrings in tests.
func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
