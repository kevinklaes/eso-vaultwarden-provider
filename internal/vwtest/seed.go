// Package vwtest is a small Bitwarden-protocol client that creates accounts,
// organizations, collections and vault items on a Vaultwarden server.
//
// It exists for tests only. The provider itself is read-only; this package is
// the "other side" that the integration tests use to put known data into a
// throwaway Vaultwarden, so that the provider's sign-in, key handling and
// decryption can be checked against a real server.
//
// Never point it at a server that holds real data.
package vwtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/bwcrypto"
)

// Account is a registered Vaultwarden user together with its unlocked keys.
type Account struct {
	BaseURL  string
	Email    string
	Password string
	KDF      bwcrypto.KDFConfig

	UserID       string
	ClientID     string // personal API key id, "user.<uuid>"
	ClientSecret string // personal API key secret

	userKey     bwcrypto.SymmetricKey
	privateKey  *bwcrypto.PrivateKey
	passHash    string
	accessToken string
	http        *http.Client
}

// Organization is an organization created by an Account, with its key.
type Organization struct {
	ID  string
	Key bwcrypto.SymmetricKey
	// DefaultCollectionID is the collection every new organization starts with.
	DefaultCollectionID string
}

// CollectionAccess grants an invited member access to one collection.
type CollectionAccess struct {
	ID            string
	ReadOnly      bool
	HidePasswords bool
}

// Field is a custom field of a vault item.
type Field struct {
	Name  string
	Value string
	// Type is 0 for text, 1 for hidden and 2 for boolean.
	Type int
}

// Item describes a vault item to create.
type Item struct {
	// Type is 1 for a login, 2 for a secure note and 5 for an SSH key.
	Type     int
	Name     string
	Notes    string
	Username string
	Password string
	TOTP     string
	URIs     []string
	Fields   []Field

	SSHPrivateKey  string
	SSHPublicKey   string
	SSHFingerprint string

	// Org and CollectionIDs place the item in an organization. Leave Org nil
	// for an item in the account's personal vault.
	Org           *Organization
	CollectionIDs []string

	// UseItemKey gives the item its own key, as current official clients do.
	UseItemKey bool
}

// Register creates a new account, signs in with the master password and
// fetches the account's personal API key.
func Register(ctx context.Context, baseURL, email, password string, kdf bwcrypto.KDFConfig) (*Account, error) {
	a := &Account{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		Email:    email,
		Password: password,
		KDF:      kdf,
		http:     &http.Client{Timeout: 60 * time.Second},
	}
	masterKey, err := bwcrypto.DeriveMasterKey([]byte(password), email, kdf)
	if err != nil {
		return nil, err
	}
	stretched, err := bwcrypto.StretchMasterKey(masterKey)
	if err != nil {
		return nil, err
	}
	if a.passHash, err = bwcrypto.MasterPasswordHash(masterKey, []byte(password)); err != nil {
		return nil, err
	}
	if a.userKey, err = bwcrypto.GenerateSymmetricKey(); err != nil {
		return nil, err
	}
	if a.privateKey, err = bwcrypto.GeneratePrivateKey(); err != nil {
		return nil, err
	}
	protectedUserKey, err := stretched.Encrypt(a.userKey.Bytes())
	if err != nil {
		return nil, err
	}
	protectedPrivateKey, err := bwcrypto.EncryptPrivateKey(a.userKey, a.privateKey)
	if err != nil {
		return nil, err
	}
	pub, err := a.privateKey.PublicKeyDER()
	if err != nil {
		return nil, err
	}

	// Step 1: ask for a registration token. With no mail server configured,
	// Vaultwarden returns the token in the response instead of mailing it.
	var token string
	if err := a.do(ctx, http.MethodPost, "/identity/accounts/register/send-verification-email",
		map[string]any{"email": email, "name": email, "receiveMarketingEmails": false}, &token); err != nil {
		return nil, fmt.Errorf("register (token): %w", err)
	}

	// Step 2: finish registration with the client-side generated keys.
	body := map[string]any{
		"email":                  email,
		"emailVerificationToken": token,
		"masterPasswordHash":     a.passHash,
		"masterPasswordHint":     nil,
		"userSymmetricKey":       protectedUserKey.String(),
		"userAsymmetricKeys": map[string]any{
			"publicKey":           base64.StdEncoding.EncodeToString(pub),
			"encryptedPrivateKey": protectedPrivateKey.String(),
		},
		"kdf":           int(kdf.Type),
		"kdfIterations": kdf.Iterations,
	}
	if kdf.Type == bwcrypto.KDFArgon2id {
		body["kdfMemory"] = kdf.MemoryMiB
		body["kdfParallelism"] = kdf.Parallelism
	}
	if err := a.do(ctx, http.MethodPost, "/identity/accounts/register/finish", body, nil); err != nil {
		return nil, fmt.Errorf("register (finish): %w", err)
	}

	if err := a.passwordLogin(ctx); err != nil {
		return nil, fmt.Errorf("password login: %w", err)
	}
	var profile struct {
		ID string `json:"id"`
	}
	if err := a.do(ctx, http.MethodGet, "/api/accounts/profile", nil, &profile); err != nil {
		return nil, fmt.Errorf("profile: %w", err)
	}
	a.UserID = profile.ID
	a.ClientID = "user." + profile.ID

	var key struct {
		APIKey string `json:"apiKey"`
	}
	if err := a.do(ctx, http.MethodPost, "/api/accounts/api-key", map[string]any{"masterPasswordHash": a.passHash}, &key); err != nil {
		return nil, fmt.Errorf("api key: %w", err)
	}
	a.ClientSecret = key.APIKey
	return a, nil
}

func (a *Account) passwordLogin(ctx context.Context) error {
	form := url.Values{
		"grant_type":       {"password"},
		"username":         {a.Email},
		"password":         {a.passHash},
		"scope":            {"api offline_access"},
		"client_id":        {"cli"},
		"deviceType":       {"8"},
		"deviceIdentifier": {randomUUID()},
		"deviceName":       {"vwtest"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.BaseURL+"/identity/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Vaultwarden 1.38.0 refuses a password login without the client headers.
	req.Header.Set("Bitwarden-Client-Name", "cli")
	req.Header.Set("Bitwarden-Client-Version", "2026.10.0")
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusTooManyRequests {
		// The tests sign in far more often than a person would.
		return fmt.Errorf("status 429: the test server limits sign-ins; start it with LOGIN_RATELIMIT_MAX_BURST=10000 and LOGIN_RATELIMIT_SECONDS=1 (Vaultwarden ignores a burst above 65535)")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d: %s", resp.StatusCode, raw)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil {
		return err
	}
	a.accessToken = tok.AccessToken
	return nil
}

// CreateOrganization creates an organization owned by the account.
func (a *Account) CreateOrganization(ctx context.Context, name string) (*Organization, error) {
	orgKey, err := bwcrypto.GenerateSymmetricKey()
	if err != nil {
		return nil, err
	}
	pub, err := a.privateKey.PublicKeyDER()
	if err != nil {
		return nil, err
	}
	wrapped, err := bwcrypto.EncryptToPublicKey(pub, orgKey.Bytes())
	if err != nil {
		return nil, err
	}
	orgPriv, err := bwcrypto.GeneratePrivateKey()
	if err != nil {
		return nil, err
	}
	orgPub, err := orgPriv.PublicKeyDER()
	if err != nil {
		return nil, err
	}
	orgPrivEnc, err := bwcrypto.EncryptPrivateKey(orgKey, orgPriv)
	if err != nil {
		return nil, err
	}
	collName, err := orgKey.Encrypt([]byte("Default collection"))
	if err != nil {
		return nil, err
	}
	var out struct {
		ID string `json:"id"`
	}
	err = a.do(ctx, http.MethodPost, "/api/organizations", map[string]any{
		"name":           name,
		"billingEmail":   a.Email,
		"collectionName": collName.String(),
		"key":            wrapped.String(),
		"keys": map[string]any{
			"publicKey":           base64.StdEncoding.EncodeToString(orgPub),
			"encryptedPrivateKey": orgPrivEnc.String(),
		},
		"planType": 0,
	}, &out)
	if err != nil {
		return nil, fmt.Errorf("create organization: %w", err)
	}
	org := &Organization{ID: out.ID, Key: orgKey}

	var colls struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := a.do(ctx, http.MethodGet, "/api/organizations/"+org.ID+"/collections", nil, &colls); err != nil {
		return nil, fmt.Errorf("list collections: %w", err)
	}
	if len(colls.Data) > 0 {
		org.DefaultCollectionID = colls.Data[0].ID
	}
	return org, nil
}

// CreateCollection adds a collection to the organization and returns its id.
func (a *Account) CreateCollection(ctx context.Context, org *Organization, name string) (string, error) {
	enc, err := org.Key.Encrypt([]byte(name))
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `json:"id"`
	}
	err = a.do(ctx, http.MethodPost, "/api/organizations/"+org.ID+"/collections", map[string]any{
		"name":       enc.String(),
		"groups":     []any{},
		"users":      []any{},
		"externalId": nil,
	}, &out)
	if err != nil {
		return "", fmt.Errorf("create collection: %w", err)
	}
	return out.ID, nil
}

// InviteAndConfirm adds an existing account to the organization as a plain
// member with the given collection access, then confirms the membership,
// which hands the member the organization key wrapped to its public key.
// This mirrors what an owner does in the web vault for a service user.
func (a *Account) InviteAndConfirm(ctx context.Context, org *Organization, member *Account, access []CollectionAccess) error {
	colls := make([]map[string]any, 0, len(access))
	for _, c := range access {
		colls = append(colls, map[string]any{"id": c.ID, "readOnly": c.ReadOnly, "hidePasswords": c.HidePasswords, "manage": false})
	}
	err := a.do(ctx, http.MethodPost, "/api/organizations/"+org.ID+"/users/invite", map[string]any{
		"emails":      []string{member.Email},
		"type":        2, // plain member
		"collections": colls,
		"groups":      []any{},
		"accessAll":   false,
		"permissions": map[string]any{},
	}, nil)
	if err != nil {
		return fmt.Errorf("invite: %w", err)
	}

	type membership struct {
		ID     string `json:"id"`
		UserID string `json:"userId"`
		Status int    `json:"status"`
	}
	find := func() (*membership, error) {
		var members struct {
			Data []membership `json:"data"`
		}
		if err := a.do(ctx, http.MethodGet, "/api/organizations/"+org.ID+"/users", nil, &members); err != nil {
			return nil, fmt.Errorf("list members: %w", err)
		}
		for i := range members.Data {
			if members.Data[i].UserID == member.UserID {
				return &members.Data[i], nil
			}
		}
		return nil, fmt.Errorf("member %s not found after invite", member.Email)
	}
	m, err := find()
	if err != nil {
		return err
	}
	if m.Status == 0 {
		// Still "invited": the member has to accept. Without a mail server
		// Vaultwarden skips this state, so this branch is for completeness.
		if err := member.do(ctx, http.MethodPost, "/api/organizations/"+org.ID+"/users/"+m.ID+"/accept", map[string]any{"token": ""}, nil); err != nil {
			return fmt.Errorf("accept invite: %w", err)
		}
	}

	var pk struct {
		PublicKey string `json:"publicKey"`
	}
	if err := a.do(ctx, http.MethodGet, "/api/users/"+member.UserID+"/public-key", nil, &pk); err != nil {
		return fmt.Errorf("member public key: %w", err)
	}
	pub, err := base64.StdEncoding.DecodeString(pk.PublicKey)
	if err != nil {
		return err
	}
	wrapped, err := bwcrypto.EncryptToPublicKey(pub, org.Key.Bytes())
	if err != nil {
		return err
	}
	if err := a.do(ctx, http.MethodPost, "/api/organizations/"+org.ID+"/users/"+m.ID+"/confirm", map[string]any{"key": wrapped.String()}, nil); err != nil {
		return fmt.Errorf("confirm member: %w", err)
	}
	return nil
}

// CreateItem encrypts and stores a vault item and returns its id.
func (a *Account) CreateItem(ctx context.Context, it Item) (string, error) {
	key := a.userKey
	if it.Org != nil {
		key = it.Org.Key
	}
	cipher := map[string]any{
		"type":     it.Type,
		"folderId": nil,
		"favorite": false,
		"reprompt": 0,
		// Current servers require the id of the user the item was encrypted
		// for, as a guard against saving data under a rotated key.
		"encryptedFor": a.UserID,
	}
	if it.Org != nil {
		cipher["organizationId"] = it.Org.ID
	}
	if it.UseItemKey {
		itemKey, err := bwcrypto.GenerateSymmetricKey()
		if err != nil {
			return "", err
		}
		wrapped, err := key.Encrypt(itemKey.Bytes())
		if err != nil {
			return "", err
		}
		cipher["key"] = wrapped.String()
		key = itemKey
	}
	enc := func(s string) any {
		if s == "" {
			return nil
		}
		e, err := key.Encrypt([]byte(s))
		if err != nil {
			panic(err) // only fails if the system random source fails
		}
		return e.String()
	}
	cipher["name"] = enc(it.Name)
	cipher["notes"] = enc(it.Notes)

	switch it.Type {
	case 1:
		uris := make([]map[string]any, 0, len(it.URIs))
		for _, u := range it.URIs {
			uris = append(uris, map[string]any{"uri": enc(u), "match": nil})
		}
		cipher["login"] = map[string]any{
			"username": enc(it.Username),
			"password": enc(it.Password),
			"totp":     enc(it.TOTP),
			"uris":     uris,
		}
	case 2:
		cipher["secureNote"] = map[string]any{"type": 0}
	case 5:
		cipher["sshKey"] = map[string]any{
			"privateKey":     enc(it.SSHPrivateKey),
			"publicKey":      enc(it.SSHPublicKey),
			"keyFingerprint": enc(it.SSHFingerprint),
		}
	default:
		return "", fmt.Errorf("vwtest: unsupported item type %d", it.Type)
	}
	if len(it.Fields) > 0 {
		fields := make([]map[string]any, 0, len(it.Fields))
		for _, f := range it.Fields {
			fields = append(fields, map[string]any{"type": f.Type, "name": enc(f.Name), "value": enc(f.Value)})
		}
		cipher["fields"] = fields
	}

	var out struct {
		ID string `json:"id"`
	}
	if it.Org != nil {
		err := a.do(ctx, http.MethodPost, "/api/ciphers/create", map[string]any{"cipher": cipher, "collectionIds": it.CollectionIDs}, &out)
		if err != nil {
			return "", fmt.Errorf("create organization item: %w", err)
		}
		return out.ID, nil
	}
	if err := a.do(ctx, http.MethodPost, "/api/ciphers", cipher, &out); err != nil {
		return "", fmt.Errorf("create personal item: %w", err)
	}
	return out.ID, nil
}

// TrashItem moves an item to the trash (a soft delete).
func (a *Account) TrashItem(ctx context.Context, id string) error {
	return a.do(ctx, http.MethodPut, "/api/ciphers/"+id+"/delete", nil, nil)
}

// do sends a JSON request with the account's access token, if it has one.
func (a *Account) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// Vaultwarden gates some features, such as per-item keys, on the client
	// version, so present a current one.
	req.Header.Set("Bitwarden-Client-Name", "cli")
	req.Header.Set("Bitwarden-Client-Version", "2026.10.0")
	if a.accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.accessToken)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		// The tests register accounts far more often than a person would.
		return fmt.Errorf("%s %s: status 429: the test server limits requests; start it with UNAUTHENTICATED_RATELIMIT_MAX_BURST=10000 and UNAUTHENTICATED_RATELIMIT_SECONDS=1 next to the LOGIN_RATELIMIT settings (see docs/development.md)", method, path)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s %s: status %d: %s", method, path, resp.StatusCode, truncate(raw, 400))
	}
	if sp, ok := out.(*string); ok {
		// Some endpoints answer with a bare token instead of JSON.
		*sp = strings.Trim(strings.TrimSpace(string(raw)), `"`)
		return nil
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("%s %s: decode: %w (body %s)", method, path, err, truncate(raw, 200))
		}
	}
	return nil
}

func truncate(b []byte, n int) string {
	if len(b) > n {
		return string(b[:n]) + "..."
	}
	return string(b)
}

func randomUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// RandomEmail returns a unique address for a throwaway test account.
func RandomEmail(prefix string) string {
	return fmt.Sprintf("%s-%s@example.test", prefix, randomUUID()[:8])
}
