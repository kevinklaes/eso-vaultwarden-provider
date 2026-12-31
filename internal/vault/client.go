// Package vault talks to a Vaultwarden server on behalf of one account: it
// signs in with the account's personal API key, downloads the encrypted vault,
// unlocks the account's keys with the master password and decrypts the items
// into an in-memory Snapshot.
//
// The package is read-only. It never sends the master password or any key to
// the server, and it writes nothing to disk.
package vault

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/bwcrypto"
)

// Errors returned by Client.
var (
	// ErrAuth means the server refused the API key.
	ErrAuth = errors.New("vault: sign-in refused")
	// ErrUnlock means the account keys could not be unlocked, which in
	// practice means the master password is wrong or the account uses an
	// encryption scheme this provider does not support.
	ErrUnlock = errors.New("vault: cannot unlock account keys")
)

// Credentials identify the service account.
type Credentials struct {
	// ClientID is the personal API key id, of the form "user.<uuid>".
	ClientID string
	// ClientSecret is the personal API key secret.
	ClientSecret string
	// MasterPassword unlocks the account keys. It is used locally only.
	MasterPassword []byte
}

// Config configures a Client.
type Config struct {
	// BaseURL is the root URL of the Vaultwarden server, for example
	// "https://vault.example.com". The API is expected under /api and the
	// identity service under /identity.
	BaseURL string
	// Credentials of the service account.
	Credentials Credentials
	// HTTPClient is used for all requests. It should carry a timeout and, for
	// servers with a private CA, a matching TLS configuration.
	HTTPClient *http.Client
	// UserAgent is sent with every request.
	UserAgent string
	// ClientVersion is the Bitwarden client version reported to the server in
	// the Bitwarden-Client-Version header. Servers use it to decide which
	// item types a client understands: Vaultwarden, for example, leaves SSH
	// keys out of the vault for clients older than 2024.12.0 and for clients
	// that report no version. Empty selects DefaultClientVersion.
	ClientVersion string
	// MaxResponseBytes caps the size of a response body. Zero means 64 MiB.
	MaxResponseBytes int64
	// MaxKDFMemoryMiB caps the Argon2id memory setting accepted from the
	// server. The setting is the account's own, but it arrives from the
	// server, and deriving the key allocates that much memory: without a cap
	// below the process's memory limit, a large value ends in an
	// out-of-memory kill instead of an error. Zero means 256.
	MaxKDFMemoryMiB int
}

// DefaultClientVersion is the client version reported when Config leaves it
// empty. It is the oldest release line that receives every item type this
// package can decrypt.
const DefaultClientVersion = "2025.1.0"

// Client is a signed-in session with a Vaultwarden server. It is safe for
// concurrent use.
type Client struct {
	cfg Config

	mu          sync.Mutex
	accessToken string
	tokenExpiry time.Time
	login       *tokenResponse // last sign-in response; carries the KDF settings
	keys        *accountKeys   // unlocked keys, cached while the protected keys do not change
}

// accountKeys holds the unlocked keys of the account together with the
// protected forms they were derived from, so a key rotation is noticed.
type accountKeys struct {
	protectedUserKey    string
	protectedPrivateKey string
	userKey             bwcrypto.SymmetricKey
	privateKey          *bwcrypto.PrivateKey
}

// CheckBaseURL parses the root URL of a Vaultwarden server and reports why it
// cannot be used. The URL can hold a login, so the errors never repeat a part
// of it, and leave out Go's own parse error, which does.
func CheckBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("is not a URL that can be read; check it for spaces and line endings, and percent-encode the login if it has one")
	}
	if u.Host == "" {
		return nil, errors.New("is not a URL: it needs a scheme and a host, as in https://vault.example.com")
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("must start with https://")
	}
	// In a login with an unescaped "/", "?" or "#" the host ends there: what
	// was parsed as the host is then a part of the login.
	_, rest, _ := strings.Cut(raw, "//")
	if i := strings.IndexAny(rest, "/?#"); i >= 0 && strings.Contains(rest[i:], "@") {
		return nil, errors.New(`has an "@" after the host; percent-encode the login (or write %40 in the path)`)
	}
	return u, nil
}

// New validates the configuration and returns a Client. It performs no I/O.
func New(cfg Config) (*Client, error) {
	if _, err := CheckBaseURL(cfg.BaseURL); err != nil {
		return nil, fmt.Errorf("vault: base URL %w", err)
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if !strings.HasPrefix(cfg.Credentials.ClientID, "user.") {
		return nil, errors.New(`vault: client id must be a personal API key id of the form "user.<uuid>"`)
	}
	if cfg.Credentials.ClientSecret == "" || len(cfg.Credentials.MasterPassword) == 0 {
		return nil, errors.New("vault: client secret and master password are required")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 60 * time.Second}
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "eso-vaultwarden-provider"
	}
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = DefaultClientVersion
	}
	if cfg.MaxResponseBytes <= 0 {
		cfg.MaxResponseBytes = 64 << 20
	}
	if cfg.MaxKDFMemoryMiB <= 0 {
		cfg.MaxKDFMemoryMiB = 256
	}
	return &Client{cfg: cfg}, nil
}

// tokenResponse is the part of the identity token response the provider uses.
// Field matching is case-insensitive, which covers the mixed casing servers use.
type tokenResponse struct {
	AccessToken    string `json:"access_token"`
	ExpiresIn      int    `json:"expires_in"`
	Kdf            *int   `json:"Kdf"`
	KdfIterations  *int   `json:"KdfIterations"`
	KdfMemory      *int   `json:"KdfMemory"`
	KdfParallelism *int   `json:"KdfParallelism"`

	UserDecryptionOptions *struct {
		MasterPasswordUnlock *struct {
			Kdf *struct {
				KdfType     int  `json:"KdfType"`
				Iterations  int  `json:"Iterations"`
				Memory      *int `json:"Memory"`
				Parallelism *int `json:"Parallelism"`
			} `json:"Kdf"`
			Salt string `json:"Salt"`
		} `json:"MasterPasswordUnlock"`
	} `json:"UserDecryptionOptions"`
}

// kdf returns the account's KDF settings and, when the server supplies one,
// the salt. Newer servers report both in MasterPasswordUnlock; older ones only
// in the top-level fields, in which case the salt is the account email.
func (t *tokenResponse) kdf() (cfg bwcrypto.KDFConfig, salt string, err error) {
	deref := func(p *int) int {
		if p == nil {
			return 0
		}
		return *p
	}
	if o := t.UserDecryptionOptions; o != nil && o.MasterPasswordUnlock != nil && o.MasterPasswordUnlock.Kdf != nil {
		k := o.MasterPasswordUnlock.Kdf
		return bwcrypto.KDFConfig{
			Type:        bwcrypto.KDFType(k.KdfType),
			Iterations:  k.Iterations,
			MemoryMiB:   deref(k.Memory),
			Parallelism: deref(k.Parallelism),
		}, o.MasterPasswordUnlock.Salt, nil
	}
	if t.Kdf == nil || t.KdfIterations == nil {
		return cfg, "", errors.New("vault: sign-in response carries no KDF settings")
	}
	return bwcrypto.KDFConfig{
		Type:        bwcrypto.KDFType(*t.Kdf),
		Iterations:  *t.KdfIterations,
		MemoryMiB:   deref(t.KdfMemory),
		Parallelism: deref(t.KdfParallelism),
	}, "", nil
}

// deviceIdentifier derives a stable device id from the API key id, so that
// restarts do not register a new device with the server each time.
func deviceIdentifier(clientID string) string {
	h := sha256.Sum256([]byte("eso-vaultwarden-provider:" + clientID))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (c *Client) setCommonHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	req.Header.Set("Bitwarden-Client-Name", "eso-vaultwarden-provider")
	req.Header.Set("Bitwarden-Client-Version", c.cfg.ClientVersion)
}

// errRequest replaces the error of http.NewRequestWithContext, which can repeat
// the URL. New has checked the URL, so it is not expected.
var errRequest = errors.New("vault: cannot build a request from the base URL")

// do sends a request. The error of a failed one names the URL without its
// login: net/http hides only the password, and a user name can be a secret too.
func (c *Client) do(req *http.Request) (*http.Response, error) {
	resp, err := c.cfg.HTTPClient.Do(req)
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		u := *req.URL
		u.User = nil
		return nil, &url.Error{Op: urlErr.Op, URL: u.String(), Err: withoutProxyAddress(urlErr.Err)}
	}
	return resp, err
}

// withoutProxyAddress hides the address of a proxy that cannot be used, and
// keeps the cause. When the login in the proxy setting is not percent-encoded,
// the host is its user name and the port the start of its password. A failed
// dial without a proxy keeps its address. After the dial the errors do not say
// whether there is a proxy, so those never name an address.
func withoutProxyAddress(err error) error {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op == "dial" {
		return err
	}
	return withoutAddress(opErr)
}

// withoutAddress copies the errors that name a host or an address, without it.
func withoutAddress(err error) error {
	const host = "the proxy's host"
	switch e := err.(type) {
	case *net.OpError:
		return &net.OpError{Op: e.Op, Net: e.Net, Err: withoutAddress(e.Err)}
	case *net.AddrError:
		return &net.AddrError{Err: e.Err}
	case *net.DNSError:
		hidden := *e
		hidden.Name = host
		return &hidden
	case *tls.CertificateVerificationError:
		return &tls.CertificateVerificationError{UnverifiedCertificates: e.UnverifiedCertificates, Err: withoutAddress(e.Err)}
	case x509.HostnameError:
		return x509.HostnameError{Certificate: e.Certificate, Host: host}
	}
	return err
}

// signIn exchanges the API key for an access token. The caller holds c.mu.
func (c *Client) signIn(ctx context.Context) error {
	form := url.Values{
		"grant_type":       {"client_credentials"},
		"scope":            {"api"},
		"client_id":        {c.cfg.Credentials.ClientID},
		"client_secret":    {c.cfg.Credentials.ClientSecret},
		"deviceType":       {"21"}, // "SDK" in the protocol's device type list
		"deviceIdentifier": {deviceIdentifier(c.cfg.Credentials.ClientID)},
		"deviceName":       {"eso-vaultwarden-provider"},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/identity/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return errRequest
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.setCommonHeaders(req)

	resp, err := c.do(req)
	if err != nil {
		return fmt.Errorf("vault: sign-in request: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("vault: sign-in response: %w", withoutProxyAddress(err))
	}
	if resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%w (status %d): %s", ErrAuth, resp.StatusCode, serverMessage(raw))
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vault: sign-in: unexpected status %d", resp.StatusCode)
	}
	var tok tokenResponse
	if err := json.Unmarshal(raw, &tok); err != nil {
		return fmt.Errorf("vault: sign-in response: %w", err)
	}
	if tok.AccessToken == "" {
		return errors.New("vault: sign-in response carries no access token")
	}
	c.accessToken = tok.AccessToken
	c.login = &tok
	// Renew a little early so a request never races the expiry.
	lifetime := time.Duration(tok.ExpiresIn) * time.Second
	if lifetime <= 0 {
		lifetime = time.Hour
	}
	c.tokenExpiry = time.Now().Add(lifetime - lifetime/10)
	return nil
}

// serverMessage extracts a short human-readable reason from an error body
// without echoing arbitrary server output into logs.
func serverMessage(raw []byte) string {
	var e struct {
		ErrorDescription string `json:"error_description"`
		Error            string `json:"error"`
		Message          string `json:"message"`
		ErrorModel       *struct {
			Message string `json:"message"`
		} `json:"errorModel"`
	}
	if json.Unmarshal(raw, &e) != nil {
		return "no details"
	}
	msg := e.ErrorDescription
	if e.ErrorModel != nil && e.ErrorModel.Message != "" {
		msg = e.ErrorModel.Message
	}
	if msg == "" {
		msg = e.Message
	}
	if msg == "" {
		msg = e.Error
	}
	if msg == "" {
		return "no details"
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

// get performs an authenticated GET and decodes the JSON response into out.
// A 401 triggers one fresh sign-in and one retry, which covers tokens revoked
// before their expiry. The caller holds c.mu.
func (c *Client) get(ctx context.Context, path string, out any) error {
	for attempt := 0; ; attempt++ {
		if c.accessToken == "" || time.Now().After(c.tokenExpiry) {
			if err := c.signIn(ctx); err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.BaseURL+path, nil)
		if err != nil {
			return errRequest
		}
		req.Header.Set("Authorization", "Bearer "+c.accessToken)
		c.setCommonHeaders(req)
		resp, err := c.do(req)
		if err != nil {
			return fmt.Errorf("vault: GET %s: %w", path, err)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 {
			resp.Body.Close()
			c.accessToken = ""
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return fmt.Errorf("vault: GET %s: unexpected status %d", path, resp.StatusCode)
		}
		limited := &io.LimitedReader{R: resp.Body, N: c.cfg.MaxResponseBytes + 1}
		err = json.NewDecoder(limited).Decode(out)
		resp.Body.Close()
		if limited.N <= 0 {
			return fmt.Errorf("vault: GET %s: response larger than %d bytes", path, c.cfg.MaxResponseBytes)
		}
		if err != nil {
			return fmt.Errorf("vault: GET %s: decode: %w", path, withoutProxyAddress(err))
		}
		return nil
	}
}

// RevisionDate returns the account's revision stamp in milliseconds since the
// Unix epoch. The server bumps it whenever anything the account can see
// changes, so it is a cheap way to learn whether a new Sync is needed.
func (c *Client) RevisionDate(ctx context.Context) (int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var rev int64
	if err := c.get(ctx, "/api/accounts/revision-date", &rev); err != nil {
		return 0, err
	}
	return rev, nil
}

// Sync downloads the vault and decrypts it.
func (c *Client) Sync(ctx context.Context) (*Snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	var raw syncResponse
	if err := c.get(ctx, "/api/sync?excludeDomains=true", &raw); err != nil {
		return nil, err
	}
	// A vault without items is sent as an empty list. No list at all means
	// the answer is not a vault, for example a proxy's own page with status
	// 200; treating it as "no items" would make every lookup a 404.
	if raw.Profile.ID == "" || raw.Ciphers == nil {
		return nil, errors.New("vault: GET /api/sync: the response is not a vault (no profile or no item list)")
	}
	keys, err := c.unlock(&raw.Profile)
	if err != nil {
		return nil, err
	}
	return decryptVault(&raw, keys), nil
}

// unlock returns the account's unlocked keys, deriving them from the master
// password when they are not cached or when the server reports different
// protected keys than last time (a key rotation). The caller holds c.mu.
func (c *Client) unlock(p *syncProfile) (*accountKeys, error) {
	if p.Key == "" || p.PrivateKey == "" {
		return nil, fmt.Errorf("%w: the account has no keys on the server", ErrUnlock)
	}
	if c.keys != nil && c.keys.protectedUserKey == p.Key && c.keys.protectedPrivateKey == p.PrivateKey {
		return c.keys, nil
	}
	if c.login == nil {
		return nil, fmt.Errorf("%w: no sign-in response to take KDF settings from", ErrUnlock)
	}
	cfg, salt, err := c.login.kdf()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnlock, err)
	}
	if salt == "" {
		salt = p.Email
	}
	if salt == "" {
		return nil, fmt.Errorf("%w: the server reported no salt or email", ErrUnlock)
	}
	if cfg.Type == bwcrypto.KDFArgon2id && cfg.MemoryMiB > c.cfg.MaxKDFMemoryMiB {
		return nil, fmt.Errorf("%w: the account's Argon2id memory setting is %d MiB, above the limit of %d MiB; raise --max-kdf-memory and the container's memory limit together",
			ErrUnlock, cfg.MemoryMiB, c.cfg.MaxKDFMemoryMiB)
	}
	masterKey, err := bwcrypto.DeriveMasterKey(c.cfg.Credentials.MasterPassword, salt, cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnlock, err)
	}
	stretched, err := bwcrypto.StretchMasterKey(masterKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnlock, err)
	}
	userKey, err := bwcrypto.DecryptUserKey(stretched, p.Key)
	if err != nil {
		if errors.Is(err, bwcrypto.ErrDecrypt) {
			return nil, fmt.Errorf("%w: wrong master password", ErrUnlock)
		}
		return nil, fmt.Errorf("%w: user key: %v", ErrUnlock, err)
	}
	privateKey, err := bwcrypto.DecryptPrivateKey(userKey, p.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("%w: private key: %v", ErrUnlock, err)
	}
	c.keys = &accountKeys{
		protectedUserKey:    p.Key,
		protectedPrivateKey: p.PrivateKey,
		userKey:             userKey,
		privateKey:          privateKey,
	}
	return c.keys, nil
}
