package vault

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/bwcrypto"
)

func TestNewValidatesConfig(t *testing.T) {
	good := Credentials{ClientID: fakeClientID, ClientSecret: "s", MasterPassword: []byte("p")}
	cases := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"ok", Config{BaseURL: "https://vault.example.com", Credentials: good}, true},
		{"ok with path", Config{BaseURL: "https://example.com/vault/", Credentials: good}, true},
		{"no scheme", Config{BaseURL: "vault.example.com", Credentials: good}, false},
		{"bad scheme", Config{BaseURL: "ftp://vault.example.com", Credentials: good}, false},
		{"login", Config{BaseURL: "https://InvUser:InvPass%2F1@vault.example.com", Credentials: good}, true},
		{"login without a password", Config{BaseURL: "https://InvUser@vault.example.com:8443/vault", Credentials: good}, true},
		{"login with an @", Config{BaseURL: "https://InvUser@example.com:InvPass@vault.example.com", Credentials: good}, true},
		{"encoded @ in the path", Config{BaseURL: "https://vault.example.com/%40vault", Credentials: good}, true},
		{"login, no scheme", Config{BaseURL: "InvUser:InvPass@vault.example.com", Credentials: good}, false},
		{"login as scheme", Config{BaseURL: "InvUser://vault.example.com", Credentials: good}, false},
		{"login, bad escape", Config{BaseURL: "https://InvUser:InvPass%zz@vault.example.com", Credentials: good}, false},
		{"login, slash", Config{BaseURL: "https://InvUser:12/InvPass@vault.example.com", Credentials: good}, false},
		{"login, question mark", Config{BaseURL: "https://InvUser:12?InvPass@vault.example.com", Credentials: good}, false},
		{"login, number sign", Config{BaseURL: "https://InvUser:12#InvPass@vault.example.com", Credentials: good}, false},
		{"login, slash in the user name", Config{BaseURL: "https://InvUser/InvPass@vault.example.com", Credentials: good}, false},
		{"organization key", Config{BaseURL: "https://v", Credentials: Credentials{ClientID: "organization.x", ClientSecret: "s", MasterPassword: []byte("p")}}, false},
		{"no secret", Config{BaseURL: "https://v", Credentials: Credentials{ClientID: fakeClientID, MasterPassword: []byte("p")}}, false},
		{"no password", Config{BaseURL: "https://v", Credentials: Credentials{ClientID: fakeClientID, ClientSecret: "s"}}, false},
	}
	for _, tc := range cases {
		_, err := New(tc.cfg)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want ok=%v", tc.name, err, tc.ok)
		}
		if err != nil {
			checkHoldsNone(t, err.Error(), "InvUser", "InvPass")
		}
	}
}

// checkHoldsNone reports every value that output holds as it is written,
// percent-encoded or query-escaped, in upper or lower case.
func checkHoldsNone(t *testing.T, output string, values ...string) {
	t.Helper()
	lower := strings.ToLower(output)
	for _, value := range values {
		for _, form := range []string{value, url.PathEscape(value), url.QueryEscape(value)} {
			if strings.Contains(lower, strings.ToLower(form)) {
				t.Errorf("the output holds %q:\n%s", form, output)
				break
			}
		}
	}
}

// clientWithLogin returns a client whose base URL carries login.
func clientWithLogin(t *testing.T, f *fakeServer, login string) *Client {
	t.Helper()
	c, err := New(Config{
		BaseURL:     strings.Replace(f.srv.URL, "://", "://"+login+"@", 1),
		Credentials: Credentials{ClientID: fakeClientID, ClientSecret: fakeSecret, MasterPassword: []byte(f.password)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A login that is not percent-encoded makes its user name the proxy's host, and
// the start of its password the port.
func TestUnreachableProxyIsNotNamed(t *testing.T) {
	// nobodyListens refuses connections. Its port is reserved and never handed
	// out for port 0, so no other listener gets it by chance.
	const nobodyListens = "127.0.0.1:1023"

	// resetting takes a connection, reads from it and resets it.
	l := listen(t)
	resetting := l.Addr().String()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Read(make([]byte, 1))
			_ = conn.(*net.TCPConn).SetLinger(0)
			_ = conn.Close()
		}
	}()

	// The certificate of tlsServer is not valid for InvUser.
	tlsServer := httptest.NewUnstartedServer(http.NotFoundHandler())
	tlsServer.Config.ErrorLog = log.New(io.Discard, "", 0)
	tlsServer.StartTLS()
	defer tlsServer.Close()

	hostPort := func(addr string) []string {
		host, port, _ := net.SplitHostPort(addr)
		return []string{host, port}
	}
	isNotFound := func(err error) bool {
		var dnsErr *net.DNSError
		return errors.As(err, &dnsErr) && dnsErr.IsNotFound
	}
	isWrongName := func(err error) bool {
		var nameErr x509.HostnameError
		return errors.As(err, &nameErr)
	}
	for _, tc := range []struct {
		name, proxy string
		dial        func(ctx context.Context, network, addr string) (net.Conn, error) // nil: Go's own
		want        string
		is          func(error) bool // nil: the text is enough
		hidden      []string
	}{
		{
			name:  "not found",
			proxy: "http://InvUser:12/InvPass@proxy.example.com",
			dial: func(_ context.Context, network, addr string) (net.Conn, error) {
				host, _, _ := net.SplitHostPort(addr)
				return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}}
			},
			want: "no such host", is: isNotFound,
		},
		{name: "invalid port", proxy: "http://InvUser:987654/InvPass@proxy.example.com", want: "invalid port", hidden: []string{"987654"}},
		{name: "invalid port, SOCKS", proxy: "socks5://InvUser:987654/InvPass@proxy.example.com", want: "invalid port", hidden: []string{"987654"}},
		{
			name: "refused", proxy: "http://" + nobodyListens + "/InvPass@proxy.example.com", want: "connection refused",
			is:     func(err error) bool { return errors.Is(err, syscall.ECONNREFUSED) },
			hidden: hostPort(nobodyListens),
		},
		{
			name: "reset", proxy: "http://" + resetting + "/InvPass@proxy.example.com", want: "connection reset",
			is:     func(err error) bool { return errors.Is(err, syscall.ECONNRESET) },
			hidden: hostPort(resetting),
		},
		{name: "SOCKS handshake", proxy: "socks5://" + resetting + "/InvPass@proxy.example.com", want: "socks connect", hidden: hostPort(resetting)},
		{
			name:  "certificate for another name",
			proxy: "https://InvUser:12/InvPass@proxy.example.com",
			dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, tlsServer.Listener.Addr().String())
			},
			want: "certificate is valid for", is: isWrongName,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proxy, err := url.Parse(tc.proxy)
			if err != nil {
				t.Fatal(err)
			}
			transport := tlsServer.Client().Transport.(*http.Transport).Clone() // trusts tlsServer
			transport.Proxy = http.ProxyURL(proxy)
			transport.DialContext = tc.dial
			c, err := New(Config{
				BaseURL:     "https://vault.example.com",
				Credentials: Credentials{ClientID: "user.abc", ClientSecret: "secret", MasterPassword: []byte("password")},
				HTTPClient:  &http.Client{Transport: transport, Timeout: 10 * time.Second},
			})
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Sync(context.Background())
			if err == nil {
				t.Fatal("Sync succeeded")
			}
			if tc.is != nil && !tc.is(err) {
				t.Errorf("the cause is lost: %v", err)
			}
			for _, want := range []string{"https://vault.example.com/", tc.want} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error lacks %q: %v", want, err)
				}
			}
			checkHoldsNone(t, err.Error(), append(tc.hidden, "InvUser", "InvPass")...)
		})
	}
}

// signallingTransport signals after each RoundTrip, when the client has the
// headers of the answer.
type signallingTransport struct {
	http.RoundTripper
	done chan<- struct{}
}

func (s signallingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := s.RoundTripper.RoundTrip(req)
	s.done <- struct{}{}
	return resp, err
}

// A connection that breaks after the headers of an answer fails while the body
// is read, not in the request itself.
func TestBrokenAnswerDoesNotNameTheProxy(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		signedIn   bool
	}{
		{name: "sign-in", want: "vault: sign-in response: "},
		{name: "GET", want: "vault: GET /api/accounts/revision-date: decode: ", signedIn: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := listen(t)
			haveHeaders := make(chan struct{}, 1)
			go func() {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n1")
				// Without this wait the reset can be the error of the request.
				<-haveHeaders
				_ = conn.(*net.TCPConn).SetLinger(0)
			}()

			transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: l.Addr().String()})}
			c, err := New(Config{
				BaseURL:     "http://vault.example.com",
				Credentials: Credentials{ClientID: "user.abc", ClientSecret: "secret", MasterPassword: []byte("password")},
				HTTPClient:  &http.Client{Transport: signallingTransport{transport, haveHeaders}, Timeout: 10 * time.Second},
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.signedIn {
				c.accessToken, c.tokenExpiry = "token", time.Now().Add(time.Hour)
			}
			_, err = c.RevisionDate(context.Background())
			if err == nil {
				t.Fatal("RevisionDate succeeded")
			}
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Errorf("the cause is lost: %v", err)
			}
			if !strings.HasPrefix(err.Error(), tc.want) || !strings.Contains(err.Error(), "connection reset") {
				t.Errorf("the error lacks %q or the cause: %v", tc.want, err)
			}
			host, port, _ := net.SplitHostPort(l.Addr().String())
			checkHoldsNone(t, err.Error(), host, port)
		})
	}
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

// The login in the URL is sent with the sign-in; the other requests carry the
// access token in its place.
func TestSignInCarriesTheLogin(t *testing.T) {
	for _, tc := range []struct{ name, login, user, password string }{
		{"user and password", "InvUser%2F1:InvPass%2f2%203", "InvUser/1", "InvPass/2 3"},
		{"user only", "InvUser%2F1", "InvUser/1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeServer(t)
			if _, err := clientWithLogin(t, f, tc.login).Sync(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.requests) != 2 {
				t.Fatalf("%d requests, want a sign-in and a download", len(f.requests))
			}
			signIn := http.Request{Header: f.requests[0].header}
			if user, password, ok := signIn.BasicAuth(); !ok || user != tc.user || password != tc.password {
				t.Errorf("the sign-in carries %q, %q, %v", user, password, ok)
			}
			if got := f.requests[1].header.Get("Authorization"); got != "Bearer "+f.validToken {
				t.Errorf("the download carries %q", got)
			}
		})
	}
}

func TestDeviceIdentifierIsStableUUID(t *testing.T) {
	a, b := deviceIdentifier(fakeClientID), deviceIdentifier(fakeClientID)
	if a != b {
		t.Fatalf("not stable: %s vs %s", a, b)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(a) {
		t.Errorf("not a version 4 UUID: %s", a)
	}
	if a == deviceIdentifier("user.other") {
		t.Error("different accounts share a device id")
	}
}

func TestSyncDecrypts(t *testing.T) {
	for _, mode := range []string{"current token response", "legacy token response", "argon2id"} {
		t.Run(mode, func(t *testing.T) {
			f := newFakeServer(t)
			switch mode {
			case "legacy token response":
				f.legacyToken = true
			case "argon2id":
				f.kdf = bwcrypto.KDFConfig{Type: bwcrypto.KDFArgon2id, Iterations: 1, MemoryMiB: 16, Parallelism: 1}
			}
			orgKey := f.orgKeys[fakeOrgID]

			// An organization item with its own item key and custom fields.
			itemKey, _ := bwcrypto.GenerateSymmetricKey()
			withItemKey := map[string]any{
				"id": "11111111-0000-4000-8000-000000000001", "type": 1, "organizationId": fakeOrgID,
				"collectionIds": []string{fakeCollA},
				"key":           f.enc(orgKey, string(itemKey.Bytes())),
				"name":          f.enc(itemKey, "db"),
				"notes":         f.enc(itemKey, "multi\nline"),
				"login": map[string]any{
					"username": f.enc(itemKey, "app"), "password": f.enc(itemKey, "pw"), "totp": f.enc(itemKey, "TOTP"),
					"uris": []map[string]any{{"uri": f.enc(itemKey, "https://a")}, {"uri": f.enc(itemKey, "https://b")}},
				},
				"fields": []map[string]any{
					{"type": 0, "name": f.enc(itemKey, "port"), "value": f.enc(itemKey, "5432")},
					{"type": 1, "name": f.enc(itemKey, "password"), "value": f.enc(itemKey, "custom")},
					{"type": 0, "name": f.enc(itemKey, "port"), "value": f.enc(itemKey, "second port is ignored")},
					{"type": 0, "name": f.enc(itemKey, "empty"), "value": nil},
					{"type": 3, "name": f.enc(itemKey, "linked"), "value": nil, "linkedId": 100},
					{"type": 0, "name": nil, "value": f.enc(itemKey, "nameless")},
				},
			}
			personalNote := map[string]any{
				"id": "22222222-0000-4000-8000-000000000002", "type": 2, "organizationId": nil,
				"name": f.enc(f.userKey, "note"), "notes": f.enc(f.userKey, "body"), "secureNote": map[string]any{"type": 0},
			}
			card := map[string]any{
				"id": "33333333-0000-4000-8000-000000000003", "type": 3, "organizationId": nil,
				"name": f.enc(f.userKey, "card"),
				"card": map[string]any{
					"cardholderName": f.enc(f.userKey, "A B"), "number": f.enc(f.userKey, "4111"),
					"code": f.enc(f.userKey, "123"), "expMonth": f.enc(f.userKey, "12"), "brand": nil,
				},
			}
			sshKey := map[string]any{
				"id": "44444444-0000-4000-8000-000000000004", "type": 5, "organizationId": nil,
				"name": f.enc(f.userKey, "ssh"),
				"sshKey": map[string]any{
					"privateKey": f.enc(f.userKey, "PRIV"), "publicKey": f.enc(f.userKey, "PUB"), "keyFingerprint": f.enc(f.userKey, "FP"),
				},
			}
			identity := map[string]any{
				"id": "66666666-0000-4000-8000-000000000006", "type": 4, "organizationId": nil,
				"name": f.enc(f.userKey, "identity"),
				"identity": map[string]any{
					"firstName": f.enc(f.userKey, "Ada"), "email": f.enc(f.userKey, "ada@example.com"),
					"ssn": f.enc(f.userKey, "000-00-0000"), "phone": nil,
				},
			}
			trashed := f.login("55555555-0000-4000-8000-000000000005", "trashed", "u", "p", "", nil)
			trashed["deletedDate"] = "2026-01-01T00:00:00Z"
			f.ciphers = []map[string]any{withItemKey, personalNote, card, sshKey, identity, trashed}

			snap, err := f.client(f.password).Sync(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if snap.Undecryptable != 0 || len(snap.LockedOrganizations) != 0 {
				t.Fatalf("undecryptable=%d locked=%v", snap.Undecryptable, snap.LockedOrganizations)
			}
			got := map[string]map[string]string{}
			for _, it := range snap.Items {
				got[it.Name] = it.Values()
			}
			want := map[string]map[string]string{
				"db": {
					"name": "db", "notes": "multi\nline", "username": "app", "password": "pw", "totp": "TOTP",
					"uri": "https://a", "port": "5432", "empty": "",
				},
				"note": {"name": "note", "notes": "body"},
				"card": {"name": "card", "cardholderName": "A B", "number": "4111", "code": "123", "expMonth": "12"},
				"ssh":  {"name": "ssh", "privateKey": "PRIV", "publicKey": "PUB", "fingerprint": "FP"},
				// "phone" has no value, so it does not exist.
				"identity": {"name": "identity", "firstName": "Ada", "email": "ada@example.com", "ssn": "000-00-0000"},
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("\n got %v\nwant %v", got, want)
			}

			db, ok := snap.ByID("11111111-0000-4000-8000-000000000001")
			if !ok {
				t.Fatal("db not found by id")
			}
			if db.OrganizationID != fakeOrgID || !reflect.DeepEqual(db.CollectionIDs, []string{fakeCollA}) || db.Type != TypeLogin {
				t.Errorf("db metadata: %+v", db)
			}
			if v, ok := db.Property("fields.password"); !ok || v != "custom" {
				t.Errorf("fields.password = %q, %v", v, ok)
			}
			if v, ok := db.Property("password"); !ok || v != "pw" {
				t.Errorf("password = %q, %v", v, ok)
			}
			if _, ok := db.Property("linked"); ok {
				t.Error("linked field must not be served")
			}
			if _, ok := db.Property("nope"); ok {
				t.Error("unknown property found")
			}
			if names := db.PropertyNames(); !reflect.DeepEqual(names, []string{"empty", "name", "notes", "password", "port", "totp", "uri", "username"}) {
				t.Errorf("property names = %v", names)
			}
			if _, ok := snap.ByID("11111111-0000-4000-8000-000000000001"); !ok {
				t.Error("ByID")
			}
			if _, ok := snap.ByID(strings.ToUpper("11111111-0000-4000-8000-000000000001")); !ok {
				t.Error("ByID must ignore case")
			}
			if _, ok := snap.ByID("55555555-0000-4000-8000-000000000005"); ok {
				t.Error("trashed item served")
			}
		})
	}
}

func TestSyncSendsClientVersionAndStableDevice(t *testing.T) {
	f := newFakeServer(t)
	if _, err := f.client(f.password).Sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.lastHeaders.Get("Bitwarden-Client-Version"); got != DefaultClientVersion {
		t.Errorf("Bitwarden-Client-Version = %q", got)
	}
	if !strings.HasPrefix(f.lastHeaders.Get("User-Agent"), "eso-vaultwarden-provider") {
		t.Errorf("User-Agent = %q", f.lastHeaders.Get("User-Agent"))
	}
}

func TestHidePasswordsIsHonoured(t *testing.T) {
	f := newFakeServer(t)
	hidden := f.login("11111111-0000-4000-8000-000000000001", "hidden", "user", "secret", fakeOrgID, []string{fakeCollA})
	hidden["viewPassword"] = false
	hidden["login"].(map[string]any)["totp"] = f.enc(f.orgKeys[fakeOrgID], "seed")
	f.ciphers = []map[string]any{hidden}
	snap, err := f.client(f.password).Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.Items[0].Values(); !reflect.DeepEqual(got, map[string]string{"name": "hidden", "username": "user"}) {
		t.Errorf("got %v", got)
	}
}

// A hidden custom field is a password in all but name, so "hide passwords"
// withholds it too. Text and boolean fields stay.
func TestHidePasswordsWithholdsHiddenCustomFields(t *testing.T) {
	f := newFakeServer(t)
	key := f.orgKeys[fakeOrgID]
	fields := []map[string]any{
		{"type": 0, "name": f.enc(key, "port"), "value": f.enc(key, "5432")},
		{"type": 1, "name": f.enc(key, "api-key"), "value": f.enc(key, "hidden value")},
		{"type": 2, "name": f.enc(key, "enabled"), "value": f.enc(key, "true")},
	}
	masked := f.login("11111111-0000-4000-8000-000000000001", "masked", "user", "secret", fakeOrgID, []string{fakeCollA})
	masked["viewPassword"] = false
	masked["fields"] = fields
	open := f.login("11111111-0000-4000-8000-000000000002", "open", "user", "secret", fakeOrgID, []string{fakeCollA})
	open["fields"] = fields
	f.ciphers = []map[string]any{masked, open}

	snap, err := f.client(f.password).Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]string{
		"masked": {"name": "masked", "username": "user", "port": "5432", "enabled": "true"},
		"open":   {"name": "open", "username": "user", "password": "secret", "port": "5432", "api-key": "hidden value", "enabled": "true"},
	}
	for _, it := range snap.Items {
		if got := it.Values(); !reflect.DeepEqual(got, want[it.Name]) {
			t.Errorf("%s: got %v, want %v", it.Name, got, want[it.Name])
		}
	}
}

func TestHidePasswordsWithholdsKeysAndCardNumbers(t *testing.T) {
	f := newFakeServer(t)
	key := f.orgKeys[fakeOrgID]
	f.ciphers = []map[string]any{
		{
			"id": "11111111-0000-4000-8000-000000000001", "type": 5, "organizationId": fakeOrgID, "collectionIds": []string{fakeCollA},
			"viewPassword": false, "name": f.enc(key, "ssh"),
			"sshKey": map[string]any{
				"privateKey": f.enc(key, "PRIV"), "publicKey": f.enc(key, "PUB"), "keyFingerprint": f.enc(key, "FP"),
			},
		},
		{
			"id": "11111111-0000-4000-8000-000000000002", "type": 3, "organizationId": fakeOrgID, "collectionIds": []string{fakeCollA},
			"viewPassword": false, "name": f.enc(key, "card"),
			"card": map[string]any{
				"cardholderName": f.enc(key, "A B"), "number": f.enc(key, "4111"), "code": f.enc(key, "123"), "expMonth": f.enc(key, "12"),
			},
		},
	}
	snap, err := f.client(f.password).Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]string{}
	for _, it := range snap.Items {
		got[it.Name] = it.Values()
		for _, withheld := range []string{"privateKey", "number", "code"} {
			if _, ok := it.Property(withheld); ok {
				t.Errorf("%s: %s is served", it.Name, withheld)
			}
		}
	}
	want := map[string]map[string]string{
		"ssh":  {"name": "ssh", "publicKey": "PUB", "fingerprint": "FP"},
		"card": {"name": "card", "cardholderName": "A B", "expMonth": "12"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// A 200 answer that is not a vault must be an error. Read as "a vault without
// items", it would turn every lookup into "no such item".
func TestSyncRejectsAnAnswerThatIsNotAVault(t *testing.T) {
	f := newFakeServer(t)
	f.omitCiphers = true
	if _, err := f.client(f.password).Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "not a vault") {
		t.Errorf("err = %v", err)
	}

	// An empty vault is fine.
	f.omitCiphers = false
	snap, err := f.client(f.password).Sync(context.Background())
	if err != nil || len(snap.Items) != 0 {
		t.Errorf("empty vault: %v, %v", snap, err)
	}
}

// The Argon2id memory setting arrives from the server. Above the configured
// cap it must end in a clear error before any memory is allocated.
func TestKDFMemoryIsCapped(t *testing.T) {
	f := newFakeServer(t)
	f.kdf = bwcrypto.KDFConfig{Type: bwcrypto.KDFArgon2id, Iterations: 1, MemoryMiB: 32, Parallelism: 1}
	newClient := func(capMiB int) *Client {
		c, err := New(Config{
			BaseURL:         f.srv.URL,
			Credentials:     Credentials{ClientID: fakeClientID, ClientSecret: fakeSecret, MasterPassword: []byte(f.password)},
			MaxKDFMemoryMiB: capMiB,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	_, err := newClient(16).Sync(context.Background())
	if !errors.Is(err, ErrUnlock) || !strings.Contains(err.Error(), "32 MiB") || !strings.Contains(err.Error(), "--max-kdf-memory") {
		t.Errorf("above the cap: err = %v", err)
	}
	if _, err := newClient(32).Sync(context.Background()); err != nil {
		t.Errorf("at the cap: %v", err)
	}
	// The default cap is 256 MiB.
	if c := newClient(0); c.cfg.MaxKDFMemoryMiB != 256 || c.cfg.MaxResponseBytes != 64<<20 {
		t.Errorf("defaults: %d MiB KDF memory, %d bytes", c.cfg.MaxKDFMemoryMiB, c.cfg.MaxResponseBytes)
	}
}

func TestUndecryptableItemsAreSkippedNotFatal(t *testing.T) {
	f := newFakeServer(t)
	orgKey := f.orgKeys[fakeOrgID]
	otherKey, _ := bwcrypto.GenerateSymmetricKey()

	good := f.login("00000000-0000-4000-8000-000000000001", "good", "u", "p", "", nil)
	wrongKey := f.login("00000000-0000-4000-8000-000000000002", "x", "u", "p", "", nil)
	wrongKey["name"] = f.enc(otherKey, "encrypted with a key we do not have")
	v2 := f.login("00000000-0000-4000-8000-000000000003", "x", "u", "p", "", nil)
	v2["name"] = "7." + b64([]byte("cose"))
	badItemKey := f.login("00000000-0000-4000-8000-000000000004", "x", "u", "p", fakeOrgID, []string{fakeCollA})
	badItemKey["key"] = f.enc(orgKey, "too short to be a key")
	noName := f.login("00000000-0000-4000-8000-000000000005", "x", "u", "p", "", nil)
	noName["name"] = nil
	unknownOrg := f.login("00000000-0000-4000-8000-000000000006", "x", "u", "p", fakeOrgID, nil)
	unknownOrg["organizationId"] = "99999999-0000-4000-8000-000000000000"
	badField := f.login("00000000-0000-4000-8000-000000000007", "x", "u", "p", "", nil)
	badField["fields"] = []map[string]any{{"type": 0, "name": f.enc(f.userKey, "f"), "value": "2.garbage"}}
	badPassword := f.login("00000000-0000-4000-8000-000000000008", "x", "u", "p", "", nil)
	badPassword["login"].(map[string]any)["password"] = f.enc(otherKey, "p")
	f.ciphers = []map[string]any{good, wrongKey, v2, badItemKey, noName, unknownOrg, badField, badPassword}

	snap, err := f.client(f.password).Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Items) != 1 || snap.Items[0].Name != "good" {
		t.Errorf("items = %v", snap.Items)
	}
	if snap.Undecryptable != 7 || len(snap.UndecryptableIDs) != 7 {
		t.Errorf("undecryptable = %d %v", snap.Undecryptable, snap.UndecryptableIDs)
	}
	// What is known about a skipped item is kept, so the server can tell
	// which callers it concerns.
	if len(snap.Skipped) != 7 {
		t.Fatalf("skipped = %v", snap.Skipped)
	}
	byID := map[string]SkippedItem{}
	for _, sk := range snap.Skipped {
		byID[sk.ID] = sk
	}
	if got := byID["00000000-0000-4000-8000-000000000004"]; got.OrganizationID != fakeOrgID || !reflect.DeepEqual(got.CollectionIDs, []string{fakeCollA}) {
		t.Errorf("organization item recorded as %+v", got)
	}
	if got := byID["00000000-0000-4000-8000-000000000002"]; got.OrganizationID != "" || len(got.CollectionIDs) != 0 {
		t.Errorf("personal item recorded as %+v", got)
	}
}

func TestLockedOrganization(t *testing.T) {
	f := newFakeServer(t)
	const pending = "77777777-0000-4000-8000-000000000000"
	const garbage = "88888888-0000-4000-8000-000000000000"
	f.orgs = append(f.orgs,
		map[string]any{"id": pending, "name": "Pending", "key": nil},
		map[string]any{"id": garbage, "name": "Garbage", "key": "4." + b64([]byte("not rsa"))},
	)
	item := f.login("00000000-0000-4000-8000-000000000001", "x", "u", "p", fakeOrgID, nil)
	item["organizationId"] = pending
	f.ciphers = []map[string]any{item, f.login("00000000-0000-4000-8000-000000000002", "ok", "u", "p", fakeOrgID, []string{fakeCollB})}

	snap, err := f.client(f.password).Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snap.LockedOrganizations, []string{pending, garbage}) {
		t.Errorf("locked = %v", snap.LockedOrganizations)
	}
	if len(snap.Items) != 1 || snap.Undecryptable != 1 {
		t.Errorf("items=%d undecryptable=%d", len(snap.Items), snap.Undecryptable)
	}
}

func TestWrongMasterPassword(t *testing.T) {
	f := newFakeServer(t)
	_, err := f.client("wrong").Sync(context.Background())
	if !errors.Is(err, ErrUnlock) || !strings.Contains(err.Error(), "wrong master password") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), f.password) {
		t.Errorf("error leaks a password: %v", err)
	}
}

func TestUnsupportedAccountEncryption(t *testing.T) {
	f := newFakeServer(t)
	f.protectedUserKey = "7." + b64([]byte("cose-encrypted user key"))
	_, err := f.client(f.password).Sync(context.Background())
	if !errors.Is(err, ErrUnlock) || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("err = %v", err)
	}
}

func TestBadAPIKey(t *testing.T) {
	f := newFakeServer(t)
	f.clientSecret = "rotated"
	_, err := f.client(f.password).Sync(context.Background())
	if !errors.Is(err, ErrAuth) || !strings.Contains(err.Error(), "Incorrect client_secret") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), fakeSecret) {
		t.Errorf("error leaks the API key: %v", err)
	}
}

func TestSignInServerErrorIsNotAnAuthError(t *testing.T) {
	f := newFakeServer(t)
	f.tokenStatus = http.StatusTooManyRequests
	_, err := f.client(f.password).Sync(context.Background())
	if err == nil || errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v; a 429 must be retryable, not an auth failure", err)
	}
}

func TestTokenIsReusedAndRenewed(t *testing.T) {
	f := newFakeServer(t)
	c := f.client(f.password)
	ctx := context.Background()
	for range 3 {
		if _, err := c.RevisionDate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if f.tokens != 1 {
		t.Fatalf("signed in %d times, want 1", f.tokens)
	}

	// The server revokes the token: one 401, one new sign-in, then success.
	f.mu.Lock()
	f.validToken = "token-2"
	f.mu.Unlock()
	if _, err := c.RevisionDate(ctx); err != nil {
		t.Fatal(err)
	}
	if f.tokens != 2 {
		t.Fatalf("signed in %d times after a 401, want 2", f.tokens)
	}

	// The token expires locally: a new sign-in happens before the request.
	c.mu.Lock()
	c.tokenExpiry = time.Now().Add(-time.Second)
	c.mu.Unlock()
	before := f.revisions
	if _, err := c.RevisionDate(ctx); err != nil {
		t.Fatal(err)
	}
	if f.tokens != 3 || f.revisions != before+1 {
		t.Fatalf("tokens=%d revisions=%d", f.tokens, f.revisions-before)
	}
}

func TestPersistent401IsAnError(t *testing.T) {
	f := newFakeServer(t)
	f.rejectAll = true
	_, err := f.client(f.password).RevisionDate(context.Background())
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
	if f.tokens != 2 {
		t.Errorf("signed in %d times, want exactly 2 (one retry)", f.tokens)
	}
}

func TestRevisionDate(t *testing.T) {
	f := newFakeServer(t)
	f.revision = 1797030192819
	rev, err := f.client(f.password).RevisionDate(context.Background())
	if err != nil || rev != 1797030192819 {
		t.Fatalf("rev=%d err=%v", rev, err)
	}
}

func TestKeysAreCachedUntilRotated(t *testing.T) {
	f := newFakeServer(t)
	f.ciphers = []map[string]any{f.login("00000000-0000-4000-8000-000000000001", "a", "u", "p", "", nil)}
	c := f.client(f.password)
	ctx := context.Background()
	if _, err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	// protectedKeys re-encrypts with a fresh IV on every call, so the cached
	// protected forms never match and every sync re-derives. Pin them to
	// exercise the cache.
	c.mu.Lock()
	cached := c.keys
	c.mu.Unlock()
	if cached == nil {
		t.Fatal("no cached keys")
	}
	f.mu.Lock()
	f.protectedUserKey = cached.protectedUserKey
	f.mu.Unlock()
	// The private key is still re-encrypted, so this is a "rotation".
	if _, err := c.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	rederived := c.keys != cached
	c.mu.Unlock()
	if !rederived {
		t.Error("changed protected keys did not trigger a new unlock")
	}
}

func TestResponseSizeLimit(t *testing.T) {
	f := newFakeServer(t)
	f.ciphers = []map[string]any{f.login("00000000-0000-4000-8000-000000000001", strings.Repeat("n", 4096), "u", "p", "", nil)}
	c, err := New(Config{
		BaseURL:          f.srv.URL,
		Credentials:      Credentials{ClientID: fakeClientID, ClientSecret: fakeSecret, MasterPassword: []byte(f.password)},
		MaxResponseBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sync(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than 1024 bytes") {
		t.Fatalf("err = %v", err)
	}
}

func TestServerDown(t *testing.T) {
	f := newFakeServer(t)
	c := f.client(f.password)
	f.srv.Close()
	if _, err := c.Sync(context.Background()); err == nil || errors.Is(err, ErrAuth) || errors.Is(err, ErrUnlock) {
		t.Fatalf("err = %v", err)
	}
}

func TestAccountWithoutKeys(t *testing.T) {
	c := &Client{}
	if _, err := c.unlock(&syncProfile{}); !errors.Is(err, ErrUnlock) {
		t.Fatalf("err = %v", err)
	}
}

func TestServerMessage(t *testing.T) {
	cases := map[string]string{
		`{"error":"invalid_client","error_description":"","errorModel":{"message":"Incorrect client_secret"}}`: "Incorrect client_secret",
		`{"error":"invalid_grant","error_description":"desc"}`:                                                 "desc",
		`{"message":"m"}`:           "m",
		`{"error":"invalid_grant"}`: "invalid_grant",
		`not json`:                  "no details",
		`{}`:                        "no details",
		`{"message":"` + strings.Repeat("x", 500) + `"}`: strings.Repeat("x", 200),
	}
	for in, want := range cases {
		if got := serverMessage([]byte(in)); got != want {
			t.Errorf("serverMessage(%.40q) = %.40q, want %.40q", in, got, want)
		}
	}
}
