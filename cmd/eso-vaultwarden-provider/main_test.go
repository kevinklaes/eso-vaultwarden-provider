package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/metrics"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/policy"
)

// runAsProvider is set in the environment when the test binary is started to
// be the provider itself.
const runAsProvider = "ESO_VAULTWARDEN_PROVIDER_TEST_RUN_MAIN"

func TestMain(m *testing.M) {
	if os.Getenv(runAsProvider) != "" {
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestHashToken(t *testing.T) {
	var out, errOut bytes.Buffer
	token := "0123456789abcdef0123456789abcdef"
	if code := hashToken(strings.NewReader(token+"\n"), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if got := strings.TrimSpace(out.String()); got != policy.HashToken(token) {
		t.Errorf("got %q", got)
	}

	out.Reset()
	if code := hashToken(strings.NewReader("short\n"), &out, &errOut); code == 0 || out.Len() != 0 {
		t.Errorf("short token accepted: exit %d, out %q", code, out.String())
	}
	if !strings.Contains(errOut.String(), "openssl rand -hex 32") {
		t.Errorf("no hint in %q", errOut.String())
	}
}

func TestParseFlags(t *testing.T) {
	t.Setenv("VAULTWARDEN_URL", "")
	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"minimal", []string{"--vaultwarden-url", "https://vault.example.com"}, ""},
		{"no url", nil, "--vaultwarden-url is required"},
		{"not a url", []string{"--vaultwarden-url", "vault.example.com"}, "is not a URL"},
		{"http refused", []string{"--vaultwarden-url", "http://vault.internal"}, "plain http"},
		{"http allowed", []string{"--vaultwarden-url", "http://vault.internal", "--allow-http"}, ""},
		{"other scheme", []string{"--vaultwarden-url", "ftp://vault.internal"}, "must start with https://"},
		{"cert without key", []string{"--vaultwarden-url", "https://v.example", "--tls-cert-file", "c"}, "must be set together"},
		{"key without cert", []string{"--vaultwarden-url", "https://v.example", "--tls-key-file", "k"}, "must be set together"},
		{"stray argument", []string{"--vaultwarden-url", "https://v.example", "serve"}, "unexpected argument"},
		{"unknown flag", []string{"--nope"}, "flag provided but not defined"},
		{"kdf memory zero", []string{"--vaultwarden-url", "https://v.example", "--max-kdf-memory", "0"}, "--max-kdf-memory must be at least 1"},
		{"response size zero", []string{"--vaultwarden-url", "https://v.example", "--max-response-size", "0"}, "--max-response-size must be at least 1"},
		{"limits raised", []string{"--vaultwarden-url", "https://v.example", "--max-kdf-memory", "1024", "--max-response-size", "128"}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseFlags(tc.args)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Errorf("unexpected error: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("error %v does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseFlagsDefaultsAndEnv(t *testing.T) {
	t.Setenv("VAULTWARDEN_URL", "https://from-env.example")
	t.Setenv("POLICY_FILE", "/tmp/p.yaml")
	o, err := parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.vaultwardenURL != "https://from-env.example" || o.policyFile != "/tmp/p.yaml" {
		t.Errorf("env not used: %+v", o)
	}
	if o.listenAddr != ":8080" || o.opsListenAddr != ":8081" || o.checkInterval != time.Minute ||
		o.fullSyncInterval != 10*time.Minute || o.maxStale != 15*time.Minute || o.policyReload != 30*time.Second || o.allowHTTP ||
		o.maxKDFMemoryMiB != 256 || o.maxResponseMiB != 64 {
		t.Errorf("defaults: %+v", o)
	}
	// A flag wins over the environment.
	o, err = parseFlags([]string{"--vaultwarden-url", "https://from-flag.example", "--sync-interval", "5s"})
	if err != nil || o.vaultwardenURL != "https://from-flag.example" || o.checkInterval != 5*time.Second {
		t.Errorf("flag did not win: %+v, %v", o, err)
	}
}

func TestIntervals(t *testing.T) {
	for _, tc := range []struct{ flag, value, wantErr string }{
		{"--sync-interval", "0", "--sync-interval must be more than 0"},
		{"--sync-interval", "-1s", "--sync-interval must be more than 0"},
		{"--full-sync-interval", "0", "--full-sync-interval must be more than 0"},
		{"--full-sync-interval", "-1s", "--full-sync-interval must be more than 0"},
		{"--policy-reload-interval", "0", ""},
		{"--policy-reload-interval", "-1s", "--policy-reload-interval must be 0 (no reloading) or more"},
		{"--max-stale", "0", ""},
		{"--max-stale", "-1s", "--max-stale must be 0 (no limit) or more"},
	} {
		t.Run(tc.flag+" "+tc.value, func(t *testing.T) {
			o, err := parseFlags([]string{"--vaultwarden-url", "https://v.example", tc.flag, tc.value})
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Errorf("error %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := map[string]time.Duration{"--policy-reload-interval": o.policyReload, "--max-stale": o.maxStale}[tc.flag]; got != 0 {
				t.Errorf("got %v, want 0", got)
			}
		})
	}
}

func TestForgottenValueIsRefused(t *testing.T) {
	t.Setenv("VAULTWARDEN_URL", "https://v.example")
	check := func(name, flag string, args ...string) {
		t.Run(name, func(t *testing.T) {
			_, err := parseFlags(args)
			if err == nil || !strings.HasPrefix(err.Error(), flag+" has no value") {
				t.Fatalf("error %v, want one that says that %s has no value", err, flag)
			}
			if strings.Contains(err.Error(), "allow-http") {
				t.Errorf("the error repeats the value: %v", err)
			}
		})
	}
	for _, flag := range []string{
		"--vaultwarden-url", "--credentials-dir", "--ca-file", "--policy-file", "--listen-address",
		"--ops-listen-address", "--tls-cert-file", "--tls-key-file", "--log-level", "--log-format",
	} {
		check(flag+" and a flag", flag, flag, "--allow-http")
		check(flag+"= and a flag", flag, flag+"=--allow-http")
	}
	check("given again with a value", "--ca-file", "--ca-file", "--allow-http", "--ca-file", "/x")
}

// Only arguments can swallow the next flag, so a variable is taken as it is.
func TestForgottenValueInTheEnvironment(t *testing.T) {
	t.Setenv("VAULTWARDEN_URL", "https://v.example")
	t.Setenv("POLICY_FILE", "--odd")
	o, err := parseFlags(nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.policyFile != "--odd" {
		t.Errorf("policy file %q, want the value of the variable", o.policyFile)
	}
}

func TestNewLogger(t *testing.T) {
	for _, tc := range []struct {
		level, format string
		ok            bool
	}{
		{"info", "json", true}, {"debug", "text", true}, {"WARN", "json", true},
		{"loud", "json", false}, {"info", "xml", false},
	} {
		if _, err := newLogger(tc.level, tc.format); (err == nil) != tc.ok {
			t.Errorf("newLogger(%q, %q): %v", tc.level, tc.format, err)
		}
	}
}

func TestReadCredentials(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := readCredentials(dir); err == nil {
		t.Fatal("empty directory accepted")
	}
	write("client-id", " user.abc \n")
	if _, err := readCredentials(dir); err == nil || !strings.Contains(err.Error(), "client-secret") {
		t.Fatalf("err = %v", err)
	}
	write("client-secret", "secret\r\n")
	if _, err := readCredentials(dir); err == nil || !strings.Contains(err.Error(), "master-password") {
		t.Fatalf("err = %v", err)
	}
	// Only the line ending is trimmed from the master password: leading and
	// inner spaces are part of it.
	write("master-password", "  pass word \n")
	c, err := readCredentials(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.ClientID != "user.abc" || c.ClientSecret != "secret" || string(c.MasterPassword) != "  pass word " {
		t.Errorf("got %q %q %q", c.ClientID, c.ClientSecret, c.MasterPassword)
	}
}

func TestHTTPClientTrustsOnlyTheGivenCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer srv.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	withCA, err := newHTTPClient(caFile, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := withCA.Get(srv.URL)
	if err != nil {
		t.Fatalf("request with the CA file failed: %v", err)
	}
	resp.Body.Close()

	without, err := newHTTPClient("", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := without.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Error("a certificate from an unknown CA was accepted")
	}
	if without.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify {
		t.Error("certificate verification is disabled")
	}
	if without.Transport.(*http.Transport).TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Error("TLS 1.2 is not the minimum")
	}

	if _, err := newHTTPClient(filepath.Join(t.TempDir(), "missing.pem"), time.Second); err == nil {
		t.Error("missing CA file accepted")
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	_ = os.WriteFile(empty, []byte("not a certificate"), 0o600)
	if _, err := newHTTPClient(empty, time.Second); err == nil || !strings.Contains(err.Error(), "no certificate found") {
		t.Errorf("err = %v", err)
	}
}

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	c, err := newHTTPClient("", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, redirector.URL, nil)
	req.Header.Set("Authorization", "Bearer token")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || leaked.Load() {
		t.Errorf("status %d, token sent to the redirect target: %v", resp.StatusCode, leaked.Load())
	}
}

// reloading is a policy file that reloadPolicy reads every few milliseconds.
type reloading struct {
	t       *testing.T
	file    string
	current atomic.Pointer[policy.Policy]
	reg     *metrics.Registry
}

// startReloading writes doc as the policy file, loads it and reloads it until
// the test ends.
func startReloading(t *testing.T, doc string) *reloading {
	t.Helper()
	r := &reloading{t: t, file: filepath.Join(t.TempDir(), "policy.yaml"), reg: metrics.NewRegistry()}
	r.write(doc)
	pol, err := policy.Load(r.file)
	if err != nil {
		t.Fatal(err)
	}
	r.current.Store(pol)

	failures := r.reg.NewCounter("failures_total", "Failures.")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		reloadPolicy(ctx, r.file, 5*time.Millisecond, &r.current, logger, failures)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return r
}

// write replaces the policy file in one step.
func (r *reloading) write(doc string) {
	r.t.Helper()
	tmp := r.file + ".tmp"
	if err := os.WriteFile(tmp, []byte(doc), 0o600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Rename(tmp, r.file); err != nil {
		r.t.Fatal(err)
	}
}

func (r *reloading) waitFor(what string, cond func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			r.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// failed reports whether a failed reload was counted.
func (r *reloading) failed() bool {
	var b strings.Builder
	_, _ = r.reg.WriteTo(&b)
	return !strings.Contains(b.String(), "failures_total 0") && strings.Contains(b.String(), "failures_total ")
}

func TestReloadPolicy(t *testing.T) {
	const (
		tokenOne = "token-one-0123456789abcdef0123456789abcdef"
		tokenTwo = "token-two-0123456789abcdef0123456789abcdef"
	)
	doc := func(token string) string {
		return "stores:\n  - {name: s, tokenHash: \"" + policy.HashToken(token) + "\", grants: [{personal: true}]}\n"
	}
	r := startReloading(t, doc(tokenOne))
	accepts := func(token string) bool {
		_, ok := r.current.Load().Authenticate(token)
		return ok
	}

	r.write(doc(tokenTwo))
	r.waitFor("the new policy", func() bool { return accepts(tokenTwo) && !accepts(tokenOne) })

	// A broken file keeps the previous policy in force.
	r.write("stores: [")
	r.waitFor("a counted failure", r.failed)
	if !accepts(tokenTwo) {
		t.Error("a broken policy file replaced the working policy")
	}

	r.write(doc(tokenOne))
	r.waitFor("recovery", func() bool { return accepts(tokenOne) })
}

// Commenting out the only namespace of a grant must not open it to all others.
func TestReloadKeepsTheLimitToNamespaces(t *testing.T) {
	const token = "token-one-0123456789abcdef0123456789abcdef"
	doc := func(entry string) string {
		return "stores:\n  - name: s\n    tokenHash: \"" + policy.HashToken(token) + "\"\n" +
			"    grants:\n      - personal: true\n        namespaces:\n          - " + entry + "\n"
	}
	r := startReloading(t, doc("prod"))
	r.write(doc("# prod"))
	r.waitFor("a counted failure", r.failed)

	s, ok := r.current.Load().Authenticate(token)
	if !ok {
		t.Fatal("the token is no longer accepted")
	}
	if !s.Scope("dev").Empty() {
		t.Error("the grant applies to another namespace")
	}
	if s.Scope("prod").Empty() {
		t.Error("the grant no longer applies to its own namespace")
	}
}

// nobodyListens is an address that refuses connections. Its port is reserved and
// never handed out for port 0, so no other listener gets it by chance.
const nobodyListens = "127.0.0.1:1023"

// serveArgs writes credentials and a policy for token and returns the flags
// that point run at them. Nothing listens at the Vaultwarden address.
func serveArgs(t *testing.T, token string) (dir string, args []string) {
	t.Helper()
	for _, name := range []string{"VAULTWARDEN_CA_FILE", "LOG_LEVEL", "LOG_FORMAT"} {
		t.Setenv(name, "")
	}
	logger := slog.Default()
	t.Cleanup(func() { slog.SetDefault(logger) }) // run replaces it
	dir = t.TempDir()
	for name, content := range map[string]string{
		"client-id": "user.abc", "client-secret": "secret", "master-password": "password",
		"policy.yaml": "stores:\n  - {name: s, tokenHash: \"" + policy.HashToken(token) + "\", grants: [{personal: true}]}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, []string{
		"--vaultwarden-url", "http://" + nobodyListens, "--allow-http",
		"--credentials-dir", dir, "--policy-file", filepath.Join(dir, "policy.yaml"),
	}
}

// writeCertificate writes a self-signed certificate for 127.0.0.1 and returns
// a client that trusts it.
func writeCertificate(t *testing.T, certFile, keyFile string) *http.Client {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for file, content := range map[string][]byte{
		certFile: certPEM, keyFile: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true},
	}
}

// The whole program, started while Vaultwarden is down: it is alive but not
// ready, says so instead of "no such item", and ends cleanly on SIGTERM.
func TestRunWithVaultwardenDown(t *testing.T) {
	const token = "run-test-token-0123456789abcdef0123456789"
	dir, args := serveArgs(t, token)
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	client := writeCertificate(t, certFile, keyFile)
	args = append(args, "--tls-cert-file", certFile, "--tls-key-file", keyFile)

	get := func(rawURL string) (int, string, error) {
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), err
	}

	p, api, ops := startListening(t, nil, args...)
	if code, body, err := get("http://" + ops + "/healthz"); err != nil || code != 200 || body != "ok\n" {
		t.Errorf("/healthz before the first sync: %d %q %v", code, body, err)
	}
	if code, body, err := get("http://" + ops + "/readyz"); err != nil || code != 503 || !strings.Contains(body, "not been synced") {
		t.Errorf("/readyz: %d %q %v", code, body, err)
	}
	code, body, err := get("http://" + ops + "/metrics")
	if err != nil || code != 200 {
		t.Errorf("/metrics: %d %v", code, err)
	}
	for _, name := range []string{
		"requests_total counter", "syncs_total counter", "items gauge", "undecryptable_items gauge",
		"last_sync_timestamp_seconds gauge", "policy_reload_errors_total counter",
	} {
		if !strings.Contains(body, "# TYPE eso_vaultwarden_provider_"+name+"\n") {
			t.Errorf("/metrics lacks %s:\n%s", name, body)
		}
	}

	const path = "/v1/secret?key=payments-db&property=password"
	if code, body, err := get("https://" + api + path); err != nil || code != 503 || !strings.Contains(body, "not been synced") {
		t.Errorf("secret API over TLS: %d %q %v", code, body, err)
	}
	if code, body, err := get("http://" + api + path); err == nil && (code != 400 || strings.Contains(body, "synced")) {
		t.Errorf("plain HTTP on the TLS port: %d %q", code, body)
	}

	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(t); code != 0 {
		t.Errorf("exit code %d after SIGTERM:\n%s", code, p.output())
	}
}

func TestRunRefusesToStart(t *testing.T) {
	const token = "run-test-token-0123456789abcdef0123456789"
	for _, tc := range []struct {
		name    string
		prepare func(dir string) (extraArgs []string, err error)
		wantErr string
	}{
		{"missing credentials", func(dir string) ([]string, error) {
			return nil, os.Remove(filepath.Join(dir, "client-secret"))
		}, "client-secret"},
		{"organization API key", func(dir string) ([]string, error) {
			return nil, os.WriteFile(filepath.Join(dir, "client-id"), []byte("organization.abc"), 0o600)
		}, "personal API key"},
		{"invalid policy", func(dir string) ([]string, error) {
			return nil, os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte("stores: []\n"), 0o600)
		}, "no stores defined"},
		{"CA file without a certificate", func(dir string) ([]string, error) {
			file := filepath.Join(dir, "ca.pem")
			return []string{"--ca-file", file}, os.WriteFile(file, []byte("not a certificate"), 0o600)
		}, "--ca-file"},
		{"bad log level", func(string) ([]string, error) {
			return []string{"--log-level", "loud"}, nil
		}, "--log-level"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, args := serveArgs(t, token)
			extra, err := tc.prepare(dir)
			if err != nil {
				t.Fatal(err)
			}
			// Addresses that cannot be listened on: should run get past the
			// mistake, it still ends, with another error.
			args = append(args, "--listen-address", "127.0.0.1:-1", "--ops-listen-address", "127.0.0.1:-1")
			if err := run(append(args, extra...)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("run = %v, want an error that mentions %q", err, tc.wantErr)
			}
		})
	}
}

// providerProcess is the provider as its own process, with everything it
// writes to standard output and standard error.
type providerProcess struct {
	cmd  *exec.Cmd
	done chan struct{} // closed when the process has ended

	mu  sync.Mutex
	out bytes.Buffer
}

func (p *providerProcess) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.Write(b)
}

func (p *providerProcess) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

// wait returns the exit code.
func (p *providerProcess) wait(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
		return p.cmd.ProcessState.ExitCode()
	case <-time.After(20 * time.Second):
		t.Fatalf("the provider does not end:\n%s", p.output())
		return 0
	}
}

// waitForOutput waits until the provider has written want.
func (p *providerProcess) waitForOutput(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(p.output(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("not written: %s\n%s", want, p.output())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// startProvider starts the provider with env added to the environment.
// Settings from the environment of the tests themselves do not reach it.
func startProvider(t *testing.T, env []string, args ...string) *providerProcess {
	t.Helper()
	p := &providerProcess{cmd: exec.Command(os.Args[0], args...), done: make(chan struct{})}
	p.cmd.Env = append(os.Environ(), runAsProvider+"=1",
		"VAULTWARDEN_URL=", "CREDENTIALS_DIR=", "VAULTWARDEN_CA_FILE=", "POLICY_FILE=", "LOG_LEVEL=", "LOG_FORMAT=")
	p.cmd.Env = append(p.cmd.Env, env...)
	p.cmd.Stdout, p.cmd.Stderr = p, p
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = p.cmd.Wait()
		close(p.done)
	}()
	t.Cleanup(func() {
		_ = p.cmd.Process.Kill()
		<-p.done
	})
	return p
}

// startListening starts the provider on ports that the system picks, reads them
// from its "started" line and checks that it answers.
func startListening(t *testing.T, env []string, args ...string) (p *providerProcess, api, ops string) {
	t.Helper()
	p = startProvider(t, env, append(args[:len(args):len(args)], "--listen-address", "127.0.0.1:0", "--ops-listen-address", "127.0.0.1:0")...)
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case <-p.done:
			t.Fatalf("the provider ended early:\n%s", p.output())
		default:
		}
		var ok bool
		if api, ops, ok = startedAddrs(p.output()); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the provider does not say that it started:\n%s", p.output())
		}
		time.Sleep(5 * time.Millisecond)
	}
	// A connection kept open here could delay the provider's shutdown by seconds.
	client := http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Get("http://" + ops + "/healthz")
	if err != nil {
		t.Fatalf("the operations port does not answer: %v\n%s", err, p.output())
	}
	resp.Body.Close()
	return p, api, ops
}

// startedAddrs returns the addresses in the "started" line of a log, once the
// line is complete.
func startedAddrs(log string) (api, ops string, ok bool) {
	for line := range strings.Lines(log) {
		var entry struct{ Msg, API, Ops string }
		if strings.HasSuffix(line, "\n") && json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == "started" {
			return entry.API, entry.Ops, true
		}
	}
	return "", "", false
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

// An invented login. The first two are the parts of it that look the same in
// every encoding, so a piece of the login is found too.
var inventedLogin = []string{"InvUser", "InvPass", "InvUser/1", "InvPass/2 3"}

func TestRunningProviderHoldsNoLogin(t *testing.T) {
	const token = "run-test-token-0123456789abcdef0123456789"
	const both, userOnly = "InvUser%2F1:InvPass%2f2%203", "InvUser%2F1"
	for _, tc := range []struct {
		name, login string
		inEnv       bool
	}{
		{"flag, user and password", both, false},
		{"flag, user only", userOnly, false},
		{"variable, user and password", both, true},
		{"variable, user only", userOnly, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, args := serveArgs(t, token)
			host := strings.TrimPrefix(args[1], "http://")
			args = append(args[2:], "--log-level", "debug")
			loginURL := "http://" + tc.login + "@" + host
			var env []string
			if tc.inEnv {
				env = []string{"VAULTWARDEN_URL=" + loginURL}
			} else {
				args = append(args, "--vaultwarden-url", loginURL)
			}
			p, api, ops := startListening(t, env, args...)
			p.waitForOutput(t, "initial sync failed")

			var answers strings.Builder
			for _, rawURL := range []string{
				"http://" + ops + "/readyz", "http://" + ops + "/metrics",
				"http://" + api + "/v1/secret?key=payments-db&property=password",
			} {
				req, err := http.NewRequest(http.MethodGet, rawURL, nil)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+token)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || len(body) == 0 {
					t.Errorf("%s: %d %q %v", rawURL, resp.StatusCode, body, err)
				}
				answers.Write(body)
			}
			if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if code := p.wait(t); code != 0 {
				t.Errorf("exit code %d after SIGTERM", code)
			}

			output := p.output()
			for _, want := range []string{`"msg":"started"`, `"vaultwarden":"http://` + host + `"`, "connection refused"} {
				if !strings.Contains(output, want) {
					t.Errorf("the log lacks %s:\n%s", want, output)
				}
			}
			checkHoldsNone(t, output+answers.String(), inventedLogin...)
		})
	}
}

func TestRefusedURLIsNotRepeated(t *testing.T) {
	const encode = "percent-encode the login"
	for _, tc := range []struct{ name, url, wantErr string }{
		{"no scheme", "InvUser:InvPass@vault.example.com", "is not a URL"},
		{"login as scheme", "InvUser://vault.example.com", "must start with https://"},
		{"bad port", "https://InvUser:InvPass@vault.example.com:InvPass", "is not a URL"},
		{"bad escape", "https://InvUser:InvPass%zz@vault.example.com", "is not a URL"},
		{"line ending", "https://InvUser:InvPass@vault.example.com\n", "is not a URL"},
		{"slash in the password", "https://InvUser:InvPass/1@vault.example.com", encode},
		{"slash after digits", "https://InvUser:12/InvPass@vault.example.com", encode},
		{"question mark after digits", "https://InvUser:12?InvPass@vault.example.com", encode},
		{"number sign after digits", "https://InvUser:12#InvPass@vault.example.com", encode},
		{"slash in a user name", "https://InvUser/InvPass@vault.example.com", encode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for source, p := range map[string]*providerProcess{
				"flag":     startProvider(t, nil, "--vaultwarden-url", tc.url),
				"variable": startProvider(t, []string{"VAULTWARDEN_URL=" + tc.url}),
			} {
				code, output := p.wait(t), p.output()
				if code != 1 || !strings.Contains(output, "error: --vaultwarden-url ") || !strings.Contains(output, tc.wantErr) {
					t.Errorf("%s: exit code %d, want an error that mentions %q:\n%s", source, code, tc.wantErr, output)
				}
				checkHoldsNone(t, output, "InvUser", "InvPass")
			}
		})
	}
}

func TestUsageAndArgumentsHoldNoLogin(t *testing.T) {
	const loginURL = "https://InvUser%2F1:InvPass%2f2%203@vault.example.com"
	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
		usage   bool
	}{
		{"help", []string{"-h"}, "flag: help requested", true},
		{"unknown flag", []string{"--vaultwarden-ulr"}, "flag provided but not defined: -vaultwarden-ulr", true},
		{"flag without its value", []string{"--sync-interval"}, "flag needs an argument: -sync-interval", true},
		{"wrong value", []string{"--sync-interval", "soon"}, `invalid value "soon" for flag -sync-interval: parse error`, true},
		{"wrong boolean", []string{"--allow-http=maybe"}, `invalid boolean value "maybe" for -allow-http: parse error`, true},
		{"stray argument", []string{"--allow-http", loginURL}, "unexpected argument (number 2)", false},
		{"three dashes", []string{"--allow-http", "---vaultwarden-url=" + loginURL}, "argument 2 is not valid", true},
		{"URL in a flag name", []string{"--vaultwarden-url:" + loginURL}, "argument 1 is not valid", true},
		{"URL as a boolean", []string{"--allow-http=" + loginURL}, "argument 1 is not valid", true},
		{"URL as an interval", []string{"--sync-interval", loginURL}, "argument 2 is not valid", true},
		{"flag with the URL as a path", []string{"--ca-file", "--vaultwarden-url=" + loginURL}, "--ca-file has no value", true},
		{"flag with the URL as an interval", []string{"--sync-interval", "--vaultwarden-url=" + loginURL}, "argument 2 is not valid", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startProvider(t, []string{"VAULTWARDEN_URL=" + loginURL}, tc.args...)
			code, output := p.wait(t), p.output()
			if code != 1 || strings.Count(output, tc.wantErr) != 1 {
				t.Errorf("exit code %d, want one error %q:\n%s", code, tc.wantErr, output)
			}
			if got := strings.Contains(output, "-vaultwarden-url string") && strings.Contains(output, `(default ":8080")`); got != tc.usage {
				t.Errorf("usage text printed: %v, want %v:\n%s", got, tc.usage, output)
			}
			checkHoldsNone(t, output, inventedLogin...)
		})
	}
}

func TestFailedReloadHoldsNoToken(t *testing.T) {
	const token = "run-test-token-0123456789abcdef0123456789"
	const invented = "InvToken-0123456789abcdef0123456789/1 2" // in place of a path
	dir, args := serveArgs(t, token)
	p, api, ops := startListening(t, nil, append(args, "--policy-reload-interval", "20ms")...)

	get := func(rawURL, bearer string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, rawURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}

	file := filepath.Join(dir, "policy.yaml")
	doc := "stores:\n  - {name: payments, tokenFile: \"" + invented + "\", grants: [{personal: true}]}\n"
	if err := os.WriteFile(file+".tmp", []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file+".tmp", file); err != nil {
		t.Fatal(err)
	}
	// Wait for a second failure: only the first one is logged.
	const counter = "\neso_vaultwarden_provider_policy_reload_errors_total "
	var metricsText string
	deadline := time.Now().Add(20 * time.Second)
	for {
		_, metricsText = get("http://"+ops+"/metrics", token)
		if strings.Contains(metricsText, counter) && !strings.Contains(metricsText, counter+"0\n") && !strings.Contains(metricsText, counter+"1\n") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the failed reloads are not counted:\n%s", metricsText)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// The old policy decides: its token is known, the vault is just not there.
	const path = "/v1/secret?key=payments-db&property=password"
	code, known := get("http://"+api+path, token)
	if code != 503 {
		t.Errorf("token of the previous policy: %d %q", code, known)
	}
	code, unknown := get("http://"+api+path, invented)
	if code != 401 {
		t.Errorf("token that no store has: %d %q", code, unknown)
	}

	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := p.wait(t); code != 0 {
		t.Errorf("exit code %d after SIGTERM", code)
	}
	output := p.output()
	if n := strings.Count(output, "policy reload failed"); n != 1 {
		t.Errorf("%d log lines about the failed reload, want 1:\n%s", n, output)
	}
	if want := `store \"payments\": tokenFile: no such file or directory`; !strings.Contains(output, want) {
		t.Errorf("the log lacks %s:\n%s", want, output)
	}
	checkHoldsNone(t, output+metricsText+known+unknown, "InvToken", invented)
}

func TestUnreadableFilesAreNamedWithoutTheirPath(t *testing.T) {
	const token = "run-test-token-0123456789abcdef0123456789"
	const notFound = "no such file or directory"
	// InvDir and InvToken are what no output may hold.
	check := func(t *testing.T, p *providerProcess, wantErr string) string {
		t.Helper()
		code, output := p.wait(t), p.output()
		if code != 1 || !strings.Contains(output, "error: "+wantErr+"\n") {
			t.Errorf("exit code %d, want the error %q:\n%s", code, wantErr, output)
		}
		checkHoldsNone(t, output, "InvDir", "InvToken")
		return output
	}

	t.Run("tokenFile", func(t *testing.T) {
		dir, args := serveArgs(t, token)
		doc := "stores:\n  - {name: payments, tokenFile: \"InvToken-0123456789abcdef0123456789/1 2\", grants: [{personal: true}]}\n"
		if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		check(t, startProvider(t, nil, args...), `policy: store "payments": tokenFile: `+notFound)
	})

	names := []string{"client-id", "client-secret", "master-password"}
	for i, name := range names {
		t.Run(name, func(t *testing.T) {
			dir, args := serveArgs(t, token)
			creds := filepath.Join(dir, "InvDir")
			if err := os.Mkdir(creds, 0o700); err != nil {
				t.Fatal(err)
			}
			for _, present := range names[:i] {
				if err := os.WriteFile(filepath.Join(creds, present), []byte("user.abc"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want := "credentials: " + name + ": " + notFound
			check(t, startProvider(t, nil, append(args, "--credentials-dir", creds)...), want)
			withoutFlag := append(args[:3:3], args[5:]...) // serveArgs sets it, too
			check(t, startProvider(t, []string{"CREDENTIALS_DIR=" + creds}, withoutFlag...), want)
		})
	}

	for _, tc := range []struct {
		name    string
		prepare func(certFile, keyFile string) error
		wantErr string
	}{
		{"certificate missing", func(certFile, _ string) error { return os.Remove(certFile) }, "--tls-cert-file: " + notFound},
		{"key missing", func(_, keyFile string) error { return os.Remove(keyFile) }, "--tls-key-file: " + notFound},
		{"key file without a key", func(_, keyFile string) error {
			return os.WriteFile(keyFile, []byte("InvToken"), 0o600)
		}, "--tls-cert-file and --tls-key-file: tls: failed to find any PEM data in key input"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, args := serveArgs(t, token)
			files := filepath.Join(dir, "InvDir")
			if err := os.Mkdir(files, 0o700); err != nil {
				t.Fatal(err)
			}
			certFile, keyFile := filepath.Join(files, "tls.crt"), filepath.Join(files, "tls.key")
			writeCertificate(t, certFile, keyFile)
			if err := tc.prepare(certFile, keyFile); err != nil {
				t.Fatal(err)
			}
			output := check(t, startProvider(t, nil, append(args, "--tls-cert-file", certFile, "--tls-key-file", keyFile,
				"--listen-address", "127.0.0.1:0", "--ops-listen-address", "127.0.0.1:0")...), tc.wantErr)
			// As before, the provider starts first and then stops.
			for _, want := range []string{`"msg":"started"`, `"msg":"stopping","error":"` + tc.wantErr + `"`} {
				if !strings.Contains(output, want) {
					t.Errorf("the log lacks %s:\n%s", want, output)
				}
			}
		})
	}

	t.Run("usage text", func(t *testing.T) {
		output := check(t, startProvider(t, []string{"CREDENTIALS_DIR=/InvDir/InvToken"}, "-h"), "flag: help requested")
		if !strings.Contains(output, `(default "/etc/eso-vaultwarden-provider/credentials")`) {
			t.Errorf("the usage text lacks the built-in directory:\n%s", output)
		}
	})
}
