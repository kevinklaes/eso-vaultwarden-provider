//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/policy"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/vwtest"
)

// lockedBuffer can be read while a program still writes to it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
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

// TestBinary builds the real program, runs it against Vaultwarden the way the
// Deployment does (credentials and policy from files) and calls it the way
// External Secrets' webhook provider does: the URL template
//
//	/v1/secret?key={{ .remoteRef.key }}&property={{ .remoteRef.property }}&namespace={{ .remoteRef.namespace }}
//
// with every value query-escaped and the store token in the Authorization
// header.
func TestBinary(t *testing.T) {
	base := baseURL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	f := seed(t, ctx, base, kdfs["argon2id"])
	const awkwardName = "prod/db primary & replica=1?"
	if _, err := f.owner.CreateItem(ctx, vwtest.Item{
		Type: 1, Name: awkwardName, Username: "u", Password: "p&q=r s", Org: f.org, CollectionIDs: []string{f.payments},
	}); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	bin := filepath.Join(dir, "eso-vaultwarden-provider")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, "../../cmd/eso-vaultwarden-provider")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	creds := filepath.Join(dir, "credentials")
	if err := os.Mkdir(creds, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"client-id": f.service.ClientID + "\n", "client-secret": f.service.ClientSecret + "\n", "master-password": servicePassword + "\n",
	} {
		if err := os.WriteFile(filepath.Join(creds, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const token = "binary-test-token-0123456789abcdef0123456789"
	policyFile := filepath.Join(dir, "policy.yaml")
	policyDoc := fmt.Sprintf(`stores:
  - name: payments
    tokenHash: "%s"
    grants:
      - namespaces: ["payments"]
        organizations:
          - id: "%s"
            collections: ["%s"]
`, policy.HashToken(token), f.org.ID, f.payments)
	if err := os.WriteFile(policyFile, []byte(policyDoc), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without --allow-http a plain-http Vaultwarden must be refused.
	args := []string{
		"--vaultwarden-url", base, "--credentials-dir", creds, "--policy-file", policyFile,
		"--listen-address", "127.0.0.1:0", "--ops-listen-address", "127.0.0.1:0", "--log-level", "debug",
		"--policy-reload-interval", "50ms",
	}
	if strings.HasPrefix(base, "http://") {
		out, err := exec.CommandContext(ctx, bin, args...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "plain http") {
			t.Fatalf("plain http accepted without --allow-http: %v\n%s", err, out)
		}
		args = append(args, "--allow-http")
	}

	var logs lockedBuffer
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var waitErr error
	done := make(chan struct{}) // closed when the provider has ended
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	defer func() {
		_ = cmd.Process.Kill()
		<-done
		if t.Failed() {
			t.Logf("provider logs:\n%s", logs.String())
		}
	}()

	httpGet := func(rawURL, bearer string) (int, string) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	// waitFor fails the test when the provider ends or the time is over; the
	// deferred function above then shows the provider's output.
	waitFor := func(what string, limit time.Duration, ready func() bool) {
		t.Helper()
		for deadline := time.Now().Add(limit); !ready(); time.Sleep(20 * time.Millisecond) {
			select {
			case <-done:
				t.Fatalf("provider ended before it was %s: %v", what, waitErr)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("provider was not %s within %s", what, limit)
			}
		}
	}
	var apiAddr, opsAddr string
	waitFor("started", 20*time.Second, func() (ok bool) {
		apiAddr, opsAddr, ok = startedAddrs(logs.String())
		return ok
	})
	waitFor("ready", 2*time.Minute, func() bool {
		code, _ := httpGet("http://"+opsAddr+"/readyz", "")
		return code == 200
	})

	// What External Secrets sends for remoteRef {key, property} in a namespace.
	webhook := func(key, property, namespace string) (int, string) {
		u := fmt.Sprintf("http://%s/v1/secret?key=%s&property=%s&namespace=%s",
			apiAddr, url.QueryEscape(key), url.QueryEscape(property), url.QueryEscape(namespace))
		return httpGet(u, token)
	}
	value := func(body string) any {
		var v struct {
			Value any `json:"value"`
		}
		if err := json.Unmarshal([]byte(body), &v); err != nil {
			t.Fatalf("not JSON: %q", body)
		}
		return v.Value
	}

	if code, body := webhook("db", "password", "payments"); code != 200 || value(body) != "s3cr3t/üñí" {
		t.Errorf("data[].remoteRef with property: %d %s", code, body)
	}
	if code, body := webhook(awkwardName, "password", "payments"); code != 200 || value(body) != "p&q=r s" {
		t.Errorf("name with reserved characters: %d %s", code, body)
	}
	// dataFrom.extract: no property, a flat object of strings.
	code, body := webhook("no-item-key", "", "payments")
	if m, ok := value(body).(map[string]any); code != 200 || !ok || m["username"] != "u" || m["password"] != "p" {
		t.Errorf("dataFrom.extract: %d %s", code, body)
	}
	if code, _ := webhook("db", "password", "another-namespace"); code != 404 {
		t.Errorf("other namespace: %d, want 404", code)
	}
	if code, _ := webhook("personal", "", "payments"); code != 404 {
		t.Errorf("personal item outside the grant: %d, want 404", code)
	}
	if code, _ := httpGet("http://"+apiAddr+"/v1/secret?key=db", "wrong-token-0123456789abcdef0123456789abcd"); code != 401 {
		t.Errorf("wrong token: %d, want 401", code)
	}
	if code, body := httpGet("http://"+opsAddr+"/metrics", ""); code != 200 || !strings.Contains(body, `eso_vaultwarden_provider_syncs_total{result="ok"}`) {
		t.Errorf("metrics: %d %s", code, body)
	}

	// The only namespace of the grant is commented out while the provider runs.
	// The file is refused and the old policy stays: no other namespace gets in.
	emptied := strings.Replace(policyDoc, `namespaces: ["payments"]`, "namespaces:\n          - # payments", 1)
	if emptied == policyDoc {
		t.Fatal("the policy has no namespace to empty")
	}
	if err := os.WriteFile(policyFile+".tmp", []byte(emptied), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(policyFile+".tmp", policyFile); err != nil {
		t.Fatal(err)
	}
	const reloadErrors = "\neso_vaultwarden_provider_policy_reload_errors_total "
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		_, body := httpGet("http://"+opsAddr+"/metrics", "")
		if strings.Contains(body, reloadErrors) && !strings.Contains(body, reloadErrors+"0\n") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the refused policy is not counted:\n%s", body)
		}
	}
	if code, body := webhook("db", "password", "another-namespace"); code != 404 {
		t.Errorf("other namespace after the only one was emptied: %d %s, want 404", code, body)
	}
	if code, body := webhook("db", "password", "payments"); code != 200 || value(body) != "s3cr3t/üñí" {
		t.Errorf("granted namespace after a refused policy: %d %s", code, body)
	}

	// Graceful shutdown on SIGTERM, as Kubernetes sends it.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	<-done // ctx ends a provider that ignores the signal
	if waitErr != nil {
		t.Errorf("exit after SIGTERM: %v", waitErr)
	}

	out := logs.String()
	for _, secret := range []string{"s3cr3t", "p&q=r s", servicePassword, f.service.ClientSecret, token} {
		if strings.Contains(out, secret) {
			t.Errorf("provider logs contain the secret %q", secret)
		}
	}
	if !strings.Contains(out, `"msg":"vault synced"`) {
		t.Errorf("no sync logged")
	}
}

// TestBinaryFailsFastOnWrongMasterPassword checks that a misconfiguration is
// reported clearly at start instead of serving nothing forever.
func TestBinaryFailsFastOnWrongMasterPassword(t *testing.T) {
	base := baseURL(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	svc, err := vwtest.Register(ctx, base, vwtest.RandomEmail("svc"), servicePassword, kdfs["pbkdf2"])
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, content := range map[string]string{
		"client-id": svc.ClientID, "client-secret": svc.ClientSecret, "master-password": "not the password",
		"policy.yaml": "stores:\n  - {name: s, tokenHash: \"" + policy.HashToken("0123456789abcdef0123456789abcdef") + "\", grants: [{personal: true}]}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(ctx, "go", "run", "../../cmd/eso-vaultwarden-provider",
		"--vaultwarden-url", base, "--allow-http", "--credentials-dir", dir, "--policy-file", filepath.Join(dir, "policy.yaml"),
		"--listen-address", "127.0.0.1:0", "--ops-listen-address", "127.0.0.1:0")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "wrong master password") {
		t.Errorf("err=%v\n%s", err, out)
	}
	if strings.Contains(string(out), "not the password") {
		t.Errorf("output contains the password:\n%s", out)
	}
}
