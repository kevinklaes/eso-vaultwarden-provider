package vault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/bwcrypto"
)

// fakeSource is a scriptable Source.
type fakeSource struct {
	mu        sync.Mutex
	revision  int64
	revErr    error
	syncErrs  []error // consumed one per Sync call; nil entries succeed
	syncs     int
	revisions int
}

func (f *fakeSource) RevisionDate(context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revisions++
	return f.revision, f.revErr
}

func (f *fakeSource) Sync(context.Context) (*Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.syncs++
	if len(f.syncErrs) > 0 {
		err := f.syncErrs[0]
		f.syncErrs = f.syncErrs[1:]
		if err != nil {
			return nil, err
		}
	}
	return NewSnapshot(time.Now(), NewItem("id", "", nil, TypeLogin, "n", nil, nil)), nil
}

func (f *fakeSource) counts() (syncs, revisions int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.syncs, f.revisions
}

func (f *fakeSource) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func TestSyncerDefaults(t *testing.T) {
	cfg := NewSyncer(&fakeSource{}, SyncerConfig{}).cfg
	if cfg.MinRefreshInterval != 10*time.Second {
		t.Errorf("MinRefreshInterval = %s, want 10s", cfg.MinRefreshInterval)
	}
}

// logBuffer is a log destination that can be read while it is written to.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// A real Client under a Syncer: whatever happens, it only signs in and reads,
// the master password stays here, and neither the log nor the error that ends
// Run (which main logs) holds a secret.
func TestSyncSendsAndLogsNoSecrets(t *testing.T) {
	const (
		accessToken   = "access-token-that-must-not-be-logged"
		itemPassword  = "item-password-that-must-not-be-logged"
		brokenValue   = "value-of-the-item-that-cannot-be-decrypted"
		wrongPassword = "not the master password"
		brokenID      = "00000000-0000-4000-8000-000000000002"
	)
	f := newFakeServer(t)
	f.validToken = accessToken
	otherKey, err := bwcrypto.GenerateSymmetricKey()
	if err != nil {
		t.Fatal(err)
	}
	broken := f.login(brokenID, "broken", "u", brokenValue, "", nil)
	broken["name"] = f.enc(otherKey, "encrypted with a key we do not have")
	f.ciphers = []map[string]any{
		f.login("00000000-0000-4000-8000-000000000001", "good", "u", itemPassword, "", nil),
		broken,
	}

	logs := &logBuffer{}
	run := func(password string) (stop func(), done chan error) {
		s := NewSyncer(f.client(password), SyncerConfig{
			Logger:        slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
			CheckInterval: 5 * time.Millisecond,
		})
		ctx, cancel := context.WithCancel(context.Background())
		done = make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		return cancel, done
	}
	waitForLog := func(want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !strings.Contains(logs.String(), want) {
			if time.Now().After(deadline) {
				t.Fatalf("not logged: %s\n%s", want, logs)
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	runError := func(password string, want error) string {
		t.Helper()
		stop, done := run(password)
		defer stop()
		select {
		case err := <-done:
			if !errors.Is(err, want) {
				t.Fatalf("Run = %v, want %v", err, want)
			}
			return err.Error()
		case <-time.After(10 * time.Second):
			t.Fatalf("Run did not end with %v", want)
			return ""
		}
	}

	// A good sync that skips one item; then the session is revoked and the
	// API key refused while the provider runs.
	stop, done := run(f.password)
	defer stop()
	waitForLog(`"undecryptable_ids":["` + brokenID + `"]`)
	f.mu.Lock()
	f.clientSecret, f.validToken = "rotated", accessToken+"-2"
	f.mu.Unlock()
	waitForLog("sync failed, serving the previous snapshot")
	stop()
	<-done

	// Refused from the start: first the API key, then the master password.
	output := runError(f.password, ErrAuth)
	f.mu.Lock()
	f.clientSecret = fakeSecret
	f.mu.Unlock()
	output += runError(wrongPassword, ErrUnlock)

	output += logs.String()
	for _, secret := range []string{itemPassword, brokenValue, fakeSecret, accessToken, f.password, wrongPassword} {
		if strings.Contains(output, secret) {
			t.Errorf("logs or errors contain %q:\n%s", secret, output)
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) == 0 {
		t.Fatal("no requests recorded")
	}
	for _, r := range f.requests {
		signIn := r.method == http.MethodPost && r.path == "/identity/connect/token"
		if !signIn && (r.method != http.MethodGet || r.body != "") {
			t.Errorf("neither a sign-in nor a plain read: %s %s %q", r.method, r.path, r.body)
		}
		if _, ok := r.form["password"]; ok {
			t.Errorf("%s %s sends a password field", r.method, r.path)
		}
		sent := fmt.Sprint(r.header, r.form, r.body)
		for _, password := range []string{f.password, wrongPassword} {
			if strings.Contains(sent, password) {
				t.Errorf("%s %s sends the master password", r.method, r.path)
			}
		}
	}
}

// Vaultwarden goes away after the first sync: the failed requests are logged
// with their cause and address, but without the login in the URL.
func TestFailedRequestsHoldNoLogin(t *testing.T) {
	for _, tc := range []struct{ name, login string }{
		{"user and password", "InvUser%2F1:InvPass%2f2%203"},
		{"user only", "InvUser%2F1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeServer(t)
			logs := &logBuffer{}
			s := NewSyncer(clientWithLogin(t, f, tc.login), SyncerConfig{
				Logger:             slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
				CheckInterval:      5 * time.Millisecond,
				MinRefreshInterval: time.Nanosecond,
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Run(ctx) }()
			waitForLog := func(want string) {
				t.Helper()
				deadline := time.Now().Add(10 * time.Second)
				for !strings.Contains(logs.String(), want) {
					if time.Now().After(deadline) {
						t.Fatalf("not logged: %s\n%s", want, logs)
					}
					time.Sleep(2 * time.Millisecond)
				}
			}
			waitForLog("vault synced")
			f.srv.Close()
			waitForLog("sync failed, serving the previous snapshot")
			cancel()
			<-done

			err := s.Refresh(context.Background())
			if !errors.Is(err, syscall.ECONNREFUSED) {
				t.Fatalf("Refresh = %v, want connection refused", err)
			}
			var urlErr *url.Error
			if !errors.As(err, &urlErr) || urlErr.Op != "Get" || urlErr.URL != f.srv.URL+"/api/accounts/revision-date" {
				t.Errorf("the error does not hold the request's address: %v", err)
			}
			waitForLog("check after a miss failed")
			waitForLog("connection refused")
			checkHoldsNone(t, logs.String()+err.Error(), "InvUser", "InvPass", "InvUser/1", "InvPass/2 3")
		})
	}
}

func TestSyncerPollOnlyDownloadsOnChange(t *testing.T) {
	src := &fakeSource{revision: 1}
	s := NewSyncer(src, SyncerConfig{Logger: quiet})
	ctx := context.Background()

	if s.Snapshot() != nil || !s.LastVerified().IsZero() {
		t.Fatal("not empty before the first sync")
	}
	if err := s.poll(ctx, true); err != nil {
		t.Fatal(err)
	}
	first := s.Snapshot()
	if first == nil || s.LastVerified().IsZero() {
		t.Fatal("no snapshot after the first sync")
	}

	// Same revision: no download, but the copy counts as verified again.
	verified := s.LastVerified()
	time.Sleep(2 * time.Millisecond)
	if err := s.poll(ctx, false); err != nil {
		t.Fatal(err)
	}
	if syncs, _ := src.counts(); syncs != 1 {
		t.Fatalf("syncs = %d, want 1", syncs)
	}
	if s.Snapshot() != first || !s.LastVerified().After(verified) {
		t.Error("snapshot replaced or verification time not advanced")
	}

	// New revision: download.
	src.set(func() { src.revision = 2 })
	if err := s.poll(ctx, false); err != nil {
		t.Fatal(err)
	}
	if syncs, _ := src.counts(); syncs != 2 || s.Snapshot() == first {
		t.Fatalf("syncs = %d, snapshot replaced = %v", syncs, s.Snapshot() != first)
	}
}

func TestSyncerForcesFullSyncAfterInterval(t *testing.T) {
	src := &fakeSource{revision: 1}
	s := NewSyncer(src, SyncerConfig{Logger: quiet, FullSyncInterval: time.Millisecond})
	ctx := context.Background()
	if err := s.poll(ctx, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if err := s.poll(ctx, false); err != nil {
		t.Fatal(err)
	}
	if syncs, _ := src.counts(); syncs != 2 {
		t.Fatalf("syncs = %d, want 2", syncs)
	}
}

func TestSyncerKeepsOldSnapshotOnFailure(t *testing.T) {
	src := &fakeSource{revision: 1}
	var results []error
	s := NewSyncer(src, SyncerConfig{Logger: quiet, OnSync: func(_ *Snapshot, err error) { results = append(results, err) }})
	ctx := context.Background()
	if err := s.poll(ctx, true); err != nil {
		t.Fatal(err)
	}
	good, verified := s.Snapshot(), s.LastVerified()

	boom := errors.New("boom")
	src.set(func() { src.revision = 2; src.syncErrs = []error{boom} })
	if err := s.poll(ctx, false); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if s.Snapshot() != good || !s.LastVerified().Equal(verified) {
		t.Error("a failed sync changed the snapshot or its verification time")
	}

	src.set(func() { src.revErr = boom })
	if err := s.poll(ctx, false); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if !s.LastVerified().Equal(verified) {
		t.Error("a failed revision check advanced the verification time")
	}

	// Recovery: the changed revision is still pending and is downloaded.
	src.set(func() { src.revErr = nil })
	if err := s.poll(ctx, false); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot() == good {
		t.Error("no new snapshot after recovery")
	}
	if len(results) != 3 || results[0] != nil || results[1] != boom || results[2] != nil {
		t.Errorf("OnSync calls = %v", results)
	}
}

func TestSyncerRefreshIsRateLimited(t *testing.T) {
	src := &fakeSource{revision: 1}
	s := NewSyncer(src, SyncerConfig{Logger: quiet, MinRefreshInterval: time.Hour})
	ctx := context.Background()
	if err := s.poll(ctx, true); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := s.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, revisions := src.counts(); revisions != 1 {
		t.Fatalf("server contacted %d times, want 1", revisions)
	}

	s2 := NewSyncer(src, SyncerConfig{Logger: quiet, MinRefreshInterval: time.Nanosecond})
	if err := s2.poll(ctx, true); err != nil {
		t.Fatal(err)
	}
	src.set(func() { src.revision = 2 })
	time.Sleep(time.Millisecond)
	if err := s2.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if syncs, _ := src.counts(); syncs != 3 {
		t.Fatalf("syncs = %d, want 3 (refresh must download a changed vault)", syncs)
	}
}

// Within the rate limit, Refresh must not claim the snapshot is current when
// the last check failed: the caller would turn a miss into "does not exist".
func TestSyncerRefreshReportsTheLastFailure(t *testing.T) {
	src := &fakeSource{revision: 1}
	s := NewSyncer(src, SyncerConfig{Logger: quiet, MinRefreshInterval: time.Hour})
	ctx := context.Background()
	if err := s.poll(ctx, true); err != nil {
		t.Fatal(err)
	}
	down := errors.New("vaultwarden down")
	src.set(func() { src.revErr = down })
	if err := s.poll(ctx, false); !errors.Is(err, down) {
		t.Fatalf("poll = %v", err)
	}
	_, before := src.counts()
	for range 3 {
		if err := s.Refresh(ctx); !errors.Is(err, down) {
			t.Fatalf("Refresh = %v, want the last check's failure", err)
		}
	}
	if _, after := src.counts(); after != before {
		t.Errorf("rate limit not applied: %d extra contacts", after-before)
	}

	// Without the rate limit, a failing check is reported as well.
	s2 := NewSyncer(src, SyncerConfig{Logger: quiet, MinRefreshInterval: time.Nanosecond})
	time.Sleep(time.Millisecond)
	if err := s2.Refresh(ctx); !errors.Is(err, down) {
		t.Errorf("Refresh = %v", err)
	}
}

// slowSource blocks every revision check until released.
type slowSource struct {
	fakeSource
	started chan struct{}
	release chan struct{}
}

func (f *slowSource) RevisionDate(ctx context.Context) (int64, error) {
	select {
	case f.started <- struct{}{}:
	default:
	}
	select {
	case <-f.release:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	return f.fakeSource.RevisionDate(ctx)
}

// Many lookups that miss at the same moment share one check, even when the
// server is slower than the rate limit's window.
func TestSyncerRefreshIsSharedWhileInFlight(t *testing.T) {
	src := &slowSource{started: make(chan struct{}, 1), release: make(chan struct{})}
	src.revision = 1
	s := NewSyncer(src, SyncerConfig{Logger: quiet, MinRefreshInterval: 20 * time.Millisecond})

	const callers = 8
	errs := make(chan error, callers)
	for range callers {
		go func() { errs <- s.Refresh(context.Background()) }()
	}
	<-src.started
	time.Sleep(60 * time.Millisecond) // longer than MinRefreshInterval
	close(src.release)
	for range callers {
		if err := <-errs; err != nil {
			t.Errorf("Refresh = %v", err)
		}
	}
	if _, revisions := src.counts(); revisions != 1 {
		t.Errorf("server contacted %d times for %d concurrent misses, want 1", revisions, callers)
	}
	if s.Snapshot() == nil {
		t.Error("no snapshot after the shared check")
	}
}

// A caller that gives up gets an error, not "all is current", and does not
// abort the check for everyone else.
func TestSyncerRefreshSurvivesAnImpatientCaller(t *testing.T) {
	src := &slowSource{started: make(chan struct{}, 1), release: make(chan struct{})}
	src.revision = 1
	s := NewSyncer(src, SyncerConfig{Logger: quiet, MinRefreshInterval: time.Hour})

	impatient, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { first <- s.Refresh(impatient) }()
	<-src.started

	second := make(chan error, 1)
	go func() { second <- s.Refresh(context.Background()) }()

	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Errorf("impatient caller: Refresh = %v, want context.Canceled", err)
	}
	close(src.release)
	if err := <-second; err != nil {
		t.Errorf("patient caller: Refresh = %v", err)
	}
	if s.Snapshot() == nil {
		t.Error("the check was aborted together with the caller that started it")
	}
	if _, revisions := src.counts(); revisions != 1 {
		t.Errorf("server contacted %d times, want 1", revisions)
	}
}

// A check that hangs is given up after RefreshTimeout.
func TestSyncerRefreshTimesOut(t *testing.T) {
	src := &slowSource{started: make(chan struct{}, 1), release: make(chan struct{})}
	s := NewSyncer(src, SyncerConfig{Logger: quiet, RefreshTimeout: 20 * time.Millisecond})
	if err := s.Refresh(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Refresh = %v, want a timeout", err)
	}
}

func TestSyncerRunStopsOnConfigurationErrors(t *testing.T) {
	transient := errors.New("vaultwarden is still starting")
	for name, script := range map[string][]error{
		"sign-in refused at once":                 {ErrAuth},
		"wrong master password at once":           {ErrUnlock},
		"sign-in refused after a network failure": {transient, ErrAuth},
		"wrong password after a network failure":  {transient, ErrUnlock},
	} {
		t.Run(name, func(t *testing.T) {
			fatal := script[len(script)-1]
			src := &fakeSource{syncErrs: script}
			s := NewSyncer(src, SyncerConfig{Logger: quiet})
			done := make(chan error, 1)
			go func() { done <- s.Run(context.Background()) }()
			select {
			case err := <-done:
				if !errors.Is(err, fatal) {
					t.Errorf("Run = %v, want %v", err, fatal)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("Run did not return on %v", fatal)
			}
		})
	}
}

// Once a sync has succeeded, a refused sign-in no longer ends Run: the copy
// in memory stays useful until it is too old.
func TestSyncerRunKeepsGoingWhenCredentialsBreakLater(t *testing.T) {
	src := &fakeSource{revision: 1}
	s := NewSyncer(src, SyncerConfig{Logger: quiet, CheckInterval: 5 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	deadline := time.Now().Add(10 * time.Second)
	for s.Snapshot() == nil {
		if time.Now().After(deadline) {
			t.Fatal("no snapshot")
		}
		time.Sleep(time.Millisecond)
	}
	src.set(func() { src.revErr = ErrAuth })
	select {
	case err := <-done:
		t.Fatalf("Run ended with %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if s.Snapshot() == nil {
		t.Error("snapshot dropped")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v", err)
	}
}

func TestSyncerRunRetriesThenPolls(t *testing.T) {
	// The first attempt fails with a transient error and is retried after
	// one second; afterwards the loop polls on its interval.
	src := &fakeSource{revision: 1, syncErrs: []error{errors.New("vaultwarden is still starting")}}
	s := NewSyncer(src, SyncerConfig{Logger: quiet, CheckInterval: 10 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()

	deadline := time.Now().Add(10 * time.Second)
	for s.Snapshot() == nil {
		if time.Now().After(deadline) {
			t.Fatal("no snapshot after a transient first failure")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, before := src.counts()
	for {
		if _, now := src.counts(); now >= before+3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background polling did not happen")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Run = %v", err)
	}
	if syncs, _ := src.counts(); syncs != 2 {
		t.Errorf("syncs = %d, want 2 (one failure, one success, then only revision checks)", syncs)
	}
}

func TestSyncerRunHonoursCancelDuringBackoff(t *testing.T) {
	src := &fakeSource{syncErrs: []error{errors.New("down"), errors.New("down")}}
	s := NewSyncer(src, SyncerConfig{Logger: quiet})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run ignored cancellation")
	}
}
