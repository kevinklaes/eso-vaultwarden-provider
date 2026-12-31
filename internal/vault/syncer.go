package vault

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Source is what the Syncer needs from a vault. *Client implements it.
type Source interface {
	// RevisionDate returns a stamp that changes whenever the vault changes.
	RevisionDate(ctx context.Context) (int64, error)
	// Sync downloads and decrypts the vault.
	Sync(ctx context.Context) (*Snapshot, error)
}

// SyncerConfig tunes a Syncer. Zero values select the defaults.
type SyncerConfig struct {
	// CheckInterval is how often the server is asked whether anything
	// changed. Default 60s.
	CheckInterval time.Duration
	// FullSyncInterval forces a full download even when the server reports no
	// change, as a safety net. Default 10m.
	FullSyncInterval time.Duration
	// MinRefreshInterval limits how often Refresh contacts the server.
	// Default 10s.
	MinRefreshInterval time.Duration
	// RefreshTimeout bounds one check started by Refresh. Default 2m.
	RefreshTimeout time.Duration
	// Logger receives progress and error messages. It never receives secret
	// values. Default slog.Default().
	Logger *slog.Logger
	// OnSync, if set, is called after every sync attempt.
	OnSync func(snap *Snapshot, err error)
}

// Syncer keeps a decrypted Snapshot of the vault in memory and refreshes it in
// the background.
type Syncer struct {
	src Source
	cfg SyncerConfig

	snap atomic.Pointer[Snapshot]
	// verified is the Unix-nanosecond time at which the snapshot was last
	// known to match the server.
	verified atomic.Int64

	mu       sync.Mutex // serialises contact with the server
	revision int64
	lastFull time.Time

	// stateMu guards the outcome of the latest check and the check Refresh
	// has in flight. It is never held while the server is contacted.
	stateMu      sync.Mutex
	lastPollDone time.Time
	lastPollErr  error
	inflight     chan struct{} // closed when the in-flight Refresh check ends
}

// NewSyncer returns a Syncer for src. Call Run to start it.
func NewSyncer(src Source, cfg SyncerConfig) *Syncer {
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = 60 * time.Second
	}
	if cfg.FullSyncInterval <= 0 {
		cfg.FullSyncInterval = 10 * time.Minute
	}
	if cfg.MinRefreshInterval <= 0 {
		cfg.MinRefreshInterval = 10 * time.Second
	}
	if cfg.RefreshTimeout <= 0 {
		cfg.RefreshTimeout = 2 * time.Minute
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Syncer{src: src, cfg: cfg}
}

// Snapshot returns the current snapshot, or nil before the first successful
// sync.
func (s *Syncer) Snapshot() *Snapshot { return s.snap.Load() }

// LastVerified returns when the snapshot was last known to match the server.
// It is the zero time before the first successful sync.
func (s *Syncer) LastVerified() time.Time {
	n := s.verified.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// Run syncs once and then keeps the snapshot fresh until ctx is cancelled. A
// failing first sync is retried with backoff rather than returned, so that a
// provider started before its Vaultwarden becomes ready on its own. The only
// errors that end Run early are ErrAuth and ErrUnlock before the first
// successful sync: both mean the configuration is wrong and retrying cannot
// help. After a successful sync they are retried like any other failure,
// because the copy in memory is still worth serving for a while.
func (s *Syncer) Run(ctx context.Context) error {
	backoff := time.Second
	for {
		err := s.poll(ctx, true)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrAuth) || errors.Is(err, ErrUnlock) {
			return err
		}
		s.cfg.Logger.Error("initial sync failed, will retry", "error", err, "retry_in", backoff.String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > time.Minute {
			backoff = time.Minute
		}
	}

	ticker := time.NewTicker(s.cfg.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := s.poll(ctx, false); err != nil && ctx.Err() == nil {
				s.cfg.Logger.Error("sync failed, serving the previous snapshot", "error", err)
			}
		}
	}
}

// Refresh makes sure the snapshot was checked against the server within
// MinRefreshInterval, and reports how that check went. It is meant for a
// lookup that did not find the item or the property: it may have been added
// since the last check. A nil result means "the snapshot is as current as the
// server was a moment ago"; an error means the caller cannot conclude anything
// from a miss.
//
// Concurrent callers share one check. The check runs independently of the
// caller's context, so a caller that gives up neither aborts it for the
// others nor leaves the next caller with a stale answer; ctx only bounds how
// long this caller waits.
func (s *Syncer) Refresh(ctx context.Context) error {
	s.stateMu.Lock()
	done := s.inflight
	if done == nil {
		if !s.lastPollDone.IsZero() && time.Since(s.lastPollDone) < s.cfg.MinRefreshInterval {
			err := s.lastPollErr
			s.stateMu.Unlock()
			return err
		}
		done = make(chan struct{})
		s.inflight = done
		go func() {
			checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.RefreshTimeout)
			defer cancel()
			if err := s.poll(checkCtx, false); err != nil {
				s.cfg.Logger.Warn("check after a miss failed", "error", err)
			}
			s.stateMu.Lock()
			s.inflight = nil
			s.stateMu.Unlock()
			close(done)
		}()
	}
	s.stateMu.Unlock()

	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.lastPollErr
}

// poll asks the server for its revision stamp and downloads the vault when the
// stamp changed, when force is set or when the last full download is older
// than FullSyncInterval.
func (s *Syncer) poll(ctx context.Context, force bool) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Record the outcome when the check ends, not when it starts: a slow
	// server must not let the rate limit of Refresh lapse while the check is
	// still running.
	defer func() {
		s.stateMu.Lock()
		s.lastPollDone = time.Now()
		s.lastPollErr = err
		s.stateMu.Unlock()
	}()

	// Read the stamp before the download: a change that lands in between is
	// then picked up by the next poll instead of being missed.
	rev, err := s.src.RevisionDate(ctx)
	if err != nil {
		return err
	}
	if !force && s.snap.Load() != nil && rev == s.revision && time.Since(s.lastFull) < s.cfg.FullSyncInterval {
		s.verified.Store(time.Now().UnixNano())
		return nil
	}

	snap, err := s.src.Sync(ctx)
	if s.cfg.OnSync != nil {
		s.cfg.OnSync(snap, err)
	}
	if err != nil {
		return err
	}
	now := time.Now()
	s.snap.Store(snap)
	s.revision = rev
	s.lastFull = now
	s.verified.Store(now.UnixNano())

	attrs := []any{"items", len(snap.Items), "undecryptable", snap.Undecryptable}
	if len(snap.LockedOrganizations) > 0 {
		attrs = append(attrs, "locked_organizations", snap.LockedOrganizations)
	}
	if snap.Undecryptable > 0 {
		ids := snap.UndecryptableIDs
		if len(ids) > 20 {
			ids = ids[:20]
		}
		attrs = append(attrs, "undecryptable_ids", ids)
		s.cfg.Logger.Warn("vault synced, some items could not be decrypted", attrs...)
	} else {
		s.cfg.Logger.Info("vault synced", attrs...)
	}
	return nil
}
