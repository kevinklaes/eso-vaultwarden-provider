// Package server exposes the decrypted vault over a small HTTP API that the
// External Secrets Operator's webhook provider can call.
//
// # API
//
//	GET /v1/secret?key=<item id or name>[&property=<name>][&namespace=<ns>]
//	Authorization: Bearer <store token>
//
// With a property, the response is {"value": "<string>"}. Without one, it is
// {"value": {"<property>": "<string>", ...}} with every value of the item.
//
// Status codes are chosen for how External Secrets reads them:
//
//	200  the value
//	400  the request is malformed, for example a parameter is given twice or
//	     the query cannot be read, or its path is not /v1/secret
//	401  the token is missing or unknown
//	404  no such item or property in the caller's scope, after a check with
//	     Vaultwarden; External Secrets treats this as "the secret does not
//	     exist"
//	405  the method is not GET
//	409  more than one item in the caller's scope has that name
//	503  the provider cannot tell: the vault has not been synced yet, the
//	     copy is too old to trust, Vaultwarden could not be asked about an
//	     item or a property that the copy does not have, or part of the
//	     caller's scope could not be decrypted
//
// An item outside the caller's scope yields exactly the same answer as an
// item that does not exist. 404 is sent only when the provider is sure:
// External Secrets may delete a Kubernetes Secret on a 404, so every "cannot
// tell" is a 503.
package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/metrics"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/policy"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/vault"
)

// Vault is the view of the vault the server needs. *vault.Syncer implements
// it.
type Vault interface {
	Snapshot() *vault.Snapshot
	LastVerified() time.Time
	Refresh(ctx context.Context) error
}

// Config configures a Server.
type Config struct {
	// Vault supplies the decrypted items.
	Vault Vault
	// Policy returns the policy in force. It is called for every request, so
	// the policy can be replaced while the server runs.
	Policy func() *policy.Policy
	// MaxStale is how long the server keeps answering from a copy of the
	// vault it could not confirm with Vaultwarden. Zero disables the limit.
	MaxStale time.Duration
	// Logger receives request logs. Secret values are never logged.
	Logger *slog.Logger
	// Metrics, if set, receives request counters and is served on the
	// operations handler.
	Metrics *metrics.Registry
}

// Server implements the HTTP API.
type Server struct {
	cfg      Config
	requests *metrics.Counter
}

// New returns a Server.
func New(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	s := &Server{cfg: cfg}
	if cfg.Metrics != nil {
		s.requests = cfg.Metrics.NewCounter(
			"eso_vaultwarden_provider_requests_total",
			"Secret requests by store and HTTP status code.",
			"store", "code",
		)
	}
	return s
}

// APIHandler serves the secret API. Every other path is a 400 and not Go's 404,
// which External Secrets would read as "the secret does not exist".
func (s *Server) APIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/secret", s.handleSecret)
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusBadRequest, errorResponse{"unknown path: only /v1/secret is served"})
	})
	return mux
}

// OpsHandler serves health checks and metrics. It exposes no secret data and
// needs no authentication.
func (s *Server) OpsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if reason := s.notReady(); reason != "" {
			http.Error(w, reason, http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	if s.cfg.Metrics != nil {
		mux.Handle("/metrics", s.cfg.Metrics.Handler())
	}
	return mux
}

// notReady returns why the vault copy cannot be served, or "" if it can.
func (s *Server) notReady() string {
	if s.cfg.Vault.Snapshot() == nil {
		return "the vault has not been synced yet"
	}
	if s.cfg.MaxStale > 0 && time.Since(s.cfg.Vault.LastVerified()) > s.cfg.MaxStale {
		return "the copy of the vault is too old; Vaultwarden cannot be reached"
	}
	return ""
}

type secretResponse struct {
	Value any `json:"value"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func (s *Server) handleSecret(w http.ResponseWriter, r *http.Request) {
	store := ""
	status, body := s.secret(r, &store)
	if s.requests != nil {
		s.requests.Inc(store, strconv.Itoa(status))
	}

	q := r.URL.Query()
	level := slog.LevelDebug
	if status != http.StatusOK {
		level = slog.LevelInfo
	}
	attrs := []any{"status", status, "store", store, "key", q.Get("key"), "property", q.Get("property"), "namespace", q.Get("namespace")}
	if e, ok := body.(errorResponse); ok {
		attrs = append(attrs, "reason", e.Error)
	}
	s.cfg.Logger.Log(r.Context(), level, "secret request", attrs...)

	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="eso-vaultwarden-provider"`)
	}
	writeJSON(w, status, body)
}

// writeJSON sends an answer of the secret API.
func writeJSON(w http.ResponseWriter, status int, body any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// secret answers one request. It sets *storeName as soon as the caller is
// authenticated, for logging and metrics.
func (s *Server) secret(r *http.Request, storeName *string) (int, any) {
	if r.Method != http.MethodGet {
		return http.StatusMethodNotAllowed, errorResponse{"only GET is supported"}
	}

	token, ok := bearerToken(r)
	if !ok {
		return http.StatusUnauthorized, errorResponse{"missing bearer token"}
	}
	pol := s.cfg.Policy()
	if pol == nil {
		return http.StatusServiceUnavailable, errorResponse{"no policy loaded"}
	}
	store, ok := pol.Authenticate(token)
	if !ok {
		return http.StatusUnauthorized, errorResponse{"unknown token"}
	}
	*storeName = store.Name

	// r.URL.Query would drop what it cannot read, and a request that lost its
	// property would get the whole item. The error quotes the query, so it is
	// not passed on.
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return http.StatusBadRequest, errorResponse{"the query cannot be read; percent-encode special characters"}
	}
	// A parameter given twice has no single meaning. Refusing it also means
	// a value can never be overridden by a second copy smuggled into the
	// URL.
	for _, name := range []string{"key", "property", "namespace"} {
		if len(q[name]) > 1 {
			return http.StatusBadRequest, errorResponse{"the \"" + name + "\" parameter is given more than once"}
		}
	}
	key := q.Get("key")
	if key == "" {
		return http.StatusBadRequest, errorResponse{`the "key" parameter is required`}
	}
	property := q.Get("property")
	namespace := q.Get("namespace")
	scope := store.Scope(namespace)
	if namespace == "" && scope.Empty() && store.HasNamespacedGrants() {
		// Every grant of this store depends on the namespace. Without one
		// the answer would be "no such item" for everything, which hides a
		// store URL that lost its namespace parameter.
		return http.StatusBadRequest, errorResponse{`the request carries no namespace, and every grant of this store is limited to namespaces; add "&namespace={{ .remoteRef.namespace }}" to the store's URL`}
	}

	if reason := s.notReady(); reason != "" {
		return http.StatusServiceUnavailable, errorResponse{reason}
	}

	a := lookup(s.cfg.Vault.Snapshot(), scope, key, property)
	if a.unsure != "" && !scope.Empty() {
		// The item or the property may have been added since the last check.
		// Refresh is rate limited, so repeated misses do not hammer
		// Vaultwarden.
		if err := s.cfg.Vault.Refresh(r.Context()); err != nil {
			// Not being able to ask is not the same as "does not exist".
			return http.StatusServiceUnavailable, errorResponse{a.unsure}
		}
		if reason := s.notReady(); reason != "" {
			return http.StatusServiceUnavailable, errorResponse{reason}
		}
		a = lookup(s.cfg.Vault.Snapshot(), scope, key, property)
	}
	return a.status, a.body
}

// answer is what one look at the copy of the vault gives.
type answer struct {
	status int
	body   any
	// unsure is set when the copy lacks what was asked for, which may have been
	// added since the last check. It is the error if Vaultwarden cannot be
	// asked.
	unsure string
}

// lookup answers a request from one snapshot. An answer that is unsure holds
// only once Vaultwarden was asked.
func lookup(snap *vault.Snapshot, scope policy.Scope, key, property string) answer {
	matches := find(snap, scope, key)
	switch {
	case len(matches) == 0:
		a := answer{
			status: http.StatusNotFound,
			body:   errorResponse{"no such item"},
			unsure: "the item is not in the copy of the vault, and Vaultwarden could not be asked whether it exists",
		}
		if reason := undecided(snap, scope); reason != "" {
			a.status, a.body = http.StatusServiceUnavailable, errorResponse{reason}
		}
		return a
	case len(matches) > 1:
		return answer{status: http.StatusConflict, body: errorResponse{"more than one item has that name; use the item id as the key"}}
	}
	item := matches[0]

	if property == "" {
		return answer{status: http.StatusOK, body: secretResponse{Value: item.Values()}}
	}
	value, ok := item.Property(property)
	if !ok {
		return answer{
			status: http.StatusNotFound,
			body:   errorResponse{"the item has no such property"},
			unsure: "the item has no such property in the copy of the vault, and Vaultwarden could not be asked whether it has one now",
		}
	}
	return answer{status: http.StatusOK, body: secretResponse{Value: value}}
}

// find returns the items in scope that the key addresses: the item with that
// id if there is one, otherwise every item with exactly that name.
func find(snap *vault.Snapshot, scope policy.Scope, key string) []*vault.Item {
	if snap == nil {
		return nil
	}
	if item, ok := snap.ByID(key); ok && scope.Allows(item.OrganizationID, item.CollectionIDs) {
		return []*vault.Item{item}
	}
	var out []*vault.Item
	for _, item := range snap.Items {
		if item.Name == key && scope.Allows(item.OrganizationID, item.CollectionIDs) {
			out = append(out, item)
		}
	}
	return out
}

// undecided returns why a lookup that found nothing cannot be answered with
// "no such item", or "" if it can. Parts of the vault that could not be
// decrypted have no names, so the wanted item may be among them. Only what
// lies inside the caller's scope counts; anything else must stay invisible.
func undecided(snap *vault.Snapshot, scope policy.Scope) string {
	if snap == nil {
		return ""
	}
	for _, sk := range snap.Skipped {
		if scope.Allows(sk.OrganizationID, sk.CollectionIDs) {
			return "the item was not found, but an item this store may read could not be decrypted and may be the one asked for; see the provider's log"
		}
	}
	for _, org := range snap.LockedOrganizations {
		if scope.CoversOrganization(org) {
			return "the item was not found, but an organization this store may read is locked: confirm the service account's membership in Vaultwarden"
		}
	}
	return ""
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const prefix = "bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	token := strings.TrimSpace(h[len(prefix):])
	return token, token != ""
}
