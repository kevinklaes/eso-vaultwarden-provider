// Command eso-vaultwarden-provider serves secrets from a Vaultwarden (or
// Bitwarden-compatible) vault to the External Secrets Operator's webhook
// provider.
//
// It signs in to Vaultwarden as one service account, keeps a decrypted copy of
// that account's vault in memory and answers requests for single items,
// limited by a policy file. See the README for how to deploy it.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/metrics"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/policy"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/secretfile"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/server"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/vault"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const defaultCredentialsDir = "/etc/eso-vaultwarden-provider/credentials"

type options struct {
	vaultwardenURL   string // can hold a login: never print it
	vaultwardenHost  string // scheme and host of vaultwardenURL, for the log
	credentialsDir   string
	caFile           string
	allowHTTP        bool
	policyFile       string
	policyReload     time.Duration
	listenAddr       string
	opsListenAddr    string
	tlsCertFile      string
	tlsKeyFile       string
	checkInterval    time.Duration
	fullSyncInterval time.Duration
	maxStale         time.Duration
	requestTimeout   time.Duration
	maxKDFMemoryMiB  int
	maxResponseMiB   int
	logLevel         string
	logFormat        string
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hash-token" {
		os.Exit(hashToken(os.Stdin, os.Stdout, os.Stderr))
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// hashToken reads a token from standard input and prints the tokenHash value
// to put in the policy file.
func hashToken(in io.Reader, out, errOut io.Writer) int {
	data, err := io.ReadAll(io.LimitReader(in, 1<<16))
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 1
	}
	token := strings.TrimSpace(string(data))
	if len(token) < policy.MinTokenLength {
		fmt.Fprintf(errOut, "error: the token is shorter than %d characters; generate one with: openssl rand -hex 32\n", policy.MinTokenLength)
		return 1
	}
	fmt.Fprintln(out, policy.HashToken(token))
	return 0
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// printableFlagError matches the errors of the flag package that name a flag
// and, at most, a plain value. Its other errors repeat text that can hold the
// Vaultwarden URL and the login in it.
var printableFlagError = regexp.MustCompile(`^(?:` +
	`flag provided but not defined: -[A-Za-z][A-Za-z0-9_-]*|` +
	`flag needs an argument: -[a-z-]+|` +
	`invalid (?:value "[A-Za-z0-9.+-]*" for flag|boolean value "[A-Za-z0-9.+-]*" for) -[a-z-]+: (?:parse error|value out of range)` +
	`)$`)

// flagError returns the error to print for err, which fs.Parse(args) returned.
func flagError(fs *flag.FlagSet, args []string, err error) error {
	if errors.Is(err, flag.ErrHelp) || printableFlagError.MatchString(err.Error()) {
		return err
	}
	n := len(args) - fs.NArg()
	if strings.HasPrefix(err.Error(), "bad flag syntax") {
		n++ // the only error that leaves its argument in place
	}
	return fmt.Errorf("argument %d is not valid; write flags as --name=value", n)
}

// textValue is the value of a text flag while the arguments are parsed. It
// refuses a value that starts with "--": that is the next flag, taken for the
// value that was forgotten.
type textValue struct {
	flag.Value
	name      string
	forgotten *string // set to name when a value is refused
}

func (v textValue) Set(value string) error {
	if strings.HasPrefix(value, "--") {
		*v.forgotten = v.name
		return errors.New("no value")
	}
	return v.Value.Set(value)
}

// parse is fs.Parse with errors that can be printed, and with a textValue for
// every text flag.
func parse(fs *flag.FlagSet, args []string) error {
	var forgotten string
	fs.VisitAll(func(f *flag.Flag) {
		if g, ok := f.Value.(flag.Getter); ok {
			if _, isText := g.Get().(string); isText {
				f.Value = textValue{f.Value, f.Name, &forgotten}
			}
		}
	})
	err := fs.Parse(args)
	fs.VisitAll(func(f *flag.Flag) {
		if v, ok := f.Value.(textValue); ok {
			f.Value = v.Value // the usage text depends on the type
		}
	})
	if forgotten != "" {
		return fmt.Errorf(`--%s has no value: a value cannot start with "--"`, forgotten)
	}
	if err != nil {
		return flagError(fs, args, err)
	}
	return nil
}

func parseFlags(args []string) (*options, error) {
	o := &options{}
	fs := flag.NewFlagSet("eso-vaultwarden-provider", flag.ContinueOnError)
	fs.StringVar(&o.vaultwardenURL, "vaultwarden-url", envOr("VAULTWARDEN_URL", ""), "Root URL of the Vaultwarden server, for example https://vault.example.com (env VAULTWARDEN_URL)")
	fs.Lookup("vaultwarden-url").DefValue = "" // the usage text prints it
	fs.StringVar(&o.credentialsDir, "credentials-dir", envOr("CREDENTIALS_DIR", defaultCredentialsDir), "Directory with the files client-id, client-secret and master-password of the service account (env CREDENTIALS_DIR)")
	fs.Lookup("credentials-dir").DefValue = defaultCredentialsDir // not the variable's value
	fs.StringVar(&o.caFile, "ca-file", envOr("VAULTWARDEN_CA_FILE", ""), "PEM file with the CA that signed the Vaultwarden certificate, if it is not publicly trusted (env VAULTWARDEN_CA_FILE)")
	fs.BoolVar(&o.allowHTTP, "allow-http", false, "Allow a Vaultwarden URL that uses plain http. Without TLS anyone on the network path can read the API key")
	fs.StringVar(&o.policyFile, "policy-file", envOr("POLICY_FILE", "/etc/eso-vaultwarden-provider/policy/policy.yaml"), "Policy file that says which store may read what (env POLICY_FILE)")
	fs.DurationVar(&o.policyReload, "policy-reload-interval", 30*time.Second, "How often the policy file is re-read. 0 disables reloading")
	fs.StringVar(&o.listenAddr, "listen-address", ":8080", "Address of the secret API")
	fs.StringVar(&o.opsListenAddr, "ops-listen-address", ":8081", "Address of the health and metrics endpoints")
	fs.StringVar(&o.tlsCertFile, "tls-cert-file", "", "Serve the secret API over TLS with this certificate")
	fs.StringVar(&o.tlsKeyFile, "tls-key-file", "", "Private key for --tls-cert-file")
	fs.DurationVar(&o.checkInterval, "sync-interval", 60*time.Second, "How often Vaultwarden is asked whether the vault changed")
	fs.DurationVar(&o.fullSyncInterval, "full-sync-interval", 10*time.Minute, "How often the vault is downloaded even without a reported change")
	fs.DurationVar(&o.maxStale, "max-stale", 15*time.Minute, "Stop answering when the vault could not be confirmed with Vaultwarden for this long. 0 answers from the last copy forever")
	fs.DurationVar(&o.requestTimeout, "vaultwarden-timeout", 60*time.Second, "Timeout for one request to Vaultwarden")
	fs.IntVar(&o.maxKDFMemoryMiB, "max-kdf-memory", 256, "Largest Argon2id memory setting, in MiB, accepted from Vaultwarden for the service account. Raise it together with the container's memory limit")
	fs.IntVar(&o.maxResponseMiB, "max-response-size", 64, "Largest response, in MiB, accepted from Vaultwarden. A vault download larger than this is refused")
	fs.StringVar(&o.logLevel, "log-level", envOr("LOG_LEVEL", "info"), "Log level: debug, info, warn or error (env LOG_LEVEL)")
	fs.StringVar(&o.logFormat, "log-format", envOr("LOG_FORMAT", "json"), "Log format: json or text (env LOG_FORMAT)")
	showVersion := fs.Bool("version", false, "Print the version and exit")
	// The flag package prints its errors itself, before flagError can check them.
	fs.SetOutput(io.Discard)
	if err := parse(fs, args); err != nil {
		fs.SetOutput(os.Stderr)
		fs.Usage()
		return nil, err
	}
	if *showVersion {
		fmt.Println(version)
		os.Exit(0)
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument (number %d)", len(args)-fs.NArg()+1)
	}
	if o.vaultwardenURL == "" {
		return nil, errors.New("--vaultwarden-url is required")
	}
	u, err := vault.CheckBaseURL(o.vaultwardenURL)
	if err != nil {
		return nil, fmt.Errorf("--vaultwarden-url %w", err)
	}
	if u.Scheme == "http" && !o.allowHTTP {
		return nil, errors.New("--vaultwarden-url uses plain http; use https, or pass --allow-http if the network path is trusted")
	}
	o.vaultwardenHost = u.Scheme + "://" + u.Host
	if o.maxKDFMemoryMiB < 1 {
		return nil, errors.New("--max-kdf-memory must be at least 1 (MiB)")
	}
	if o.maxResponseMiB < 1 {
		return nil, errors.New("--max-response-size must be at least 1 (MiB)")
	}
	if o.checkInterval <= 0 {
		return nil, errors.New("--sync-interval must be more than 0")
	}
	if o.fullSyncInterval <= 0 {
		return nil, errors.New("--full-sync-interval must be more than 0")
	}
	if o.policyReload < 0 {
		return nil, errors.New("--policy-reload-interval must be 0 (no reloading) or more")
	}
	if o.maxStale < 0 {
		return nil, errors.New("--max-stale must be 0 (no limit) or more")
	}
	if (o.tlsCertFile == "") != (o.tlsKeyFile == "") {
		return nil, errors.New("--tls-cert-file and --tls-key-file must be set together")
	}
	return o, nil
}

func newLogger(level, format string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("--log-level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	switch format {
	case "json":
		return slog.New(slog.NewJSONHandler(os.Stderr, opts)), nil
	case "text":
		return slog.New(slog.NewTextHandler(os.Stderr, opts)), nil
	}
	return nil, fmt.Errorf("--log-format must be json or text, not %q", format)
}

// readCredentials loads the service account's credentials from a directory,
// which in Kubernetes is a mounted Secret.
func readCredentials(dir string) (vault.Credentials, error) {
	read := func(name string) (string, error) {
		data, err := secretfile.Read(filepath.Join(dir, name))
		if err != nil {
			return "", fmt.Errorf("credentials: %s: %w", name, err)
		}
		// Editors and "echo" add a trailing newline; a master password cannot
		// end in one, so trimming it is safe.
		return strings.TrimRight(string(data), "\r\n"), nil
	}
	id, err := read("client-id")
	if err != nil {
		return vault.Credentials{}, err
	}
	secret, err := read("client-secret")
	if err != nil {
		return vault.Credentials{}, err
	}
	password, err := read("master-password")
	if err != nil {
		return vault.Credentials{}, err
	}
	return vault.Credentials{
		ClientID:       strings.TrimSpace(id),
		ClientSecret:   strings.TrimSpace(secret),
		MasterPassword: []byte(password),
	}, nil
}

// loadKeyPair loads the certificate of the secret API. Its errors name the
// flags, not the configured paths.
func loadKeyPair(certFile, keyFile string) (tls.Certificate, error) {
	certPEM, err := secretfile.Read(certFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("--tls-cert-file: %w", err)
	}
	keyPEM, err := secretfile.Read(keyFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("--tls-key-file: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("--tls-cert-file and --tls-key-file: %w", err)
	}
	return pair, nil
}

func newHTTPClient(caFile string, timeout time.Duration) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("--ca-file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--ca-file: no certificate found in %s", caFile)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		// The API never redirects; following one could send the access
		// token to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func run(args []string) error {
	o, err := parseFlags(args)
	if err != nil {
		return err
	}
	logger, err := newLogger(o.logLevel, o.logFormat)
	if err != nil {
		return err
	}
	slog.SetDefault(logger)

	creds, err := readCredentials(o.credentialsDir)
	if err != nil {
		return err
	}
	httpClient, err := newHTTPClient(o.caFile, o.requestTimeout)
	if err != nil {
		return err
	}
	client, err := vault.New(vault.Config{
		BaseURL:     o.vaultwardenURL,
		Credentials: creds,
		HTTPClient:  httpClient,
		UserAgent:   "eso-vaultwarden-provider/" + version,

		MaxKDFMemoryMiB:  o.maxKDFMemoryMiB,
		MaxResponseBytes: int64(o.maxResponseMiB) << 20,
	})
	if err != nil {
		return err
	}

	var current atomic.Pointer[policy.Policy]
	pol, err := policy.Load(o.policyFile)
	if err != nil {
		return err
	}
	current.Store(pol)
	logger.Info("policy loaded", "stores", pol.StoreNames())

	reg := metrics.NewRegistry()
	syncs := reg.NewCounter("eso_vaultwarden_provider_syncs_total", "Vault downloads by result.", "result")
	items := reg.NewGauge("eso_vaultwarden_provider_items", "Items in the decrypted copy of the vault.")
	undecryptable := reg.NewGauge("eso_vaultwarden_provider_undecryptable_items", "Items skipped because they could not be decrypted.")
	lastSync := reg.NewGauge("eso_vaultwarden_provider_last_sync_timestamp_seconds", "Unix time of the last successful vault download.")
	policyErrors := reg.NewCounter("eso_vaultwarden_provider_policy_reload_errors_total", "Failed attempts to reload the policy file.")

	syncer := vault.NewSyncer(client, vault.SyncerConfig{
		CheckInterval:    o.checkInterval,
		FullSyncInterval: o.fullSyncInterval,
		Logger:           logger,
		OnSync: func(snap *vault.Snapshot, err error) {
			if err != nil {
				syncs.Inc("error")
				return
			}
			syncs.Inc("ok")
			items.Set(float64(len(snap.Items)))
			undecryptable.Set(float64(snap.Undecryptable))
			lastSync.Set(float64(snap.FetchedAt.Unix()))
		},
	})

	srv := server.New(server.Config{
		Vault:    syncer,
		Policy:   current.Load,
		MaxStale: o.maxStale,
		Logger:   logger,
		Metrics:  reg,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	api := &http.Server{
		Addr:              o.listenAddr,
		Handler:           srv.APIHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	ops := &http.Server{
		Addr:              o.opsListenAddr,
		Handler:           srv.OpsHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}

	errc := make(chan error, 3)
	apiListener, err := net.Listen("tcp", o.listenAddr)
	if err != nil {
		return err
	}
	opsListener, err := net.Listen("tcp", o.opsListenAddr)
	if err != nil {
		return err
	}
	go func() {
		if o.tlsCertFile != "" {
			pair, err := loadKeyPair(o.tlsCertFile, o.tlsKeyFile)
			if err != nil {
				errc <- err
				return
			}
			api.TLSConfig.Certificates = []tls.Certificate{pair}
			errc <- api.ServeTLS(apiListener, "", "")
			return
		}
		errc <- api.Serve(apiListener)
	}()
	go func() { errc <- ops.Serve(opsListener) }()
	go func() {
		if err := syncer.Run(ctx); err != nil && ctx.Err() == nil {
			errc <- err
		}
	}()
	if o.policyReload > 0 {
		go reloadPolicy(ctx, o.policyFile, o.policyReload, &current, logger, policyErrors)
	}

	logger.Info("started", "version", version, "api", apiListener.Addr().String(), "ops", opsListener.Addr().String(),
		"vaultwarden", o.vaultwardenHost, "api_tls", o.tlsCertFile != "")

	select {
	case <-ctx.Done():
		logger.Info("shutting down")
	case err = <-errc:
		logger.Error("stopping", "error", err)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = api.Shutdown(shutdownCtx)
	_ = ops.Shutdown(shutdownCtx)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// reloadPolicy re-reads the policy file periodically. A file that fails to
// load keeps the previous policy in force, so a typo cannot open or close
// access by accident.
func reloadPolicy(ctx context.Context, file string, every time.Duration, current *atomic.Pointer[policy.Policy], logger *slog.Logger, failures *metrics.Counter) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		pol, err := policy.Load(file)
		if err != nil {
			failures.Inc()
			if !failing {
				logger.Error("policy reload failed, keeping the previous policy", "error", err)
			}
			failing = true
			continue
		}
		if failing {
			logger.Info("policy reload works again")
		}
		failing = false
		current.Store(pol)
	}
}
