// Package policy decides which vault items a caller may read.
//
// A policy file lists stores. A store stands for one SecretStore or
// ClusterSecretStore in Kubernetes: it has a bearer token that identifies the
// caller and a list of grants that say what that caller may read. Everything
// that is not granted is denied, and a denied item is indistinguishable from a
// missing one.
//
// The file is YAML (JSON works too, since JSON is valid YAML):
//
//	stores:
//	  - name: payments
//	    tokenHash: "sha256:<hex SHA-256 of the token>"
//	    grants:
//	      - organizations:
//	          - id: "<organization id>"
//	            collections: ["<collection id>"]
//	  - name: platform
//	    tokenFile: /etc/eso-vaultwarden-provider/tokens/platform
//	    grants:
//	      - namespaces: ["platform-*"]
//	        personal: true
//	        organizations:
//	          - id: "<organization id>"
//	            collections: ["*"]
package policy

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/secretfile"
)

// MinTokenLength is the shortest token accepted from a token file. Tokens are
// expected to be random, for example the output of "openssl rand -hex 32".
const MinTokenLength = 32

// Wildcard grants every collection of an organization.
const Wildcard = "*"

// File is the on-disk form of a policy.
type File struct {
	Stores []StoreSpec `yaml:"stores" json:"stores"`
}

// StoreSpec describes one caller.
type StoreSpec struct {
	// Name identifies the store in logs and metrics.
	Name string `yaml:"name" json:"name"`
	// TokenHash is "sha256:" followed by the hex SHA-256 of the bearer token.
	// It is safe to keep in Git as long as the token is random.
	TokenHash string `yaml:"tokenHash,omitempty" json:"tokenHash,omitempty"`
	// TokenFile is a file holding the bearer token itself. A relative path is
	// resolved against the directory of the policy file.
	TokenFile string `yaml:"tokenFile,omitempty" json:"tokenFile,omitempty"`
	// Grants list what the store may read. A request is allowed what the
	// union of all grants that apply to its namespace allows.
	Grants []Grant `yaml:"grants" json:"grants"`
}

// Grant allows reading part of the vault.
type Grant struct {
	// Namespaces restricts the grant to requests that carry one of these
	// Kubernetes namespaces. Entries may use the wildcards "*" (any run of
	// characters) and "?" (one character), for example "team-*". A grant
	// without the key applies to every request, with or without a namespace.
	// The key must not be present but empty, and no entry may be empty: that
	// is what is left when the last entry is deleted or commented out, and
	// reading it as "every namespace" would silently widen the grant.
	Namespaces []string `yaml:"namespaces,omitempty" json:"namespaces,omitempty"`
	// Personal allows the items in the service account's personal vault.
	Personal bool `yaml:"personal,omitempty" json:"personal,omitempty"`
	// Organizations allows items owned by organizations.
	Organizations []OrganizationGrant `yaml:"organizations,omitempty" json:"organizations,omitempty"`
}

// UnmarshalYAML decodes a grant on its own. That gives each grant its own count
// against the library's limit on aliases, so that many stores can share a large
// list of grants. It also repeats, as a second lock, what checkDocument found
// before: unknown keys are errors, and so is a "namespaces" key without entries,
// which would otherwise read as "no restriction".
func (g *Grant) UnmarshalYAML(node *yaml.Node) error {
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if name, _ := keyName(key); name != "namespaces" && key.Value != "namespaces" {
			continue
		}
		if value.Kind != yaml.SequenceNode || len(value.Content) == 0 {
			return errors.New(listsNothing)
		}
	}
	type plain Grant // drops the method, so Load does not recurse
	return node.Load((*plain)(g), yaml.WithV3Defaults(), yaml.WithKnownFields())
}

// namespacePattern is what a namespaces entry may consist of: the characters
// of a Kubernetes namespace name plus the wildcards "*" and "?". Brackets are
// left out on purpose: path.Match would accept them, but with rules ("[^a]"
// negates, "[!a]" does not) that invite mistakes in an access rule.
var namespacePattern = regexp.MustCompile(`^[a-z0-9*?-]+$`)

// idPattern is the form of an organization or collection id (a UUID, compared
// in lower case). Checking it turns a pasted name or a placeholder left in the
// file into an error at load time instead of a grant that never matches.
var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// OrganizationGrant allows items of one organization.
type OrganizationGrant struct {
	// ID is the organization id.
	ID string `yaml:"id" json:"id"`
	// Collections lists collection ids, or the single entry "*" for every
	// collection the service account can see in the organization.
	Collections []string `yaml:"collections" json:"collections"`
}

// UnmarshalYAML decodes an organization grant on its own, for the same reasons
// as that of Grant.
func (o *OrganizationGrant) UnmarshalYAML(node *yaml.Node) error {
	type plain OrganizationGrant
	return node.Load((*plain)(o), yaml.WithV3Defaults(), yaml.WithKnownFields())
}

// Policy is a validated, immutable policy.
type Policy struct {
	stores []*Store
}

// Store is one authenticated caller.
type Store struct {
	// Name of the store as given in the policy file.
	Name string

	tokenHash [sha256.Size]byte
	grants    []Grant
}

// Load reads and validates the policy file at path.
func Load(file string) (*Policy, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return Parse(data, filepath.Dir(file))
}

// Parse validates a policy. baseDir resolves relative tokenFile entries.
func Parse(data []byte, baseDir string) (*Policy, error) {
	f, err := decode(data)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if len(f.Stores) == 0 {
		return nil, errors.New("policy: no stores defined")
	}

	p := &Policy{}
	names := map[string]bool{}
	hashes := map[[sha256.Size]byte]string{}
	for i, spec := range f.Stores {
		if spec.Name == "" {
			return nil, fmt.Errorf("policy: store #%d has no name", i+1)
		}
		if names[spec.Name] {
			return nil, fmt.Errorf("policy: store %q is defined twice", spec.Name)
		}
		names[spec.Name] = true

		hash, err := tokenHash(spec, baseDir)
		if err != nil {
			return nil, fmt.Errorf("policy: store %q: %w", spec.Name, err)
		}
		if other, dup := hashes[hash]; dup {
			return nil, fmt.Errorf("policy: stores %q and %q share a token", other, spec.Name)
		}
		hashes[hash] = spec.Name

		grants, err := normalizeGrants(spec.Grants)
		if err != nil {
			return nil, fmt.Errorf("policy: store %q: %w", spec.Name, err)
		}
		p.stores = append(p.stores, &Store{Name: spec.Name, tokenHash: hash, grants: grants})
	}
	return p, nil
}

// decode reads the first YAML document of a policy. An empty one has no stores.
func decode(data []byte) (f File, err error) {
	var doc yaml.Node
	switch err := yaml.NewDecoder(bytes.NewReader(data)).Decode(&doc); {
	case errors.Is(err, io.EOF):
		return f, nil
	case err != nil:
		return f, syntaxError(err)
	}
	if err := checkDocument(&doc); err != nil {
		return f, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return f, decodeError(err)
	}
	return f, nil
}

func tokenHash(spec StoreSpec, baseDir string) (hash [sha256.Size]byte, err error) {
	switch {
	case spec.TokenHash != "" && spec.TokenFile != "":
		return hash, errors.New("set either tokenHash or tokenFile, not both")
	case spec.TokenHash != "":
		hexPart, ok := strings.CutPrefix(spec.TokenHash, "sha256:")
		raw, decErr := hex.DecodeString(hexPart)
		if !ok || decErr != nil || len(raw) != sha256.Size {
			return hash, errors.New(`tokenHash must be "sha256:" followed by 64 hex digits`)
		}
		copy(hash[:], raw)
		return hash, nil
	case spec.TokenFile != "":
		file := spec.TokenFile
		if !filepath.IsAbs(file) {
			file = filepath.Join(baseDir, file)
		}
		data, readErr := secretfile.Read(file)
		if readErr != nil {
			return hash, fmt.Errorf("tokenFile: %w", readErr)
		}
		token := strings.TrimSpace(string(data))
		if len(token) < MinTokenLength {
			return hash, fmt.Errorf("tokenFile: token is shorter than %d characters", MinTokenLength)
		}
		return sha256.Sum256([]byte(token)), nil
	default:
		return hash, errors.New("needs a tokenHash or a tokenFile")
	}
}

func normalizeGrants(in []Grant) ([]Grant, error) {
	if len(in) == 0 {
		return nil, errors.New("has no grants")
	}
	out := make([]Grant, 0, len(in))
	for i, g := range in {
		n := Grant{Personal: g.Personal}
		if g.Namespaces != nil && len(g.Namespaces) == 0 {
			// The decoder dropped every entry. checkDocument refuses such a
			// list; this is the second lock.
			return nil, fmt.Errorf("grant #%d: %s", i+1, listsNothing)
		}
		for _, ns := range g.Namespaces {
			if ns == "" {
				return nil, fmt.Errorf("grant #%d: empty namespace pattern", i+1)
			}
			if !namespacePattern.MatchString(ns) {
				return nil, fmt.Errorf(`grant #%d: bad namespace pattern %q: use lower-case letters, digits, "-" and the wildcards "*" and "?"`, i+1, ns)
			}
			n.Namespaces = append(n.Namespaces, ns)
		}
		if !g.Personal && len(g.Organizations) == 0 {
			return nil, fmt.Errorf("grant #%d: grants nothing; set personal or organizations", i+1)
		}
		for _, org := range g.Organizations {
			id := strings.ToLower(strings.TrimSpace(org.ID))
			if id == "" {
				return nil, fmt.Errorf("grant #%d: organization without id", i+1)
			}
			if id == Wildcard {
				return nil, fmt.Errorf("grant #%d: organizations must be named by id; a wildcard is not accepted", i+1)
			}
			if !idPattern.MatchString(id) {
				return nil, fmt.Errorf("grant #%d: organization id %q is not an id; copy it from the web vault's address bar (it looks like 0a1b2c3d-1111-2222-3333-444455556666)", i+1, org.ID)
			}
			if len(org.Collections) == 0 {
				return nil, fmt.Errorf(`grant #%d: organization %s: list collection ids, or ["*"] for all`, i+1, id)
			}
			cols := make([]string, 0, len(org.Collections))
			for _, c := range org.Collections {
				c = strings.ToLower(strings.TrimSpace(c))
				if c == "" {
					return nil, fmt.Errorf("grant #%d: organization %s: empty collection id", i+1, id)
				}
				if c == Wildcard && len(org.Collections) > 1 {
					return nil, fmt.Errorf(`grant #%d: organization %s: "*" cannot be combined with collection ids`, i+1, id)
				}
				if c != Wildcard && !idPattern.MatchString(c) {
					return nil, fmt.Errorf(`grant #%d: organization %s: collection id %q is not an id; copy it from the web vault's address bar, or use "*" for all`, i+1, id, c)
				}
				cols = append(cols, c)
			}
			n.Organizations = append(n.Organizations, OrganizationGrant{ID: id, Collections: cols})
		}
		out = append(out, n)
	}
	return out, nil
}

// HashToken returns the tokenHash value for a token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Authenticate returns the store the bearer token belongs to. The comparison
// takes the same time whether or not, and where, a store matches.
func (p *Policy) Authenticate(token string) (*Store, bool) {
	sum := sha256.Sum256([]byte(token))
	var found *Store
	for _, s := range p.stores {
		if subtle.ConstantTimeCompare(sum[:], s.tokenHash[:]) == 1 {
			found = s
		}
	}
	return found, found != nil
}

// StoreNames returns the names of all stores, in file order.
func (p *Policy) StoreNames() []string {
	names := make([]string, len(p.stores))
	for i, s := range p.stores {
		names[i] = s.Name
	}
	return names
}

// Scope is what one request may read.
type Scope struct {
	personal bool
	// orgs maps an organization id to the allowed collection ids. A nil set
	// means every collection.
	orgs map[string]map[string]bool
}

// Scope returns what a request from the given Kubernetes namespace may read.
// namespace is empty when the request carries none; only grants without a
// namespace restriction apply then.
func (s *Store) Scope(namespace string) Scope {
	sc := Scope{orgs: map[string]map[string]bool{}}
	for _, g := range s.grants {
		if !g.appliesTo(namespace) {
			continue
		}
		sc.personal = sc.personal || g.Personal
		for _, org := range g.Organizations {
			set, seen := sc.orgs[org.ID]
			if seen && set == nil {
				continue // already unrestricted
			}
			if len(org.Collections) == 1 && org.Collections[0] == Wildcard {
				sc.orgs[org.ID] = nil
				continue
			}
			if set == nil {
				set = map[string]bool{}
				sc.orgs[org.ID] = set
			}
			for _, c := range org.Collections {
				set[c] = true
			}
		}
	}
	return sc
}

func (g Grant) appliesTo(namespace string) bool {
	if len(g.Namespaces) == 0 {
		return true
	}
	if namespace == "" {
		return false
	}
	for _, pattern := range g.Namespaces {
		if ok, _ := path.Match(pattern, namespace); ok {
			return true
		}
	}
	return false
}

// HasNamespacedGrants reports whether any grant of the store is limited to
// certain namespaces. Such a store expects every request to carry one.
func (s *Store) HasNamespacedGrants() bool {
	for _, g := range s.grants {
		if len(g.Namespaces) > 0 {
			return true
		}
	}
	return false
}

// CoversOrganization reports whether the scope allows anything in the given
// organization.
func (sc Scope) CoversOrganization(organizationID string) bool {
	_, ok := sc.orgs[strings.ToLower(organizationID)]
	return ok
}

// Empty reports whether the scope allows nothing at all.
func (sc Scope) Empty() bool { return !sc.personal && len(sc.orgs) == 0 }

// Allows reports whether an item may be read. organizationID is empty for an
// item in the personal vault.
func (sc Scope) Allows(organizationID string, collectionIDs []string) bool {
	if organizationID == "" {
		return sc.personal
	}
	set, ok := sc.orgs[strings.ToLower(organizationID)]
	if !ok {
		return false
	}
	if set == nil {
		return true
	}
	for _, c := range collectionIDs {
		if set[strings.ToLower(c)] {
			return true
		}
	}
	return false
}
