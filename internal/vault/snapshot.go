package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/bwcrypto"
)

// Wire types for GET /api/sync. Only the fields the provider needs are listed.

type syncResponse struct {
	Profile syncProfile  `json:"profile"`
	Ciphers []syncCipher `json:"ciphers"`
}

type syncProfile struct {
	ID            string             `json:"id"`
	Email         string             `json:"email"`
	Key           string             `json:"key"`
	PrivateKey    string             `json:"privateKey"`
	Organizations []syncOrganization `json:"organizations"`
}

type syncOrganization struct {
	ID   string  `json:"id"`
	Name string  `json:"name"`
	Key  *string `json:"key"`
}

type syncCipher struct {
	ID             string   `json:"id"`
	OrganizationID *string  `json:"organizationId"`
	CollectionIDs  []string `json:"collectionIds"`
	Type           int      `json:"type"`
	Key            *string  `json:"key"`
	Name           *string  `json:"name"`
	Notes          *string  `json:"notes"`
	DeletedDate    *string  `json:"deletedDate"`
	ViewPassword   *bool    `json:"viewPassword"`

	Login *struct {
		Username *string `json:"username"`
		Password *string `json:"password"`
		TOTP     *string `json:"totp"`
		URIs     []struct {
			URI *string `json:"uri"`
		} `json:"uris"`
	} `json:"login"`
	SSHKey *struct {
		PrivateKey     *string `json:"privateKey"`
		PublicKey      *string `json:"publicKey"`
		KeyFingerprint *string `json:"keyFingerprint"`
	} `json:"sshKey"`
	// Card and identity items are flat objects of encrypted strings; they are
	// decoded generically so every attribute is served under its own name.
	Card     map[string]json.RawMessage `json:"card"`
	Identity map[string]json.RawMessage `json:"identity"`

	Fields []struct {
		Type  int     `json:"type"`
		Name  *string `json:"name"`
		Value *string `json:"value"`
	} `json:"fields"`
}

// ItemType is the kind of a vault item.
type ItemType int

// Item types defined by the protocol.
const (
	TypeLogin      ItemType = 1
	TypeSecureNote ItemType = 2
	TypeCard       ItemType = 3
	TypeIdentity   ItemType = 4
	TypeSSHKey     ItemType = 5
)

// fieldTypeLinked marks a custom field that only points at a built-in
// attribute and has no value of its own.
const fieldTypeLinked = 3

// fieldTypeHidden marks a custom field whose value clients mask like a
// password.
const fieldTypeHidden = 1

// Item is a decrypted vault item.
type Item struct {
	ID string
	// OrganizationID is empty for an item in the account's personal vault.
	OrganizationID string
	// CollectionIDs lists the collections the item is in, as far as the
	// account can see them.
	CollectionIDs []string
	Type          ItemType
	Name          string

	// builtin holds the item's standard attributes, such as "username" and
	// "password" for a login. custom holds its custom fields by name.
	builtin map[string]string
	custom  map[string]string
}

// CustomFieldPrefix addresses a custom field explicitly. It is needed only
// when a custom field has the same name as a standard attribute.
const CustomFieldPrefix = "fields."

// Property returns one value of the item. Standard attributes take precedence
// over custom fields of the same name; the prefix "fields." selects a custom
// field explicitly.
func (it *Item) Property(name string) (string, bool) {
	if rest, ok := strings.CutPrefix(name, CustomFieldPrefix); ok {
		v, ok := it.custom[rest]
		return v, ok
	}
	if v, ok := it.builtin[name]; ok {
		return v, true
	}
	v, ok := it.custom[name]
	return v, ok
}

// Values returns all values of the item as one flat map. Standard attributes
// take precedence over custom fields of the same name.
func (it *Item) Values() map[string]string {
	out := make(map[string]string, len(it.builtin)+len(it.custom))
	for k, v := range it.custom {
		out[k] = v
	}
	for k, v := range it.builtin {
		out[k] = v
	}
	return out
}

// PropertyNames returns the names Values would contain, sorted.
func (it *Item) PropertyNames() []string {
	vals := it.Values()
	names := make([]string, 0, len(vals))
	for k := range vals {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Snapshot is the decrypted state of the vault at one point in time. It is
// immutable once built.
type Snapshot struct {
	// FetchedAt is when the data was downloaded.
	FetchedAt time.Time
	// Items are all items that could be decrypted, excluding the trash.
	Items []*Item
	// Undecryptable counts items that were skipped because they could not be
	// decrypted, for example because they use an unsupported encryption type.
	Undecryptable int
	// UndecryptableIDs lists the ids of the skipped items, for logging.
	UndecryptableIDs []string
	// LockedOrganizations lists organizations whose key could not be
	// unwrapped, typically because the membership is not confirmed yet.
	LockedOrganizations []string
	// Skipped describes the items counted in Undecryptable. Their names are
	// unknown, so a lookup that finds nothing cannot rule out that it meant
	// one of them.
	Skipped []SkippedItem

	byID map[string]*Item
}

// SkippedItem is what is known about an item that could not be decrypted.
type SkippedItem struct {
	ID string
	// OrganizationID is empty for an item in the personal vault.
	OrganizationID string
	CollectionIDs  []string
}

// ByID returns the item with the given id.
func (s *Snapshot) ByID(id string) (*Item, bool) {
	it, ok := s.byID[strings.ToLower(id)]
	return it, ok
}

// decryptVault turns a sync response into a Snapshot. A failure to decrypt one
// organization key or one item never fails the whole sync: the affected items
// are skipped and counted instead.
func decryptVault(raw *syncResponse, keys *accountKeys) *Snapshot {
	snap := &Snapshot{FetchedAt: time.Now(), byID: make(map[string]*Item, len(raw.Ciphers))}

	orgKeys := make(map[string]bwcrypto.SymmetricKey, len(raw.Profile.Organizations))
	for _, org := range raw.Profile.Organizations {
		if org.Key == nil || *org.Key == "" {
			snap.LockedOrganizations = append(snap.LockedOrganizations, org.ID)
			continue
		}
		k, err := keys.privateKey.DecryptOrganizationKey(*org.Key)
		if err != nil {
			snap.LockedOrganizations = append(snap.LockedOrganizations, org.ID)
			continue
		}
		orgKeys[org.ID] = k
	}

	for i := range raw.Ciphers {
		c := &raw.Ciphers[i]
		if c.DeletedDate != nil && *c.DeletedDate != "" {
			continue // in the trash
		}
		key := keys.userKey
		orgID := ""
		if c.OrganizationID != nil && *c.OrganizationID != "" {
			orgID = *c.OrganizationID
			k, ok := orgKeys[orgID]
			if !ok {
				snap.skip(c, orgID)
				continue
			}
			key = k
		}
		item, err := decryptCipher(c, key)
		if err != nil {
			snap.skip(c, orgID)
			continue
		}
		item.OrganizationID = orgID
		snap.Items = append(snap.Items, item)
		snap.byID[strings.ToLower(item.ID)] = item
	}
	return snap
}

func (s *Snapshot) skip(c *syncCipher, orgID string) {
	s.Undecryptable++
	s.UndecryptableIDs = append(s.UndecryptableIDs, c.ID)
	s.Skipped = append(s.Skipped, SkippedItem{
		ID:             c.ID,
		OrganizationID: orgID,
		CollectionIDs:  append([]string(nil), c.CollectionIDs...),
	})
}

var errEmptyName = errors.New("vault: item has no name")

// decryptCipher decrypts one item with the key of its owner (the user key for
// personal items, the organization key otherwise). If the item carries its own
// key, that key is unwrapped first and used for the item's fields.
func decryptCipher(c *syncCipher, ownerKey bwcrypto.SymmetricKey) (*Item, error) {
	key := ownerKey
	if c.Key != nil && *c.Key != "" {
		raw, err := ownerKey.DecryptString(*c.Key)
		if err != nil {
			return nil, fmt.Errorf("item key: %w", err)
		}
		if key, err = bwcrypto.NewSymmetricKey(raw); err != nil {
			return nil, fmt.Errorf("item key: %w", err)
		}
	}
	// dec decrypts an optional encrypted string. A null or empty value is
	// reported as absent rather than as an error.
	dec := func(s *string) (string, bool, error) {
		if s == nil || *s == "" {
			return "", false, nil
		}
		pt, err := key.DecryptString(*s)
		if err != nil {
			return "", false, err
		}
		return string(pt), true, nil
	}

	item := &Item{
		ID:            c.ID,
		CollectionIDs: append([]string(nil), c.CollectionIDs...),
		Type:          ItemType(c.Type),
		builtin:       map[string]string{},
		custom:        map[string]string{},
	}
	set := func(name string, s *string) error {
		v, ok, err := dec(s)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if ok {
			item.builtin[name] = v
		}
		return nil
	}

	name, ok, err := dec(c.Name)
	if err != nil {
		return nil, fmt.Errorf("name: %w", err)
	}
	if !ok {
		return nil, errEmptyName
	}
	item.Name = name
	item.builtin["name"] = name
	if err := set("notes", c.Notes); err != nil {
		return nil, err
	}

	// A collection can be shared with "hide passwords". The server still
	// sends the data and expects clients to withhold it; honour that.
	canViewPassword := c.ViewPassword == nil || *c.ViewPassword

	if l := c.Login; l != nil {
		if err := set("username", l.Username); err != nil {
			return nil, err
		}
		if canViewPassword {
			if err := set("password", l.Password); err != nil {
				return nil, err
			}
			if err := set("totp", l.TOTP); err != nil {
				return nil, err
			}
		}
		if len(l.URIs) > 0 {
			if err := set("uri", l.URIs[0].URI); err != nil {
				return nil, err
			}
		}
	}
	if k := c.SSHKey; k != nil {
		if canViewPassword {
			if err := set("privateKey", k.PrivateKey); err != nil {
				return nil, err
			}
		}
		if err := set("publicKey", k.PublicKey); err != nil {
			return nil, err
		}
		if err := set("fingerprint", k.KeyFingerprint); err != nil {
			return nil, err
		}
	}
	for _, group := range []map[string]json.RawMessage{c.Card, c.Identity} {
		for attr, rawValue := range group {
			var s *string
			if json.Unmarshal(rawValue, &s) != nil {
				continue // not a string attribute
			}
			if !canViewPassword && (attr == "number" || attr == "code") {
				continue
			}
			if err := set(attr, s); err != nil {
				return nil, err
			}
		}
	}

	for _, f := range c.Fields {
		if f.Type == fieldTypeLinked {
			continue
		}
		if f.Type == fieldTypeHidden && !canViewPassword {
			continue // a hidden field is a password as far as "hide passwords" goes
		}
		fname, ok, err := dec(f.Name)
		if err != nil {
			return nil, fmt.Errorf("custom field name: %w", err)
		}
		if !ok {
			continue
		}
		val, _, err := dec(f.Value)
		if err != nil {
			return nil, fmt.Errorf("custom field %q: %w", fname, err)
		}
		if _, dup := item.custom[fname]; dup {
			continue // first field of a name wins, as in the official CLI
		}
		item.custom[fname] = val
	}
	return item, nil
}

// NewItem builds an Item from already decrypted values. It is meant for tests
// and for callers that assemble snapshots from another source.
func NewItem(id, organizationID string, collectionIDs []string, typ ItemType, name string, builtin, custom map[string]string) *Item {
	it := &Item{
		ID:             id,
		OrganizationID: organizationID,
		CollectionIDs:  append([]string(nil), collectionIDs...),
		Type:           typ,
		Name:           name,
		builtin:        map[string]string{"name": name},
		custom:         map[string]string{},
	}
	for k, v := range builtin {
		it.builtin[k] = v
	}
	for k, v := range custom {
		it.custom[k] = v
	}
	return it
}

// NewSnapshot builds a Snapshot from decrypted items.
func NewSnapshot(fetchedAt time.Time, items ...*Item) *Snapshot {
	s := &Snapshot{FetchedAt: fetchedAt, Items: items, byID: make(map[string]*Item, len(items))}
	for _, it := range items {
		s.byID[strings.ToLower(it.ID)] = it
	}
	return s
}
