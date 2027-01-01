package policy

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"
)

const (
	orgA  = "0a1b2c3d-1111-4222-8333-444455556666"
	orgB  = "0b1b2c3d-1111-4222-8333-444455556666"
	collA = "aaaaaaaa-0000-4000-8000-000000000001"
	collB = "bbbbbbbb-0000-4000-8000-000000000002"

	tokenOne = "token-one-0123456789abcdef0123456789abcdef"
	tokenTwo = "token-two-0123456789abcdef0123456789abcdef"
)

func mustParse(t *testing.T, doc string) *Policy {
	t.Helper()
	p, err := Parse([]byte(doc), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHashToken(t *testing.T) {
	// SHA-256("abc"), a published test vector.
	const want = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := HashToken("abc"); got != want {
		t.Errorf("HashToken = %s", got)
	}
}

func TestAuthenticate(t *testing.T) {
	p := mustParse(t, `
stores:
  - name: one
    tokenHash: "`+HashToken(tokenOne)+`"
    grants: [{personal: true}]
  - name: two
    tokenHash: "`+HashToken(tokenTwo)+`"
    grants: [{personal: true}]
`)
	if got := p.StoreNames(); !reflect.DeepEqual(got, []string{"one", "two"}) {
		t.Errorf("StoreNames = %v", got)
	}
	for token, want := range map[string]string{tokenOne: "one", tokenTwo: "two"} {
		s, ok := p.Authenticate(token)
		if !ok || s.Name != want {
			t.Errorf("Authenticate(%s) = %v, %v", want, s, ok)
		}
	}
	for _, token := range []string{"", "nope", tokenOne + "x", strings.ToUpper(tokenOne), HashToken(tokenOne)} {
		if s, ok := p.Authenticate(token); ok {
			t.Errorf("Authenticate(%q) matched %s", token, s.Name)
		}
	}
}

func TestTokenFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tok"), []byte(tokenOne+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(dir, "abs")
	if err := os.WriteFile(abs, []byte("  "+tokenTwo+"  "), 0o600); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "policy.yaml")
	doc := "stores:\n" +
		"  - {name: rel, tokenFile: tok, grants: [{personal: true}]}\n" +
		"  - {name: abs, tokenFile: " + abs + ", grants: [{personal: true}]}\n"
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := p.Authenticate(tokenOne); !ok || s.Name != "rel" {
		t.Error("relative token file: surrounding whitespace must be trimmed and the path resolved next to the policy")
	}
	if s, ok := p.Authenticate(tokenTwo); !ok || s.Name != "abs" {
		t.Error("absolute token file")
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("missing policy file accepted")
	}
}

func TestJSONPolicy(t *testing.T) {
	p := mustParse(t, `{"stores":[{"name":"j","tokenHash":"`+HashToken(tokenOne)+`","grants":[{"personal":true}]}]}`)
	if _, ok := p.Authenticate(tokenOne); !ok {
		t.Error("JSON policy not accepted")
	}
}

// wantStore is a store as a policy is expected to define it.
type wantStore struct {
	name, token string
	grants      []Grant
}

// checkStores compares the stores of p, grants included, with literal ones.
func checkStores(t *testing.T, p *Policy, want []wantStore) {
	t.Helper()
	if len(p.stores) != len(want) {
		t.Fatalf("stores %v, want %d of them", p.StoreNames(), len(want))
	}
	for i, w := range want {
		got := p.stores[i]
		if got.Name != w.name {
			t.Errorf("store #%d is named %q, want %q", i+1, got.Name, w.name)
		}
		if got.tokenHash != sha256.Sum256([]byte(w.token)) {
			t.Errorf("store %q has another token", w.name)
		}
		if !reflect.DeepEqual(got.grants, w.grants) {
			t.Errorf("store %q:\n got %+v\nwant %+v", w.name, got.grants, w.grants)
		}
	}
}

// The grants of a policy that uses most of the format are written out here, so
// that a change in how YAML is read cannot change an access rule unnoticed.
func TestExamplePolicyGrants(t *testing.T) {
	const tokenThree = "token-three-0123456789abcdef0123456789abcdef"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "platform"), []byte(tokenTwo+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Parse([]byte(`# Who may read what.
stores:
  - name: payments
    tokenHash: "`+HashToken(tokenOne)+`"
    grants: &shared
      - namespaces: ["payments", "payments-*"]
        organizations:
          - id: "`+orgA+`"
            collections: &listed
              - `+collA+`
              - "`+strings.ToUpper(collB)+`"
  - &platform
    name: platform
    tokenFile: platform
    grants:
      - namespaces:
          - platform
          - team-?      # one character
        personal: yes
        organizations:
          - {id: `+orgA+`, collections: ["*"]}
          - id: `+orgB+`
            collections: *listed
      - organizations:
          - id: `+orgB+`
            collections: [`+collA+`]
  - <<: *platform
    name: reports
    tokenFile: ""
    tokenHash: `+HashToken(tokenThree)+`
    grants: *shared
`), dir)
	if err != nil {
		t.Fatal(err)
	}
	shared := []Grant{{
		Namespaces:    []string{"payments", "payments-*"},
		Organizations: []OrganizationGrant{{ID: orgA, Collections: []string{collA, collB}}},
	}}
	checkStores(t, p, []wantStore{
		{"payments", tokenOne, shared},
		{"platform", tokenTwo, []Grant{
			{
				Namespaces: []string{"platform", "team-?"},
				Personal:   true,
				Organizations: []OrganizationGrant{
					{ID: orgA, Collections: []string{"*"}},
					{ID: orgB, Collections: []string{collA, collB}},
				},
			},
			{Organizations: []OrganizationGrant{{ID: orgB, Collections: []string{collA}}}},
		}},
		{"reports", tokenThree, shared},
	})
}

// What YAML allows beyond the plain form, and what a policy means then.
func TestUnusualPolicyGrants(t *testing.T) {
	one, two := HashToken(tokenOne), HashToken(tokenTwo)
	personal := []Grant{{Personal: true}}
	prod := []Grant{{Namespaces: []string{"prod"}, Personal: true}}
	orgOnly := []Grant{{Organizations: []OrganizationGrant{{ID: orgA, Collections: []string{"*"}}}}}
	withOrg := []Grant{{Personal: true, Organizations: orgOnly[0].Organizations}}

	withPersonal := func(value string) string {
		return "stores:\n  - name: s\n    tokenHash: " + one + "\n    grants:\n" +
			"      - personal: " + value + "\n        organizations: [{id: " + orgA + ", collections: [\"*\"]}]\n"
	}
	plain := "stores:\n  - name: s\n    tokenHash: " + one + "\n    grants: [{personal: true}]\n"
	single := func(grants []Grant) []wantStore { return []wantStore{{"s", tokenOne, grants}} }
	// The second store takes what it lacks from the first one or from merges.
	second := func(body string) string {
		return "stores:\n  - &first\n    name: first\n    tokenHash: " + one + "\n    grants: [{namespaces: [prod], personal: true}]\n" + body
	}
	both := func(grants []Grant) []wantStore {
		return []wantStore{{"first", tokenOne, prod}, {"second", tokenTwo, grants}}
	}

	for name, tc := range map[string]struct {
		doc  string
		want []wantStore
	}{
		"personal yes":  {withPersonal("yes"), single(withOrg)},
		"personal on":   {withPersonal("on"), single(withOrg)},
		"personal y":    {withPersonal("y"), single(withOrg)},
		"personal True": {withPersonal("True"), single(withOrg)},
		"personal no":   {withPersonal("no"), single(orgOnly)},
		"personal null": {withPersonal("null"), single(orgOnly)},
		"store named no": {"stores: [{name: no, tokenHash: " + one + ", grants: [{personal: true}]}]",
			[]wantStore{{"no", tokenOne, personal}}},
		"date as name": {"stores: [{name: 2026-01-02, tokenHash: " + one + ", grants: [{personal: true}]}]",
			[]wantStore{{"2026-01-02", tokenOne, personal}}},
		"number as namespace": {"stores: [{name: s, tokenHash: " + one + ", grants: [{namespaces: [010, 1e3, no], personal: true}]}]",
			single([]Grant{{Namespaces: []string{"010", "1e3", "no"}, Personal: true}})},

		"merge in a store": {second("  - {<<: *first, name: second, tokenHash: " + two + "}\n"), both(prod)},
		"merge after the keys": {second("  - {name: second, tokenHash: " + two + ", grants: [{personal: true}], <<: *first}\n"),
			both(personal)},
		"merge at the top": {"<<: {" + "stores: [{name: s, tokenHash: " + one + ", grants: [{personal: true}]}]}", single(personal)},
		"first of several merges wins": {second("  - {name: second, tokenHash: " + two + ", <<: [{grants: [{personal: true}]}, *first]}\n"),
			both(personal)},
		"nested merge comes before the next one": {second("  - {name: second, tokenHash: " + two +
			", <<: [{<<: {grants: [{personal: true}]}}, *first]}\n"), both(personal)},
		"overridden value of the wrong type": {second("  - {<<: {name: [a], tokenHash: {b: c}, grants: d}, name: second, tokenHash: " + two +
			", grants: [{personal: true}]}\n"), both(personal)},
		"overridden by a null value": {second("  - {<<: {tokenFile: [a]}, tokenFile: ~, name: second, tokenHash: " + two +
			", grants: [{personal: true}]}\n"), both(personal)},
		"overridden grants with a null entry": {second("  - {<<: {grants: [~]}, name: second, tokenHash: " + two +
			", grants: [{personal: true}]}\n"), both(personal)},
		"overridden grants with a broken entry": {second("  - {<<: [{grants: [{personal: true}]}, {grants: [{nonsense: 1}]}], name: second, tokenHash: " + two + "}\n"),
			both(personal)},

		"aliased grants": {"stores:\n  - {name: first, tokenHash: " + one + ", grants: &g [&one {namespaces: [prod], personal: true}]}\n" +
			"  - {name: second, tokenHash: " + two + ", grants: *g}\n", both(prod)},
		"aliased grant": {"stores:\n  - {name: first, tokenHash: " + one + ", grants: [&one {namespaces: [prod], personal: true}]}\n" +
			"  - {name: second, tokenHash: " + two + ", grants: [*one]}\n", both(prod)},
		"aliased collections": {"stores: [{name: s, tokenHash: " + one + ", grants: [{organizations: [{id: " + orgA + ", collections: &c [" + collA + "]}, {id: " + orgB + ", collections: *c}]}]}]",
			single([]Grant{{Organizations: []OrganizationGrant{{ID: orgA, Collections: []string{collA}}, {ID: orgB, Collections: []string{collA}}}}})},
		"null key in a store":      {"stores: [{~: x, name: s, tokenHash: " + one + ", grants: [{personal: true}]}]", single(personal)},
		"null key at the top":      {"~: x\n" + plain, single(personal)},
		"broken second document":   {plain + "---\nstores: [\n", single(personal)},
		"text after the document":  {plain + "...\nany: text: [\n", single(personal)},
		"byte order mark":          {"\ufeff" + plain, single(personal)},
		"Windows line ends":        {strings.ReplaceAll(plain, "\n", "\r\n"), single(personal)},
		"version directive of 1.1": {"%YAML 1.1\n---\n" + plain, single(personal)},
	} {
		t.Run(name, func(t *testing.T) { checkStores(t, mustParse(t, tc.doc), tc.want) })
	}
}

// Files that YAML itself would allow, and that are refused all the same.
func TestRefusalsBeyondYAML(t *testing.T) {
	head := "stores:\n  - name: s\n    tokenHash: " + HashToken(tokenOne) + "\n"
	for name, tc := range map[string]struct{ doc, wantErr string }{
		"double key at the top":         {"stores: []\nstores: []\n", "line 2: field stores is given twice in the file"},
		"double key in a store":         {head + "    grants: [{personal: true}]\n    name: t\n", "line 5: field name is given twice in a store"},
		"double key in a grant":         {head + "    grants:\n      - personal: true\n        personal: true\n", "line 6: field personal is given twice in a grant"},
		"double key in an organization": {head + "    grants:\n      - organizations:\n          - id: " + orgA + "\n            collections: [\"*\"]\n            id: " + orgB + "\n", "line 8: field id is given twice in an organization"},
		"double merge key":              {head + "    <<: {grants: [{personal: true}]}\n    <<: {tokenFile: x}\n", "line 5: field << is given twice in a store"},
		"version directive of 1.2":      {"%YAML 1.2\n---\n" + head + "    grants: [{personal: true}]\n", "policy: "},
		"merge in a grant":              {head + "    grants:\n      - <<: {personal: true}\n", "line 5: "},
		"merge in an organization":      {head + "    grants:\n      - organizations:\n          - <<: {id: " + orgA + ", collections: [\"*\"]}\n", "line 6: "},
		"alias as namespaces": {head + "    grants:\n      - {namespaces: &n [prod], personal: true}\n      - {namespaces: *n, personal: true}\n",
			"line 6: namespaces is present but lists nothing"},
		"merge that contains itself": {"stores:\n  - &s\n    name: s\n    tokenHash: " + HashToken(tokenOne) + "\n    grants: [{personal: true}]\n    <<: *s\n", "policy: "},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc), t.TempDir())
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not mention %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseRejectsBadPolicies(t *testing.T) {
	hash := HashToken(tokenOne)
	short := filepath.Join(t.TempDir(), "short")
	if err := os.WriteFile(short, []byte("too-short"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := func(body string) string { return "stores:\n  - name: s\n" + body }
	withGrant := func(grant string) string {
		return store("    tokenHash: \"" + hash + "\"\n    grants:\n      - " + grant + "\n")
	}
	cases := map[string]struct{ doc, wantErr string }{
		"empty":             {``, "no stores"},
		"no stores":         {`stores: []`, "no stores"},
		"not yaml":          {`stores: [`, "policy:"},
		"unknown field":     {store("    tokenHash: \"" + hash + "\"\n    grant: []\n"), "field grant not found"},
		"unknown top level": {"shops: []\n", "field shops not found"},
		"no name":           {"stores:\n  - tokenHash: \"" + hash + "\"\n    grants: [{personal: true}]\n", "has no name"},
		"duplicate name": {"stores:\n" +
			"  - {name: s, tokenHash: \"" + hash + "\", grants: [{personal: true}]}\n" +
			"  - {name: s, tokenHash: \"" + HashToken(tokenTwo) + "\", grants: [{personal: true}]}\n", "defined twice"},
		"shared token": {"stores:\n" +
			"  - {name: a, tokenHash: \"" + hash + "\", grants: [{personal: true}]}\n" +
			"  - {name: b, tokenHash: \"" + hash + "\", grants: [{personal: true}]}\n", "share a token"},
		"no token":            {store("    grants: [{personal: true}]\n"), "needs a tokenHash or a tokenFile"},
		"both tokens":         {store("    tokenHash: \"" + hash + "\"\n    tokenFile: x\n    grants: [{personal: true}]\n"), "not both"},
		"hash without prefix": {store("    tokenHash: \"" + strings.TrimPrefix(hash, "sha256:") + "\"\n    grants: [{personal: true}]\n"), "64 hex digits"},
		"hash too short":      {store("    tokenHash: \"sha256:abcd\"\n    grants: [{personal: true}]\n"), "64 hex digits"},
		"hash not hex":        {store("    tokenHash: \"sha256:" + strings.Repeat("z", 64) + "\"\n    grants: [{personal: true}]\n"), "64 hex digits"},
		"plain token as hash": {store("    tokenHash: \"" + tokenOne + "\"\n    grants: [{personal: true}]\n"), "64 hex digits"},
		"token file missing":  {store("    tokenFile: /nonexistent/token\n    grants: [{personal: true}]\n"), "tokenFile"},
		"token file short":    {store("    tokenFile: " + short + "\n    grants: [{personal: true}]\n"), "shorter than"},
		"no grants":           {store("    tokenHash: \"" + hash + "\"\n"), "has no grants"},
		"empty grant":         {withGrant("{}"), "grants nothing"},
		"namespace only":      {withGrant("{namespaces: [a]}"), "grants nothing"},
		"empty namespace":     {withGrant(`{namespaces: [""], personal: true}`), "empty namespace"},
		"bad pattern":         {withGrant(`{namespaces: ["[a"], personal: true}`), "bad namespace pattern"},
		"negation pattern":    {withGrant(`{namespaces: ["team-[!a]"], personal: true}`), "bad namespace pattern"},
		"class pattern":       {withGrant(`{namespaces: ["team-[a-c]"], personal: true}`), "bad namespace pattern"},
		"upper-case pattern":  {withGrant(`{namespaces: ["Prod"], personal: true}`), "bad namespace pattern"},
		"namespaces null":     {withGrant("{namespaces: , personal: true}"), "namespaces is present but lists nothing"},
		"namespaces tilde":    {withGrant("{namespaces: ~, personal: true}"), "namespaces is present but lists nothing"},
		"namespaces empty":    {withGrant("{namespaces: [], personal: true}"), "namespaces is present but lists nothing"},
		"namespaces scalar":   {withGrant("{namespaces: prod, personal: true}"), "namespaces is present but lists nothing"},
		"last entry commented out": {store("    tokenHash: \"" + hash + "\"\n    grants:\n      - namespaces:\n        # - prod\n        personal: true\n"),
			"namespaces is present but lists nothing"},
		"unknown grant field": {withGrant("{personal: true, namespace: [a]}"), "field namespace not found in a grant"},
		"unknown org field":   {withGrant(`{organizations: [{id: ` + orgA + `, collections: ["*"], collection: [x]}]}`), "field collection not found in an organization"},
		"grant not a mapping": {withGrant("personal"), "must be a mapping"},
		"org without id":      {withGrant(`{organizations: [{collections: ["*"]}]}`), "without id"},
		"org wildcard":        {withGrant(`{organizations: [{id: "*", collections: ["*"]}]}`), "wildcard is not accepted"},
		"no collections":      {withGrant(`{organizations: [{id: ` + orgA + `}]}`), "list collection ids"},
		"empty collections":   {withGrant(`{organizations: [{id: ` + orgA + `, collections: []}]}`), "list collection ids"},
		"blank collection":    {withGrant(`{organizations: [{id: ` + orgA + `, collections: [""]}]}`), "empty collection id"},
		"org id is a name":    {withGrant(`{organizations: [{id: Acme, collections: ["*"]}]}`), `organization id "Acme" is not an id`},
		"org id placeholder":  {withGrant(`{organizations: [{id: "<organization id>", collections: ["*"]}]}`), "is not an id"},
		"collection is name":  {withGrant(`{organizations: [{id: ` + orgA + `, collections: [payments]}]}`), `collection id "payments" is not an id`},
		"wildcard plus id":    {withGrant(`{organizations: [{id: ` + orgA + `, collections: ["*", ` + collA + `]}]}`), "cannot be combined"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc), t.TempDir())
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error %q does not mention %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), tokenOne) {
				t.Errorf("error leaks a token: %v", err)
			}
		})
	}
}

// Whoever reads the error must find the mistake: it names the store or, for a
// mistake the YAML decoder reports, the line.
func TestPolicyErrorsSayWhere(t *testing.T) {
	head := "stores:\n  - name: payments\n    tokenHash: \"" + HashToken(tokenOne) + "\"\n"
	for name, tc := range map[string]struct{ doc, where string }{
		"organization by name": {head + "    grants: [{organizations: [{id: Acme, collections: [\"*\"]}]}]\n", `store "payments"`},
		"no grants":            {head, `store "payments"`},
		"plain token as hash":  {"stores:\n  - name: payments\n    tokenHash: " + tokenOne + "\n", `store "payments"`},
		"unknown store key":    {head + "    grant: []\n", "line 4"},
		"unknown grant key":    {head + "    grants:\n      - personal: true\n        namespace: [a]\n", "line 6"},
		"empty namespaces":     {head + "    grants:\n      - personal: true\n        namespaces: []\n", "line 6"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc), t.TempDir())
			if err == nil || !strings.Contains(err.Error(), tc.where) {
				t.Fatalf("error %v does not mention %q", err, tc.where)
			}
			if strings.Contains(err.Error(), tokenOne) {
				t.Errorf("error leaks a token: %v", err)
			}
		})
	}
}

// checkHoldsNone reports every value that msg holds as it is written or
// URL-escaped, in upper or lower case.
func checkHoldsNone(t *testing.T, msg string, values ...string) {
	t.Helper()
	lower := strings.ToLower(msg)
	for _, value := range values {
		for _, form := range []string{value, url.PathEscape(value), url.QueryEscape(value)} {
			if strings.Contains(lower, strings.ToLower(form)) {
				t.Errorf("the error holds %q: %s", form, msg)
				break
			}
		}
	}
}

func TestUnreadableTokenFileIsNotRepeated(t *testing.T) {
	// An invented token in place of a path. Its first part looks the same in
	// every encoding, so a piece of the token is found too.
	const token = "InvToken-0123456789abcdef0123456789/1 2"
	missing, withDir := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(withDir, token), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, baseDir, tokenFile, cause string }{
		{"missing, relative", missing, token, "no such file or directory"},
		{"missing, absolute", missing, filepath.Join(missing, token), "no such file or directory"},
		{"directory, relative", withDir, token, "is a directory"},
		{"directory, absolute", withDir, filepath.Join(withDir, token), "is a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := "stores:\n  - {name: payments, tokenFile: \"" + tc.tokenFile + "\", grants: [{personal: true}]}\n"
			_, err := Parse([]byte(doc), tc.baseDir)
			if err == nil {
				t.Fatal("accepted")
			}
			if want := `policy: store "payments": tokenFile: ` + tc.cause; err.Error() != want {
				t.Errorf("error %q, want %q", err, want)
			}
			checkHoldsNone(t, err.Error(), "InvToken", token, tc.baseDir)
		})
	}
}

func TestYAMLErrorsHoldNoToken(t *testing.T) {
	const token = "InvToken-0123456789abcdef0123456789"
	const tagged = `line 3: a value does not fit its "!!" tag; remove the tag, or put the value in quotes`
	for _, tc := range []struct{ name, value, wantErr string }{
		{"alias", "*" + token, `line 3: a value starts with "*", which YAML reads as an alias; put the value in quotes`},
		{"integer tag", "!!int " + token, tagged},
		{"number tag", "!!float " + token, tagged},
		{"boolean tag", "!!bool " + token, tagged},
		{"null tag", "!!null " + token, tagged},
		{"time tag", "!!timestamp " + token, tagged},
		{"binary tag", "!!binary " + token, tagged},
		{"own tag before a list", "!<" + token + "> [a]", "line 3: a value must be text"},
		{"own tag before a mapping", "!" + token + " {a: b}", "line 3: a value must be text"},
		{"own tag before a text", "!" + token + " a", `store "payments": token`},
		{"undefined tag handle", "!" + token + "!a b", "line 3: this is not valid YAML"},
		{"list", "[" + token + "]", "line 3: a value must be text"},
		{"mapping", "{a: " + token + "}", "line 3: a value must be text"},
		{"unclosed quote", "\"" + token, "line 3 to line 5: this is not valid YAML; look for an open quote or bracket"},
		{"unclosed list", "[" + token, "line 3 to line 4: this is not valid YAML"},
		{"bad escape", `"\q` + token + `"`, "line 3: this is not valid YAML"},
		{"colon in the value", token + ": " + token, "line 3: this is not valid YAML"},
		{"reserved character", "@" + token, "line 3: this is not valid YAML"},
		{"control character", token + "\x01", "policy: this is not valid YAML"},
		{"invalid UTF-8", token + "\xff", "policy: this is not valid YAML"},
	} {
		for _, key := range []string{"tokenHash", "tokenFile"} {
			t.Run(tc.name+", "+key, func(t *testing.T) {
				doc := "stores:\n  - name: payments\n    " + key + ": " + tc.value + "\n    grants: [{personal: true}]\n"
				_, err := Parse([]byte(doc), t.TempDir())
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %v does not mention %q", err, tc.wantErr)
				}
				checkHoldsNone(t, err.Error(), "InvTok", token)
			})
		}
	}

	const (
		hidden = "; it is not repeated here, because it can be a token"
		colon  = " (is there a space after each colon?)"
	)
	head := "stores:\n  - name: payments\n    tokenHash: \"" + HashToken(tokenOne) + "\"\n"
	grant := head + "    grants:\n      - personal: true\n"
	org := grant + "        organizations:\n          - id: " + orgA + "\n"
	for name, tc := range map[string]struct{ doc, want string }{
		"text as the file":          {token, "line 1: the file must be a mapping"},
		"text as stores":            {"stores: " + token, "line 1: stores must be a list"},
		"text as a store":           {"stores:\n  - " + token, "line 2: a store must be a mapping"},
		"text as grants":            {head + "    grants: " + token, "line 4: grants must be a list"},
		"text as a grant":           {head + "    grants:\n      - " + token, "line 5: a grant must be a mapping"},
		"text as namespaces":        {grant + "        namespaces: " + token, "line 6: " + listsNothing},
		"list as a namespace":       {grant + "        namespaces:\n          - [" + token + "]", "line 7: a value must be text"},
		"text as personal":          {head + "    grants:\n      - personal: " + token, "line 5: personal must be true or false"},
		"tagged text as personal":   {head + "    grants:\n      - personal: !!str " + token, `line 5: a value does not fit its "!!" tag; remove the tag, or put the value in quotes`},
		"merge sign as personal":    {head + "    grants:\n      - personal: <<", "line 5: personal must be true or false"},
		"text as organizations":     {grant + "        organizations: " + token, "line 6: organizations must be a list"},
		"text as an organization":   {grant + "        organizations:\n          - " + token, "line 7: an organization must be a mapping"},
		"list as an id":             {grant + "        organizations:\n          - id: [" + token + "]", "line 7: a value must be text"},
		"text as collections":       {org + "            collections: " + token, "line 8: collections must be a list"},
		"mapping as a collection":   {org + "            collections:\n              - a: " + token, "line 9: a value must be text"},
		"key of the file":           {token + ": x", "line 1: unknown key in the file" + hidden + colon},
		"key of a store":            {head + "    " + token + ": x", "line 4: unknown key in a store" + hidden + colon},
		"key of a grant":            {grant + "        " + token + ": x", "line 6: unknown key in a grant" + hidden + colon},
		"key of an organization":    {org + "            " + token + ": x", "line 8: unknown key in an organization" + hidden + colon},
		"alias as a key of a grant": {"stores:\n  - name: &" + token + " personal\n    grants: [{*" + token + " : true}]", "line 3: unknown key in a grant" + hidden + colon},
		"list as a key":             {head + "    ? [" + token + "]\n    : x", "line 4: unknown key in a store" + hidden + colon},
		"key with a merge tag":      {head + "    !!merge " + token + ": {}", "line 4: unknown key in a store" + hidden + colon},
		"tagged key":                {head + "    !!int " + token + ": x", "line 4: unknown key in a store" + hidden + colon},
		"double key of the file": {token + ": x\n" + token + ": y",
			"line 1: unknown key in the file" + hidden + colon + "; line 2: a key is given twice in the file" + hidden},
		"double key of a store": {head + "    " + token + ": x\n    " + token + ": y",
			"line 4: unknown key in a store" + hidden + colon + "; line 5: a key is given twice in a store" + hidden},
		"double key of a grant": {grant + "        " + token + ": x\n        " + token + ": y",
			"line 6: unknown key in a grant" + hidden + colon + "; line 7: a key is given twice in a grant" + hidden},
		"double key of an organization": {org + "            " + token + ": x\n            " + token + ": y",
			"line 8: unknown key in an organization" + hidden + colon + "; line 9: a key is given twice in an organization" + hidden},
		"space forgotten":            {"stores:\n  - {name: payments, tokenHash:" + token + "}", "line 2: unknown key in a store" + hidden + colon},
		"space forgotten, in quotes": {"stores:\n  - {name: payments, tokenHash:\"" + token + "\"}", "line 2: unknown key in a store" + hidden + colon},
		"key of a merged mapping":    {head + "    <<: {" + token + ": x}", "line 4: unknown key in a store" + hidden + colon},
		"text as a merge":            {head + "    <<: " + token, "line 4: the policy cannot be read; check the aliases, tags and merge keys"},
		"list of texts as a merge":   {head + "    <<: [" + token + "]", "line 4: the policy cannot be read; check the aliases, tags and merge keys"},
		"merge that contains itself": {"stores:\n  - &" + token + "\n    name: payments\n    <<: *" + token, "line 4: the policy cannot be read; check the aliases, tags and merge keys"},
		"unknown directive":          {"%" + token + " x\n---\n" + head, "line 1: this is not valid YAML; look for an open quote or bracket, a tab or a wrong indentation"},
		"several mistakes, in the order of the file": {head + "    grants:\n      - personal: " + token + "\n    grant: x\n    tokenFile: [" + token + "]",
			"line 5: personal must be true or false; line 6: field grant not found in a store; line 7: a value must be text"},
		"mistyped name": {head + "    TokenHash: x", "line 4: field TokenHash not found in a store"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc), t.TempDir())
			if err == nil {
				t.Fatal("accepted")
			}
			if got := err.Error(); got != "policy: "+tc.want {
				t.Errorf("error\n  %s\nwant\n  policy: %s", got, tc.want)
			}
			checkHoldsNone(t, err.Error(), "InvTok", token)
		})
	}

	doc := "stores:\n  - name: payments\n    tokenHash: [a]\n    grants: [{personal: maybe}]\n"
	_, err := Parse([]byte(doc), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "line 4: personal must be true or false") {
		t.Errorf("error %v does not name the wrong boolean", err)
	}
}

// Another version of the YAML library can have errors that are not known here.
func TestUnknownDecoderErrorIsNotRepeated(t *testing.T) {
	const token = "InvToken-0123456789abcdef0123456789"
	const general = "the policy cannot be read; check the aliases, tags and merge keys"
	load := func(stage yaml.Stage, line int) *yaml.LoadError {
		return &yaml.LoadError{Stage: stage, Message: token, ContextMsg: token, Mark: yaml.Mark{Line: line}}
	}
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"unknown type":         {errors.New(token), general},
		"old type":             {&yaml.TypeError{Errors: []string{token}}, general},
		"unknown stage":        {load(yaml.Stage(token), 7), "line 7: " + general},
		"no line":              {load(yaml.ConstructorStage, 0), general},
		"reworded alias error": {load(yaml.ComposerStage, 7), "line 7: " + general},
		"list of errors":       {&yaml.LoadErrors{Errors: []*yaml.LoadError{load(yaml.ConstructorStage, 7), load(yaml.ConstructorStage, 9)}}, "line 7: " + general},
		"empty list":           {&yaml.LoadErrors{}, general},
	} {
		for wrapping, err := range map[string]error{"": tc.err, ", wrapped": fmt.Errorf("%s: %w", token, tc.err)} {
			t.Run(name+wrapping, func(t *testing.T) {
				for _, got := range []error{syntaxError(err), decodeError(err)} {
					if got.Error() != tc.want {
						t.Errorf("error %q, want %q", got, tc.want)
					}
					if errors.Unwrap(got) != nil {
						t.Errorf("the error still holds the library's: %v", errors.Unwrap(got))
					}
				}
			})
		}
	}
	got := syntaxError(load(yaml.ScannerStage, 7))
	if !strings.HasPrefix(got.Error(), "line 7: this is not valid YAML") {
		t.Errorf("error %q", got)
	}
	checkHoldsNone(t, got.Error(), "InvTok")
}

// Aliases and merges can lead to one mapping in very many ways. The check looks
// at each only once.
func TestCheckOfManyAliasesIsQuick(t *testing.T) {
	var b strings.Builder
	b.WriteString("stores:\n  - &s0 {name: s, tokenHash: x, grants: &g [{personal: maybe}]}\n")
	for i := 1; i <= 60; i++ {
		// Without a memory this would take 2^60 steps.
		fmt.Fprintf(&b, "  - &s%d {<<: [*s%d , *s%d ], grants: *g }\n", i, i-1, i-1)
	}
	start := time.Now()
	_, err := Parse([]byte(b.String()), t.TempDir())
	if want := "policy: line 2: personal must be true or false"; err == nil || err.Error() != want {
		t.Errorf("error %v, want %q", err, want)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("the check took %v", took)
	}
}

// The decoder drops a null from a list. A grant whose only namespace is emptied
// must not apply to every namespace then, so no list may have an empty entry.
func TestEmptyEntriesAreRefused(t *testing.T) {
	// The first line gives the anchor "none" to a null that is allowed there.
	head := "stores:\n  - tokenFile: &none ~\n    name: s\n    tokenHash: \"" + HashToken(tokenOne) + "\"\n"
	grant := head + "    grants:\n      - personal: true\n"
	empties := []string{"-", "- # prod", "- ~", "- null", "- !!null", `- ""`, `- " "`, "- !!str", "- *none"}
	for _, list := range []struct{ name, before, indent, valid, wantErr string }{
		{"namespaces", grant + "        namespaces:\n", "          ", "- prod", "empty namespace in namespaces: write a name after the dash, or remove the entry"},
		{"collections", grant + "        organizations:\n          - id: " + orgA + "\n            collections:\n", "              ", "- " + collA,
			"empty collection id in collections: write an id after the dash, or remove the entry"},
		{"organizations", grant + "        organizations:\n", "          ", "- {id: " + orgA + `, collections: ["*"]}`,
			"empty entry in organizations: write an entry after the dash, or remove the entry"},
		{"grants", head + "    grants:\n", "      ", "- {personal: true}", "empty entry in grants: write an entry after the dash, or remove the entry"},
		{"stores", head + "    grants: [{personal: true}]\n", "  ", `- {name: t, tokenHash: "` + HashToken(tokenTwo) + `", grants: [{personal: true}]}`,
			"empty entry in stores: write an entry after the dash, or remove the entry"},
	} {
		for _, empty := range empties {
			for where, entries := range map[string][]string{
				"alone":            {empty},
				"first":            {empty, list.valid},
				"last":             {list.valid, empty},
				"before a comment": {list.valid, empty, "# a comment"},
			} {
				t.Run(list.name+", "+empty+", "+where, func(t *testing.T) {
					line := strings.Count(list.before, "\n") + 1 + slices.Index(entries, empty)
					doc := list.before + list.indent + strings.Join(entries, "\n"+list.indent) + "\n"
					_, err := Parse([]byte(doc), t.TempDir())
					if want := fmt.Sprintf("policy: line %d: %s", line, list.wantErr); err == nil || err.Error() != want {
						t.Errorf("error %v, want %q for\n%s", err, want, doc)
					}
				})
			}
		}
		// The same file with the valid entry alone is fine, so that the errors
		// above are about the empty entry.
		mustParse(t, list.before+list.indent+list.valid+"\n")
	}
}

// Other ways in which a list can lose its entries or reach a grant.
func TestEmptyEntriesInDisguise(t *testing.T) {
	one, two := HashToken(tokenOne), HashToken(tokenTwo)
	store := func(grants string) string {
		return "stores:\n  - name: s\n    tokenHash: " + one + "\n    grants:\n" + grants
	}
	for name, tc := range map[string]struct{ doc, wantErr string }{
		"collections through an alias": {store("      - organizations:\n          - {id: " + orgA + ", collections: &c [~]}\n          - {id: " + orgB + ", collections: *c}\n"),
			"line 6: empty collection id"},
		"grants through an alias": {"stores:\n  - {name: a, tokenHash: " + one + ", tokenFile: ~, grants: &g [{personal: true}, ~]}\n  - {name: b, tokenHash: " + two + ", grants: *g}\n",
			"line 2: empty entry in grants"},
		"grants through a merge": {"stores:\n  - name: a\n    tokenHash: " + one + "\n    <<:\n      grants:\n        - {personal: true}\n        -\n",
			"line 7: empty entry in grants"},
		"stores through a merge":   {"<<:\n  stores:\n    -\n", "line 3: empty entry in stores"},
		"namespaces in flow style": {store("      - {namespaces: [prod, ~], personal: true}\n"), "line 5: empty namespace"},

		// In both, the grant would skip the check that Grant does on its own.
		"grant with the tag of null": {store("      - !!null {namespaces: [], personal: true}\n"),
			"line 5: namespaces is present but lists nothing"},
		"grant with the tag of null, empty entry": {store("      - !!null {namespaces: [~], personal: true}\n"), "line 5: empty namespace"},
		"alias as the key": {"stores:\n  - name: &personal namespaces\n    tokenHash: " + one + "\n    grants:\n      - {*personal : [], organizations: [{id: " + orgA + ", collections: [\"*\"]}]}\n",
			"line 5: namespaces is present but lists nothing"},
		"alias as the key, empty entry": {"stores:\n  - name: &personal namespaces\n    tokenHash: " + one + "\n    grants:\n      - {*personal : [~], organizations: [{id: " + orgA + ", collections: [\"*\"]}]}\n",
			"line 5: empty namespace"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.doc), t.TempDir())
			if err == nil || !strings.HasPrefix(err.Error(), "policy: "+tc.wantErr) {
				t.Errorf("error %v, want %q", err, tc.wantErr)
			}
		})
	}

	p := mustParse(t, store("      - !!null {namespaces: [prod], personal: true}\n"))
	s, _ := p.Authenticate(tokenOne)
	if s.Scope("prod").Empty() || !s.Scope("dev").Empty() || !s.Scope("").Empty() {
		t.Error("a grant with the tag of null is not limited to its namespace")
	}
}

// Each lock holds without the check of the whole document.
func TestEmptyNamespacesAreRefusedTwice(t *testing.T) {
	_, err := normalizeGrants([]Grant{{Namespaces: []string{}, Personal: true}})
	if want := "grant #1: " + listsNothing; err == nil || err.Error() != want {
		t.Errorf("error %v, want %q", err, want)
	}
	if _, err := normalizeGrants([]Grant{{Personal: true}}); err != nil {
		t.Errorf("a grant without namespaces: %v", err)
	}
	for _, value := range []string{"~", "[]", "prod"} {
		var g Grant
		if err := yaml.Unmarshal([]byte("{personal: true, namespaces: "+value+"}"), &g); err == nil {
			t.Errorf("namespaces: %s is decoded to %+v", value, g)
		}
	}
}

// A value that is missing, null or empty never gives more than one that is set.
func TestMissingValuesGrantNothing(t *testing.T) {
	hash := "\n    tokenHash: " + HashToken(tokenOne)
	org := "organizations: [{id: " + orgA + ", collections: [\"*\"]}]"
	withOrg := func(s string) string {
		return "stores:\n  - name: s" + hash + "\n    grants:\n      - {" + s + org + "}\n"
	}
	for name, doc := range map[string]string{
		"missing": withOrg(""),
		"null":    withOrg("personal: ~, "),
		"no text": withOrg("personal: , "),
		"false":   withOrg("personal: false, "),
	} {
		s, _ := mustParse(t, doc).Authenticate(tokenOne)
		if sc := s.Scope(""); sc.Allows("", nil) || !sc.Allows(orgA, nil) {
			t.Errorf("personal %s: the personal vault must be denied, and the organization allowed", name)
		}
	}

	collections := func(s string) string {
		return "stores:\n  - name: s" + hash + "\n    grants: [{personal: true, organizations: [{id: " + orgA + s + "}]}]\n"
	}
	token := func(s string) string { return "stores:\n  - name: s\n" + s + "    grants: [{personal: true}]\n" }
	for name, tc := range map[string]struct{ doc, wantErr string }{
		"personal empty":      {withOrg(`personal: "", `), "line 5: personal must be true or false"},
		"collections missing": {collections(""), "list collection ids"},
		"collections null":    {collections(", collections: ~"), "list collection ids"},
		"collections empty":   {collections(", collections: []"), "list collection ids"},
		"collections no text": {collections(`, collections: ""`), "line 4: collections must be a list"},
		"token missing":       {token(""), "needs a tokenHash or a tokenFile"},
		"tokenHash null":      {token("    tokenHash: ~\n"), "needs a tokenHash or a tokenFile"},
		"tokenHash empty":     {token("    tokenHash: \"\"\n"), "needs a tokenHash or a tokenFile"},
		"tokenFile null":      {token("    tokenFile: ~\n"), "needs a tokenHash or a tokenFile"},
		"tokenFile empty":     {token("    tokenFile: \"\"\n"), "needs a tokenHash or a tokenFile"},
	} {
		if _, err := Parse([]byte(tc.doc), t.TempDir()); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: error %v, want %q", name, err, tc.wantErr)
		}
	}
}

func TestScope(t *testing.T) {
	p := mustParse(t, `
stores:
  - name: s
    tokenHash: "`+HashToken(tokenOne)+`"
    grants:
      - organizations:
          - id: "`+strings.ToUpper(orgA)+`"
            collections: ["`+strings.ToUpper(collA)+`"]
      - namespaces: ["team-*", "platform"]
        personal: true
        organizations:
          - id: "`+orgA+`"
            collections: ["`+collB+`"]
      - namespaces: ["platform"]
        organizations:
          - id: "`+orgB+`"
            collections: ["*"]
          - id: "`+orgA+`"
            collections: ["*"]
`)
	s, _ := p.Authenticate(tokenOne)

	type item struct {
		org   string
		colls []string
	}
	personal := item{}
	inA := item{orgA, []string{collA}}
	inB := item{orgA, []string{collB}}
	inBoth := item{orgA, []string{"cccccccc-0000-4000-8000-000000000003", collB}}
	unassigned := item{orgA, nil}
	otherOrg := item{orgB, []string{collA}}
	unknownOrg := item{"ffffffff-1111-4222-8333-444455556666", []string{collA}}
	upper := item{strings.ToUpper(orgA), []string{strings.ToUpper(collA)}}

	cases := []struct {
		namespace string
		allowed   []item
		denied    []item
	}{
		// No namespace: only the unrestricted grant applies.
		{"", []item{inA, upper}, []item{personal, inB, inBoth, unassigned, otherOrg, unknownOrg}},
		// A namespace no grant names behaves the same.
		{"default", []item{inA}, []item{personal, inB, otherOrg}},
		// Pattern match adds the second grant.
		{"team-payments", []item{inA, inB, inBoth, personal}, []item{unassigned, otherOrg, unknownOrg}},
		// A pattern must match the whole name.
		{"my-team-payments", []item{inA}, []item{personal, inB}},
		// "platform" matches the second and third grants; the wildcard wins
		// over the collection list for the same organization.
		{"platform", []item{inA, inB, inBoth, personal, unassigned, otherOrg}, []item{unknownOrg}},
	}
	for _, tc := range cases {
		sc := s.Scope(tc.namespace)
		if sc.Empty() {
			t.Errorf("namespace %q: scope is empty", tc.namespace)
		}
		for _, it := range tc.allowed {
			if !sc.Allows(it.org, it.colls) {
				t.Errorf("namespace %q: %v denied, want allowed", tc.namespace, it)
			}
		}
		for _, it := range tc.denied {
			if sc.Allows(it.org, it.colls) {
				t.Errorf("namespace %q: %v allowed, want denied", tc.namespace, it)
			}
		}
	}
}

func TestScopeWildcardThenListKeepsWildcard(t *testing.T) {
	p := mustParse(t, `
stores:
  - name: s
    tokenHash: "`+HashToken(tokenOne)+`"
    grants:
      - organizations: [{id: "`+orgA+`", collections: ["*"]}]
      - organizations: [{id: "`+orgA+`", collections: ["`+collA+`"]}]
`)
	s, _ := p.Authenticate(tokenOne)
	if !s.Scope("").Allows(orgA, []string{collB}) {
		t.Error("a later, narrower grant removed access an earlier grant gave")
	}
}

func TestNamespaceWildcards(t *testing.T) {
	p := mustParse(t, `
stores:
  - name: s
    tokenHash: "`+HashToken(tokenOne)+`"
    grants:
      - namespaces: ["team-*", "app-?", "exact"]
        personal: true
`)
	s, _ := p.Authenticate(tokenOne)
	for ns, want := range map[string]bool{
		"team-a": true, "team-": true, "team-a-b": true, "team": false, "xteam-a": false,
		"app-1": true, "app-12": false, "app-": false,
		"exact": true, "exactly": false, "": false,
	} {
		if got := !s.Scope(ns).Empty(); got != want {
			t.Errorf("namespace %q: allowed = %v, want %v", ns, got, want)
		}
	}
	if !s.HasNamespacedGrants() {
		t.Error("HasNamespacedGrants = false")
	}
}

func TestScopeHelpers(t *testing.T) {
	p := mustParse(t, `
stores:
  - name: s
    tokenHash: "`+HashToken(tokenOne)+`"
    grants:
      - organizations:
          - id: "`+orgA+`"
            collections: ["`+collA+`"]
`)
	s, _ := p.Authenticate(tokenOne)
	if s.HasNamespacedGrants() {
		t.Error("HasNamespacedGrants = true for a store without namespaces")
	}
	sc := s.Scope("anything")
	if !sc.CoversOrganization(strings.ToUpper(orgA)) {
		t.Error("CoversOrganization must ignore case")
	}
	if sc.CoversOrganization("ffffffff-0000-4000-8000-00000000000f") {
		t.Error("CoversOrganization = true for an organization without a grant")
	}
}

func TestScopeEmptyWhenOnlyNamespacedGrants(t *testing.T) {
	p := mustParse(t, `
stores:
  - name: s
    tokenHash: "`+HashToken(tokenOne)+`"
    grants:
      - namespaces: ["prod"]
        personal: true
`)
	s, _ := p.Authenticate(tokenOne)
	if !s.Scope("").Empty() || !s.Scope("dev").Empty() {
		t.Error("scope must be empty outside the granted namespaces")
	}
	if s.Scope("prod").Empty() || !s.Scope("prod").Allows("", nil) {
		t.Error("scope must allow the personal vault in the granted namespace")
	}
}
