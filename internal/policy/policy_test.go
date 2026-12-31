package policy

import (
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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
	for _, tc := range []struct{ name, value, wantErr string }{
		{"alias", "*" + token, "put the value in quotes"},
		{"integer tag", "!!int " + token, "put the value in quotes"},
		{"null tag", "!!null " + token, "put the value in quotes"},
		{"own tag before a list", "!<" + token + "> [a]", "line 3: a value must be text"},
		{"own tag before a mapping", "!" + token + " {a: b}", "line 3: a value must be text"},
		{"list", "[" + token + "]", "line 3: "},
		{"unclosed quote", "\"" + token, "line "},
	} {
		for _, key := range []string{"tokenHash", "tokenFile"} {
			t.Run(tc.name+", "+key, func(t *testing.T) {
				doc := "stores:\n  - name: payments\n    " + key + ": " + tc.value + "\n    grants: [{personal: true}]\n"
				_, err := Parse([]byte(doc), t.TempDir())
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %v does not mention %q", err, tc.wantErr)
				}
				checkHoldsNone(t, err.Error(), "InvToken", token)
			})
		}
	}

	// The other messages of the decoder stay as they are.
	doc := "stores:\n  - name: payments\n    tokenHash: [a]\n    grants: [{personal: maybe}]\n"
	_, err := Parse([]byte(doc), t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "line 4: cannot unmarshal !!str `maybe` into bool") {
		t.Errorf("error %v does not name the wrong boolean", err)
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
