package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v4"
)

// This file checks the policy as YAML nodes, before any value is converted.
//
// Every text here is the provider's own. Errors of the YAML library can repeat
// a part of the file, which can be a token, and another version words them
// differently. So they are never passed on: the line and the kind of an error
// may choose between the texts below, and nothing else of it is used.

// level is a kind of mapping in the policy file.
type level struct {
	name string // as the errors call it
	keys []string
	// merges says that "<<" merges another mapping and that a null key is
	// ignored, as the decoder does it. A grant and an organization refuse both.
	merges bool
}

var (
	fileLevel         = &level{"the file", []string{"stores"}, true}
	storeLevel        = &level{"a store", []string{"name", "tokenHash", "tokenFile", "grants"}, true}
	grantLevel        = &level{"a grant", []string{"namespaces", "personal", "organizations"}, false}
	organizationLevel = &level{"an organization", []string{"id", "collections"}, false}
)

const mergeTag = "!!merge" // of "<<" without quotes

const listsNothing = "namespaces is present but lists nothing; list namespaces, or remove the key to apply the grant to every namespace"

// checker collects the mistakes in a policy.
type checker struct {
	found []finding
	// What was already looked at. Aliases can refer to one node from many
	// places, and a merge can even contain itself.
	keysDone, valuesDone map[visit]bool
}

type finding struct {
	line int
	text string
}

// visit is a node in one role. The level is nil for a list of texts.
type visit struct {
	node *yaml.Node
	as   *level
}

// checkDocument returns an error that lists the mistakes in a policy document,
// in the order of the file.
func checkDocument(doc *yaml.Node) error {
	c := &checker{keysDone: map[visit]bool{}, valuesDone: map[visit]bool{}}
	for _, root := range doc.Content {
		if !isNull(root) {
			c.mapping(root, fileLevel)
		}
	}
	if len(c.found) == 0 {
		return nil
	}
	slices.SortStableFunc(c.found, func(a, b finding) int { return a.line - b.line })
	texts := make([]string, len(c.found))
	for i, f := range c.found {
		texts[i] = atLine(f.line, f.text)
	}
	return errors.New(strings.Join(texts, "; "))
}

func (c *checker) add(line int, text string) {
	c.found = append(c.found, finding{line, text})
}

// mapping checks a mapping of the given level and everything in it.
func (c *checker) mapping(n *yaml.Node, l *level) {
	m := resolve(n)
	if m.Kind != yaml.MappingNode {
		c.add(n.Line, l.name+" must be a mapping")
		return
	}
	if c.valuesDone[visit{m, l}] {
		return
	}
	c.valuesDone[visit{m, l}] = true
	c.keys(m, l)
	for _, f := range inForce(m, l) {
		c.value(f, l)
	}
}

// keys checks the keys of a mapping and of all that is merged into it, also
// where a merged value is overridden.
func (c *checker) keys(m *yaml.Node, l *level) {
	if c.keysDone[visit{m, l}] {
		return
	}
	c.keysDone[visit{m, l}] = true
	type written struct {
		kind  yaml.Kind
		value string
	}
	asWritten, names := map[written]bool{}, map[string]bool{}
	for i := 0; i+1 < len(m.Content); i += 2 {
		key := m.Content[i]
		name, ok := keyName(key)
		w := written{key.Kind, key.Value}
		twice := asWritten[w] || ok && names[name]
		asWritten[w] = true
		names[name] = names[name] || ok
		switch {
		case twice:
			c.add(key.Line, givenTwice(name, l))
		case l.merges && isMerge(key):
			for _, source := range mergeSources(m.Content[i+1]) {
				c.keys(source, l)
			}
		case l.merges && isNull(resolve(key)):
		case !slices.Contains(l.keys, name):
			c.add(key.Line, notFound(name, l))
		case !l.merges && !slices.Contains(l.keys, key.Value):
			// A known name, but written as an alias or in base64.
			c.add(key.Line, notFound(key.Value, l))
		}
	}
}

// field is a key of a mapping with its value.
type field struct {
	name       string
	key, value *yaml.Node
}

// inForce returns the known keys of a mapping with the values that the decoder
// uses: the mapping's own ones, then those of its merges, each with its nested
// merges before the next. The first value for a key wins. An overridden value
// grants nothing and is not looked at, whatever it holds.
func inForce(m *yaml.Node, l *level) []field {
	var fields []field
	taken, done := map[string]bool{}, map[*yaml.Node]bool{}
	var walk func(m *yaml.Node)
	walk = func(m *yaml.Node) {
		if done[m] {
			return
		}
		done[m] = true
		var sources []*yaml.Node
		for i := 0; i+1 < len(m.Content); i += 2 {
			key, value := m.Content[i], m.Content[i+1]
			if l.merges && isMerge(key) {
				sources = append(sources, mergeSources(value)...)
				continue
			}
			if name, ok := keyName(key); ok && !taken[name] && slices.Contains(l.keys, name) {
				taken[name] = true
				fields = append(fields, field{name, key, value})
			}
		}
		for _, source := range sources {
			walk(source)
		}
	}
	walk(m)
	return fields
}

// value checks the value of one key.
func (c *checker) value(f field, l *level) {
	switch f.name {
	case "stores":
		c.list(f, storeLevel)
	case "grants":
		c.list(f, grantLevel)
	case "organizations":
		c.list(f, organizationLevel)
	case "collections":
		c.list(f, nil)
	case "namespaces":
		// Not through an alias, and never empty: see Grant.Namespaces.
		if f.value.Kind != yaml.SequenceNode || len(f.value.Content) == 0 {
			c.add(f.key.Line, listsNothing)
			return
		}
		c.list(f, nil)
	case "personal":
		const mismatch = "personal must be true or false"
		if resolve(f.value).ShortTag() == mergeTag {
			c.add(f.value.Line, mismatch) // the decoder would leave it at false
			return
		}
		var b bool
		c.scalar(f.value, &b, mismatch)
	default:
		c.text(f.value)
	}
}

// list checks a list of mappings of the given level or, without one, of texts.
// An empty entry is a mistake in each: the decoder drops a null from the list,
// and a "namespaces" list that lost its only entry would mean every namespace.
func (c *checker) list(f field, entries *level) {
	n := resolve(f.value)
	if isNull(n) {
		return // as if the key were missing
	}
	if n.Kind != yaml.SequenceNode {
		c.add(f.value.Line, f.name+" must be a list")
		return
	}
	if c.valuesDone[visit{n, entries}] {
		return
	}
	c.valuesDone[visit{n, entries}] = true
	for _, entry := range n.Content {
		switch {
		case isBlank(resolve(entry)):
			c.add(entry.Line, emptyEntry(f.name))
		case entries != nil:
			c.mapping(entry, entries)
		default:
			c.text(entry)
		}
	}
}

func (c *checker) text(n *yaml.Node) {
	var s string
	c.scalar(n, &s, "a value must be text")
}

// scalar checks that the decoder can read a value into out. The library itself
// is asked, so that the check accepts neither more nor less.
func (c *checker) scalar(n *yaml.Node, out any, mismatch string) {
	value := resolve(n)
	switch {
	case value.Kind != yaml.ScalarNode:
		c.add(n.Line, mismatch)
	case value.Decode(out) == nil:
	case value.Style&yaml.TaggedStyle != 0:
		c.add(n.Line, `a value does not fit its "!!" tag; remove the tag, or put the value in quotes`)
	default:
		c.add(n.Line, mismatch)
	}
}

// resolve returns the node that an alias stands for.
func resolve(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode && n.Alias != nil {
		n = n.Alias
	}
	return n
}

// isNull reports whether the decoder reads a node as null. A text with the tag
// !!null is an error and not null.
func isNull(n *yaml.Node) bool {
	var v any
	return n.Kind == yaml.ScalarNode && n.ShortTag() == "!!null" && n.Decode(&v) == nil
}

// isBlank reports whether a list entry is null or a text without anything in it.
func isBlank(n *yaml.Node) bool {
	var s string
	return isNull(n) || n.Kind == yaml.ScalarNode && n.Decode(&s) == nil && strings.TrimSpace(s) == ""
}

// isMerge reports whether a key is "<<" without quotes. The decoder also takes
// any other key with the tag !!merge for it, which is an unknown key here.
func isMerge(key *yaml.Node) bool {
	return key.Kind == yaml.ScalarNode && key.ShortTag() == mergeTag && key.Value == "<<"
}

// mergeSources returns the mappings that the value of a "<<" key refers to.
// Anything else in its place is left to the decoder, which refuses it.
func mergeSources(value *yaml.Node) []*yaml.Node {
	candidates := []*yaml.Node{value}
	if value.Kind == yaml.SequenceNode {
		candidates = value.Content
	}
	var sources []*yaml.Node
	for _, n := range candidates {
		if n = resolve(n); n.Kind == yaml.MappingNode {
			sources = append(sources, n)
		}
	}
	return sources
}

// keyName returns the name that the decoder reads from a key. There is none for
// a null key, or for one that is not text.
func keyName(key *yaml.Node) (name string, ok bool) {
	key = resolve(key)
	if key.Kind != yaml.ScalarNode || isNull(key) || key.Decode(&name) != nil {
		return "", false
	}
	return name, true
}

// plainName matches a key that an error may repeat: one that can be a mistyped
// name. Anything else can be a token, for example in "tokenHash:<token>", where
// the space after the colon is missing.
var plainName = regexp.MustCompile(`^([A-Za-z]{1,20}|<<)$`)

func notFound(name string, l *level) string {
	if plainName.MatchString(name) {
		return fmt.Sprintf("field %s not found in %s", name, l.name)
	}
	return fmt.Sprintf("unknown key in %s; it is not repeated here, because it can be a token (is there a space after each colon?)", l.name)
}

func givenTwice(name string, l *level) string {
	if plainName.MatchString(name) {
		return fmt.Sprintf("field %s is given twice in %s", name, l.name)
	}
	return fmt.Sprintf("a key is given twice in %s; it is not repeated here, because it can be a token", l.name)
}

func emptyEntry(list string) string {
	what, missing := "entry", "an entry"
	switch list {
	case "namespaces":
		what, missing = "namespace", "a name"
	case "collections":
		what, missing = "collection id", "an id"
	}
	return fmt.Sprintf("empty %s in %s: write %s after the dash, or remove the entry", what, list, missing)
}

// syntaxError returns the error for a file that the YAML library cannot parse.
func syntaxError(err error) error {
	var e *yaml.LoadError
	if !errors.As(err, &e) {
		return decodeError(err)
	}
	switch e.Stage {
	case yaml.ReaderStage, yaml.ScannerStage, yaml.ParserStage:
		const text = "this is not valid YAML; look for an open quote or bracket, a tab or a wrong indentation"
		// The library gives the place where it gave up and, for some mistakes,
		// also where the unfinished part starts.
		if start, end := e.ContextMark.Line, e.Mark.Line; start > 0 && start < end {
			return fmt.Errorf("line %d to line %d: %s", start, end, text)
		}
		return errors.New(atLine(e.Mark.Line, text))
	case yaml.ComposerStage:
		if strings.HasPrefix(e.Message, "unknown anchor") {
			return errors.New(atLine(e.Mark.Line, `a value starts with "*", which YAML reads as an alias; put the value in quotes`))
		}
	}
	return decodeError(err)
}

// decodeError returns the error for a file that passed checkDocument and that
// the YAML library cannot decode all the same, such as a merge that contains
// itself.
func decodeError(err error) error {
	line := 0
	var e *yaml.LoadError
	if errors.As(err, &e) {
		line = e.Mark.Line
	}
	return errors.New(atLine(line, "the policy cannot be read; check the aliases, tags and merge keys"))
}

// atLine puts the line before a text, if it is known.
func atLine(line int, text string) string {
	if line <= 0 {
		return text
	}
	return fmt.Sprintf("line %d: %s", line, text)
}
