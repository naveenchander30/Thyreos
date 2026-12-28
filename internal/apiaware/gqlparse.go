package apiaware

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Bounds on what the parser takes apart. Beyond them the document is left as it is.
const (
	maxGraphQLTokens  = 50_000
	maxGraphQLNesting = 200
)

// part is a value the client chose: a literal, a comment or an unusual name.
type part struct{ name, value string }

// definition holds the counts of one operation or fragment, without the fragments it uses.
type definition struct {
	fields, aliases, depth int
	spreads                []spread
}

type spread struct {
	name  string
	depth int // enclosing fields
}

// document is a parsed executable document.
type document struct {
	parts         []part
	fragments     map[string]*definition
	definitions   []*definition // both, in document order
	directives    int           // most directives in one place
	introspection bool
}

// gqlParser is a recursive descent parser. The first error sticks, and turns the current
// token into the end of the document so that every loop stops.
type gqlParser struct {
	lex   lexer
	tok   token
	err   error
	nest  int
	path  []string
	def   *definition
	doc   *document
	limit int // parts
}

// parseGraphQL parses src. tokens is the number of tokens that may be read, and is reduced
// by those that were.
func parseGraphQL(src string, tokens *int, maxParts int) (*document, error) {
	if !utf8.ValidString(src) {
		return nil, errSyntax
	}
	p := &gqlParser{
		lex:   lexer{src: src, tokens: *tokens},
		doc:   &document{fragments: map[string]*definition{}},
		limit: maxParts,
	}
	p.advance()
	for first := true; p.err == nil && (first || p.tok.kind != tEOF); first = false {
		p.definition()
	}
	*tokens = max(p.lex.tokens, 0)
	if p.err != nil {
		return nil, p.err
	}
	if p.lex.comments.Len() > 0 {
		p.path = []string{"comment"}
		p.emit(p.lex.comments.String())
	}
	return p.doc, p.err
}

func (p *gqlParser) fail(err error) {
	if p.err == nil {
		p.err = err
	}
	p.tok = token{}
}

func (p *gqlParser) advance() {
	if p.err != nil {
		return
	}
	t, err := p.lex.next()
	if err != nil {
		p.fail(err)
		return
	}
	p.tok = t
}

func (p *gqlParser) at(punct string) bool { return p.tok.kind == tPunct && p.tok.text == punct }

// accept consumes the punctuator if it comes next.
func (p *gqlParser) accept(punct string) bool {
	if !p.at(punct) {
		return false
	}
	p.advance()
	return true
}

func (p *gqlParser) expect(punct string) {
	if !p.accept(punct) {
		p.fail(errSyntax)
	}
}

// enter guards recursion; leave undoes it.
func (p *gqlParser) enter() bool {
	if p.nest++; p.nest > maxGraphQLNesting {
		p.fail(errNesting)
		return false
	}
	return p.err == nil
}

func (p *gqlParser) leave() { p.nest-- }

func (p *gqlParser) push(s string) { p.path = append(p.path, s) }
func (p *gqlParser) pop()          { p.path = p.path[:len(p.path)-1] }

// emit records a client-chosen value under the current path.
func (p *gqlParser) emit(value string) {
	name := ""
	for _, s := range p.path {
		name = joinName(name, s)
	}
	p.emitAs(name, value)
}

func (p *gqlParser) emitAs(name, value string) {
	if len(p.doc.parts) >= p.limit {
		p.fail(errManyParts)
		return
	}
	p.doc.parts = append(p.doc.parts, part{name, value})
}

// introspectionNames are the names with two underscores that the specification defines.
// Any other such name, "__proto__" for one, is shown to the rules.
var introspectionNames = map[string]bool{
	"__typename": true, "__schema": true, "__type": true,
	"__Schema": true, "__Type": true, "__TypeKind": true, "__Field": true,
	"__InputValue": true, "__EnumValue": true, "__Directive": true, "__DirectiveLocation": true,
}

func ordinaryName(s string) bool {
	return len(s) <= maxNameLen && (!strings.HasPrefix(s, "__") || introspectionNames[s])
}

// name consumes a name. Names are the one thing a client writes that may disappear, so
// unusual ones are recorded.
func (p *gqlParser) name() string {
	if p.tok.kind != tName {
		p.fail(errSyntax)
		return ""
	}
	s := p.tok.text
	if !ordinaryName(s) {
		p.emitAs("name", s)
	}
	p.advance()
	return s
}

func (p *gqlParser) definition() {
	p.def, p.path = &definition{}, p.path[:0]
	p.doc.definitions = append(p.doc.definitions, p.def)
	switch {
	case p.at("{"):
		p.selectionSet(0)
	case p.tok.kind != tName:
		p.fail(errSyntax)
	case p.tok.text == "query" || p.tok.text == "mutation" || p.tok.text == "subscription":
		p.advance()
		if p.tok.kind == tName {
			p.name()
		}
		if p.accept("(") {
			p.variableDefinitions()
		}
		p.directives(false)
		p.selectionSet(0)
	case p.tok.text == "fragment":
		p.advance()
		name := p.fragmentName()
		if _, dup := p.doc.fragments[name]; dup {
			// Which one counts is up to the server.
			p.fail(errSyntax)
			return
		}
		p.doc.fragments[name] = p.def
		if p.tok.kind != tName || p.tok.text != "on" {
			p.fail(errSyntax)
			return
		}
		p.advance()
		p.push(p.name())
		p.directives(false)
		p.selectionSet(0)
	default:
		p.fail(errSyntax)
	}
}

func (p *gqlParser) fragmentName() string {
	if p.tok.text == "on" {
		p.fail(errSyntax)
	}
	return p.name()
}

func (p *gqlParser) variableDefinitions() {
	for first := true; p.err == nil && (first || !p.at(")")); first = false {
		p.expect("$")
		p.path = append(p.path, "var", p.name())
		p.expect(":")
		p.typeRef()
		if p.accept("=") {
			p.value(true)
		}
		p.directives(true)
		p.path = p.path[:0]
	}
	p.expect(")")
}

func (p *gqlParser) typeRef() {
	if !p.enter() {
		return
	}
	defer p.leave()
	if p.accept("[") {
		p.typeRef()
		p.expect("]")
	} else {
		p.name()
	}
	p.accept("!")
}

func (p *gqlParser) directives(constant bool) {
	n := 0
	for p.accept("@") {
		n++
		p.path = append(p.path, "directive", p.name())
		p.arguments(constant)
		p.path = p.path[:len(p.path)-2]
	}
	p.doc.directives = max(p.doc.directives, n)
}

func (p *gqlParser) arguments(constant bool) {
	if !p.accept("(") {
		return
	}
	for first := true; p.err == nil && (first || !p.at(")")); first = false {
		p.push(p.name())
		p.expect(":")
		p.value(constant)
		p.pop()
	}
	p.expect(")")
}

// selectionSet parses a selection set inside depth fields.
func (p *gqlParser) selectionSet(depth int) {
	if !p.enter() {
		return
	}
	defer p.leave()
	p.expect("{")
	for first := true; p.err == nil && (first || !p.at("}")); first = false {
		if p.accept("...") {
			p.fragment(depth)
		} else {
			p.field(depth + 1)
		}
	}
	p.expect("}")
}

func (p *gqlParser) field(depth int) {
	name := p.name()
	if p.accept(":") {
		p.def.aliases++
		name = p.name()
	}
	p.def.fields++
	p.def.depth = max(p.def.depth, depth)
	if name == "__schema" || name == "__type" {
		p.doc.introspection = true
	}
	p.push(name)
	p.arguments(false)
	p.directives(false)
	if p.at("{") {
		p.selectionSet(depth)
	}
	p.pop()
}

// fragment parses what follows "...": a spread or an inline fragment.
func (p *gqlParser) fragment(depth int) {
	if p.tok.kind == tName && p.tok.text != "on" {
		p.def.spreads = append(p.def.spreads, spread{p.fragmentName(), depth})
		p.directives(false)
		return
	}
	if p.tok.kind == tName {
		p.advance()
		p.name()
	}
	p.directives(false)
	p.selectionSet(depth)
}

func (p *gqlParser) value(constant bool) {
	if !p.enter() {
		return
	}
	defer p.leave()
	switch t := p.tok; {
	case t.kind == tNumber:
		p.emit(t.text)
		p.advance()
	case t.kind == tString:
		p.emit(t.text)
		if t.raw != "" {
			p.emit(t.raw)
		}
		p.advance()
	case t.kind == tName:
		if t.text != "true" && t.text != "false" && t.text != "null" {
			p.emit(t.text)
		}
		p.advance()
	case p.at("$") && !constant:
		p.advance()
		p.name()
	case p.accept("["):
		for i := 0; p.err == nil && !p.at("]"); i++ {
			p.push(strconv.Itoa(i))
			p.value(constant)
			p.pop()
		}
		p.expect("]")
	case p.accept("{"):
		for p.err == nil && !p.at("}") {
			p.push(p.name())
			p.expect(":")
			p.value(constant)
			p.pop()
		}
		p.expect("}")
	default:
		p.fail(errSyntax)
	}
}

// measure returns the counts of the largest operation or fragment with every spread
// expanded, and whether a fragment uses itself. Each definition is visited once, so
// fragments that multiply each other cost nothing here.
func (d *document) measure() (total definition, cycle bool) {
	const huge = 1 << 40
	done := map[*definition]*definition{}
	var visit func(*definition) *definition
	visit = func(def *definition) *definition {
		if sum, ok := done[def]; ok {
			if sum == nil {
				cycle = true
				return &definition{}
			}
			return sum
		}
		done[def] = nil
		sum := &definition{fields: def.fields, aliases: def.aliases, depth: def.depth}
		for _, s := range def.spreads {
			frag := d.fragments[s.name]
			if frag == nil {
				continue
			}
			f := visit(frag)
			sum.fields = min(sum.fields+f.fields, huge)
			sum.aliases = min(sum.aliases+f.aliases, huge)
			sum.depth = max(sum.depth, s.depth+f.depth)
		}
		done[def] = sum
		return sum
	}
	for _, def := range d.definitions {
		sum := visit(def)
		total.fields = max(total.fields, sum.fields)
		total.aliases = max(total.aliases, sum.aliases)
		total.depth = max(total.depth, sum.depth)
	}
	return total, cycle
}
