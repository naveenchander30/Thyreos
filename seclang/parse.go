package seclang

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
)

const (
	maxIncludeDepth = 32
	// Without cycles a few files that include each other repeatedly could still expand
	// without end, so the total is limited too.
	maxIncludes     = 10_000
	maxIncludeBytes = 64 << 20
)

// Error is a mistake in the rule text and where the directive that holds it starts.
type Error struct {
	Pos
	Err error
}

func (e *Error) Error() string { return fmt.Sprintf("%s:%d: %v", e.File, e.Line, e.Err) }

// Unwrap returns the error without its position.
func (e *Error) Unwrap() error { return e.Err }

// Parse parses rule text. name is only used in positions. Errors are of type *Error; an
// unknown directive or action is an error, never ignored.
//
// Include directives, globs allowed, are read from fsys. A path is looked up next to the
// including file first, then from the root of fsys; text itself has no directory, so its
// includes start at the root. A leading slash means the root as well. The files of a glob are
// read in sorted order. A glob may match nothing, but its directory must exist.
//
// The File of an included rule is its path in fsys, which is also what the relative file
// names of @pmFromFile and the like refer to.
//
// SecDefaultAction affects the rules after it. In a chain only the first rule carries a
// Disposition, a Status and a SkipAfter; the links have Pass, 0 and "".
func Parse(fsys fs.FS, name, text string) (*File, error) {
	p := &parser{fsys: fsys, file: new(File), ids: map[int]Pos{}}
	for i := range p.defaults {
		p.defaults[i] = builtinDefaults
	}
	if err := p.parseText(name, "", text); err != nil {
		return nil, err
	}
	return p.file, nil
}

type parser struct {
	fsys     fs.FS
	file     *File
	ids      map[int]Pos
	defaults [6]defaults // by phase

	first, last *Rule // of the chain that awaits its next link, or nil

	stack    []string // files being included
	includes int
	bytes    int
}

// parseText parses one file. dir is where its relative includes are looked up first.
func (p *parser) parseText(name, dir, text string) error {
	r := newLineReader(text)
	for {
		line, n, ok := r.next()
		if !ok {
			break
		}
		pos := Pos{File: name, Line: n}
		if err := p.directive(pos, dir, line); err != nil {
			// An error from an included file already has the more useful position.
			if e := (*Error)(nil); errors.As(err, &e) {
				return e
			}
			return &Error{Pos: pos, Err: err}
		}
	}
	return p.endChain()
}

// endChain reports a chain that is still open.
func (p *parser) endChain() error {
	if p.last == nil {
		return nil
	}
	return &Error{Pos: p.last.Pos, Err: errors.New("chain is not followed by another rule")}
}

func (p *parser) directive(pos Pos, dir, line string) error {
	args, err := splitArgs(line)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return nil // a line holding nothing but a continuation backslash
	}
	name, args := args[0], args[1:]
	key := strings.ToLower(name)
	if key != "secrule" && key != "secaction" {
		if err := p.endChain(); err != nil {
			return err
		}
	}
	if err := p.dispatch(pos, dir, key, args); err != nil {
		if errors.Is(err, errUnknownDirective) {
			return fmt.Errorf("%w %s", err, clip(name))
		}
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

var errUnknownDirective = errors.New("unknown directive")

func (p *parser) dispatch(pos Pos, dir, key string, args []string) error {
	switch key {
	case "secrule":
		if len(args) != 2 && len(args) != 3 {
			return fmt.Errorf("want targets, an operator and actions, got %d arguments", len(args))
		}
		return p.rule(pos, args)
	case "secaction":
		if err := wantArgs(args, 1); err != nil {
			return err
		}
		return p.rule(pos, args)
	case "secdefaultaction":
		if err := wantArgs(args, 1); err != nil {
			return err
		}
		return p.defaultAction(args[0])
	case "secmarker":
		if err := wantArgs(args, 1); err != nil {
			return err
		}
		p.add(&Marker{Pos: pos, Name: args[0]})
		return nil
	case "secruleupdatetargetbyid":
		return p.updateTargetByID(pos, args)
	case "secruleupdatetargetbytag":
		return p.updateTarget(pos, "tag", args)
	case "secruleupdatetargetbymsg":
		return p.updateTarget(pos, "msg", args)
	case "include":
		if err := wantArgs(args, 1); err != nil {
			return err
		}
		return p.include(dir, args[0])
	}

	name, ok := passedOn[key]
	if !ok {
		return errUnknownDirective
	}
	switch key {
	case "secresponsebodymimetypesclear":
		if err := wantArgs(args, 0); err != nil {
			return err
		}
	case "secruleremovebyid":
		// The ids may be separate arguments or one quoted list.
		args = strings.Fields(strings.Join(args, " "))
		for _, id := range args {
			if err := checkIDRange(id); err != nil {
				return err
			}
		}
		fallthrough
	default:
		if len(args) == 0 {
			return errNoArgument
		}
	}
	p.add(&Directive{Pos: pos, Name: name, Args: args})
	return nil
}

func (p *parser) add(i Item) { p.file.Items = append(p.file.Items, i) }

func wantArgs(args []string, n int) error {
	if len(args) != n || slices.Contains(args, "") {
		return fmt.Errorf("want %d non-empty argument(s), got %d", n, len(args))
	}
	return nil
}

// rule parses a SecRule (two or three arguments) or a SecAction (one).
func (p *parser) rule(pos Pos, args []string) error {
	r := &Rule{Pos: pos, Unconditional: len(args) == 1}
	actions := args[0]
	if !r.Unconditional {
		var err error
		if r.Variables, err = ParseVariables(args[0]); err != nil {
			return err
		}
		if !slices.ContainsFunc(r.Variables, func(v Variable) bool { return !v.Exclude }) {
			return errors.New("every target is an exclusion, so the rule could never match")
		}
		if r.Operator, err = parseOperator(args[1]); err != nil {
			return err
		}
		actions = ""
		if len(args) == 3 {
			actions = args[2]
		}
	}
	ra, err := parseRuleActions(r, actions)
	if err != nil {
		return err
	}
	if r.ID != 0 {
		if other, dup := p.ids[r.ID]; dup {
			return fmt.Errorf("id %d is already used at %s:%d", r.ID, other.File, other.Line)
		}
		p.ids[r.ID] = pos
	}

	if p.last == nil {
		if err := p.start(r, ra); err != nil {
			return err
		}
	} else if err := p.link(r, ra); err != nil {
		return err
	}
	if ra.chain {
		p.last = r
	} else {
		p.first, p.last = nil, nil
	}
	return nil
}

// start completes a rule that is not the link of a chain.
func (p *parser) start(r *Rule, ra ruleActions) error {
	if r.ID == 0 {
		return errors.New("id missing")
	}
	r.Phase = ra.phase
	if r.Phase == 0 {
		r.Phase = 2
	}
	d := ra.merge(p.defaults[r.Phase])
	r.Disposition, r.Status = d.disposition, d.status
	r.Log, r.AuditLog, r.Transforms = d.log, d.audit, d.transforms
	p.first = r
	p.add(r)
	return nil
}

// link appends r to the open chain.
func (p *parser) link(r *Rule, ra ruleActions) error {
	switch {
	case ra.disposition != nil || ra.block || ra.status != 0:
		return errors.New("only the first rule of a chain can have a disruptive action or status")
	case r.SkipAfter != "":
		return errors.New("only the first rule of a chain can have skipAfter")
	case ra.phase != 0 && ra.phase != p.first.Phase:
		return fmt.Errorf("phase %d differs from phase %d of the chain", ra.phase, p.first.Phase)
	}
	r.Phase = p.first.Phase
	d := ra.merge(p.defaults[r.Phase])
	r.Log, r.AuditLog, r.Transforms = d.log, d.audit, d.transforms
	p.last.Chain = r
	return nil
}

func (p *parser) defaultAction(s string) error {
	phase, d, err := parseDefaultAction(s)
	if err != nil {
		return err
	}
	if p.defaults[phase].defined {
		return fmt.Errorf("already given for phase %d", phase)
	}
	p.defaults[phase] = d
	return nil
}

// updateTargetByID adds one item for each id or range; the last argument holds the targets.
func (p *parser) updateTargetByID(pos Pos, args []string) error {
	if len(args) < 2 {
		return errors.New("want rule ids and targets")
	}
	vars, err := ParseVariables(args[len(args)-1])
	if err != nil {
		return err
	}
	ids := strings.Fields(strings.Join(args[:len(args)-1], " "))
	if len(ids) == 0 {
		return errors.New("want rule ids and targets")
	}
	for _, id := range ids {
		if err := checkIDRange(id); err != nil {
			return err
		}
		p.add(&UpdateTarget{Pos: pos, By: "id", Match: id, Variables: vars})
	}
	return nil
}

func (p *parser) updateTarget(pos Pos, by string, args []string) error {
	if err := wantArgs(args, 2); err != nil {
		return err
	}
	vars, err := ParseVariables(args[1])
	if err != nil {
		return err
	}
	p.add(&UpdateTarget{Pos: pos, By: by, Match: args[0], Variables: vars})
	return nil
}

func (p *parser) include(dir, pattern string) error {
	if p.fsys == nil {
		return errors.New("no file system to include from")
	}
	if len(p.stack) >= maxIncludeDepth {
		return fmt.Errorf("nested more than %d levels deep", maxIncludeDepth)
	}
	files, err := p.find(dir, pattern)
	if err != nil {
		return err
	}
	for _, name := range files {
		if slices.Contains(p.stack, name) {
			return fmt.Errorf("%s includes itself", name)
		}
		if p.includes++; p.includes > maxIncludes {
			return fmt.Errorf("more than %d files", maxIncludes)
		}
		text, err := p.read(name)
		if err != nil {
			return err
		}
		p.stack = append(p.stack, name)
		if err := p.parseText(name, path.Dir(name), text); err != nil {
			return err
		}
		p.stack = p.stack[:len(p.stack)-1]
	}
	return nil
}

// find returns the files a path or glob stands for.
func (p *parser) find(dir, pattern string) ([]string, error) {
	var candidates []string
	if dir != "" && !strings.HasPrefix(pattern, "/") {
		candidates = append(candidates, path.Join(dir, pattern))
	}
	if root := path.Clean(strings.TrimLeft(pattern, "/")); !slices.Contains(candidates, root) {
		candidates = append(candidates, root)
	}
	glob := strings.ContainsAny(pattern, "*?[")
	dirExists := false
	for _, c := range candidates {
		if !fs.ValidPath(c) {
			continue
		}
		if !glob {
			if _, err := fs.Stat(p.fsys, c); err == nil {
				return []string{c}, nil
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
			continue
		}
		files, err := fs.Glob(p.fsys, c)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", clip(pattern), err)
		}
		if len(files) > 0 {
			slices.Sort(files)
			return files, nil
		}
		if _, err := fs.Stat(p.fsys, path.Dir(c)); err == nil {
			dirExists = true
		}
	}
	if dirExists {
		return nil, nil
	}
	return nil, fmt.Errorf("%s: %w", clip(pattern), fs.ErrNotExist)
}

func (p *parser) read(name string) (string, error) {
	f, err := p.fsys.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var b strings.Builder
	n, err := io.Copy(&b, io.LimitReader(f, int64(maxIncludeBytes-p.bytes)+1))
	if err != nil {
		return "", err
	}
	if p.bytes += int(n); p.bytes > maxIncludeBytes {
		return "", fmt.Errorf("included files exceed %d bytes", maxIncludeBytes)
	}
	return b.String(), nil
}
