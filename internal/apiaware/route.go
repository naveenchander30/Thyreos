package apiaware

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// routes finds the operation for a path.
type routes struct {
	static    map[string]*pathItem // by segments joined with NUL
	templates map[int][]*pathItem  // by number of segments, most concrete first
}

type pathItem struct {
	segments []segment
	shape    string // the template without the names of its parameters
	ops      map[string]*operation
}

// segment is one part of a path template between slashes.
type segment struct {
	literal string
	names   []string       // parameters; none for a literal segment
	re      *regexp.Regexp // for a mixture of text and parameters
}

type routeBuilder struct {
	index map[string]*pathItem // by template
	items []*pathItem
}

func (b *routeBuilder) add(template, method string, op *operation) error {
	item := b.index[template]
	if item == nil {
		item = &pathItem{ops: map[string]*operation{}}
		for _, s := range strings.Split(strings.TrimPrefix(template, "/"), "/") {
			seg, shape, err := parseSegment(s)
			if err != nil {
				return err
			}
			item.segments = append(item.segments, seg)
			item.shape += "/" + shape
		}
		b.index[template] = item
		b.items = append(b.items, item)
	}
	item.ops[method] = op
	return nil
}

func parseSegment(s string) (segment, string, error) {
	var seg segment
	var shape, pattern strings.Builder
	for s != "" {
		open := strings.IndexByte(s, '{')
		if open < 0 {
			open = len(s)
		}
		text, err := unescapePercent(s[:open], false)
		if err != nil {
			return seg, "", err
		}
		seg.literal += text
		shape.WriteString(text)
		pattern.WriteString(regexp.QuoteMeta(text))
		if s = s[open:]; s == "" {
			break
		}
		end := strings.IndexByte(s, '}')
		if end <= 1 {
			return seg, "", errors.New("a path parameter is not closed or has no name")
		}
		seg.names = append(seg.names, s[1:end])
		shape.WriteString("{}")
		pattern.WriteString("((?s:.+))")
		s = s[end+1:]
	}
	if len(seg.names) > 0 && shape.Len() > len("{}") {
		re, err := regexp.Compile("^" + pattern.String() + "$")
		if err != nil {
			return seg, "", fmt.Errorf("path segment cannot be matched: %w", err)
		}
		seg.re = re
	}
	return seg, shape.String(), nil
}

func templateNames(path string) []string {
	var names []string
	for _, s := range strings.Split(path, "/") {
		if seg, _, err := parseSegment(s); err == nil {
			names = append(names, seg.names...)
		}
	}
	return names
}

// class orders segments: text before mixtures before parameters.
func (s segment) class() int {
	switch {
	case len(s.names) == 0:
		return 0
	case s.re != nil:
		return 1
	}
	return 2
}

func (b *routeBuilder) build(c *compiler) routes {
	r := routes{static: map[string]*pathItem{}, templates: map[int][]*pathItem{}}
	shapes := map[string]bool{}
	for _, item := range b.items {
		if shapes[item.shape] {
			c.warn("#/paths", "more than one path has the form %s", clip(item.shape))
		}
		shapes[item.shape] = true
		if !slices.ContainsFunc(item.segments, func(s segment) bool { return len(s.names) > 0 }) {
			key := make([]string, len(item.segments))
			for i, s := range item.segments {
				key[i] = s.literal
			}
			r.static[strings.Join(key, "\x00")] = item
			continue
		}
		n := len(item.segments)
		r.templates[n] = append(r.templates[n], item)
	}
	for _, list := range r.templates {
		slices.SortStableFunc(list, func(a, b *pathItem) int {
			for i := range a.segments {
				x, y := a.segments[i], b.segments[i]
				// Among mixtures, more fixed text is more specific.
				if c := cmp.Or(cmp.Compare(x.class(), y.class()), cmp.Compare(len(y.literal), len(x.literal))); c != 0 {
					return c
				}
			}
			return strings.Compare(a.shape, b.shape)
		})
	}
	return r
}

// find returns the path item for the segments of a request path, which are decoded, and
// the values of the path parameters. Templates that differ only in the names of their
// parameters count as one, so the one that has the method is preferred.
func (r *routes) find(segments []string, method string) (*pathItem, map[string]string) {
	if item := r.static[strings.Join(segments, "\x00")]; item != nil {
		return item, nil
	}
	if slices.Contains(segments, ".") || slices.Contains(segments, "..") {
		// The server may resolve these to another path, so they are no parameter values.
		return nil, nil
	}
	var first *pathItem
	var values map[string]string
	for _, item := range r.templates[len(segments)] {
		if first != nil && item.shape != first.shape {
			break
		}
		got, ok := item.match(segments)
		if !ok {
			continue
		}
		if item.operation(method) != nil {
			return item, got
		}
		if first == nil {
			first, values = item, got
		}
	}
	return first, values
}

func (item *pathItem) match(segments []string) (map[string]string, bool) {
	values := map[string]string{}
	for i, s := range item.segments {
		got := segments[i]
		switch s.class() {
		case 0:
			if got != s.literal {
				return nil, false
			}
		case 1:
			m := s.re.FindStringSubmatch(got)
			if m == nil {
				return nil, false
			}
			for j, name := range s.names {
				values[name] = m[j+1]
			}
		default:
			if got == "" {
				return nil, false
			}
			values[s.names[0]] = got
		}
	}
	return values, true
}

// operation returns the operation for a method. HEAD is answered wherever GET is.
func (item *pathItem) operation(method string) *operation {
	op := item.ops[method]
	if op == nil && method == "HEAD" {
		op = item.ops["GET"]
	}
	return op
}

func (item *pathItem) allowed() string {
	var list []string
	for m := range item.ops {
		list = append(list, m)
	}
	slices.Sort(list)
	return strings.Join(list, ", ")
}

var errPercent = errors.New("invalid percent-encoding")

// unescapePercent decodes percent-encoding strictly; plus says whether "+" is a space.
func unescapePercent(s string, plus bool) (string, error) {
	if !strings.Contains(s, "%") && !(plus && strings.Contains(s, "+")) {
		return s, nil
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '%':
			if i+2 >= len(s) {
				return "", errPercent
			}
			r, ok := hexRune(s[i+1 : i+3])
			if !ok {
				return "", errPercent
			}
			b = append(b, byte(r))
			i += 2
		case plus && s[i] == '+':
			b = append(b, ' ')
		default:
			b = append(b, s[i])
		}
	}
	return string(b), nil
}
