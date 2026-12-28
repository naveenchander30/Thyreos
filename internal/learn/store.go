package learn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/naveenchander30/thyreos/internal/fields"
)

const fileVersion = 1

// The file holds counters and the texts named in the package documentation, no hashes: client
// bitmaps are saved as the counts they stand for.
type fileProfile struct {
	Version   int             `json:"version"`
	Endpoints json.RawMessage `json:"endpoints"` // []fileEndpoint
	// Variable lists the path positions that are parameters whatever they contain.
	Variable json.RawMessage `json:"variable,omitempty"` // []filePath
	RuleIDs  map[string]int  `json:"rule_ids,omitempty"`
}

// decode reads one JSON value strictly.
func decode(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(into)
}

// decodeList calls f for each element of a JSON array, of which there may be at most limit.
// Lists are read this way because "[{},{},..." decoded in one go takes a hundred times its
// size in memory.
func decodeList[T any](data json.RawMessage, limit int, f func(*T) error) error {
	if len(data) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return errors.New("not a list")
	}
	for n := 0; dec.More(); n++ {
		if n == limit {
			return fmt.Errorf("list of more than %d", limit)
		}
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if err := f(&v); err != nil {
			return fmt.Errorf("element %d: %w", n, err)
		}
	}
	return nil
}

// filePath is a template: strings are literals, null is a parameter.
type filePath []*string

type fileEndpoint struct {
	Method  string          `json:"method"`
	Path    filePath        `json:"path"`
	Samples uint32          `json:"samples"`
	Clients uint32          `json:"clients"`
	First   int64           `json:"first"`
	Last    int64           `json:"last"`
	Params  json.RawMessage `json:"params,omitempty"` // []fileParam
}

type fileParam struct {
	Name    string                `json:"name"`
	Origin  string                `json:"origin"`
	Body    bool                  `json:"body,omitempty"`
	Present uint32                `json:"present"`
	Skipped uint32                `json:"skipped,omitempty"`
	First   int64                 `json:"first"`
	Last    int64                 `json:"last"`
	Empty   fileTally             `json:"empty"`
	Shapes  [numShapes]fileTally  `json:"shapes"`
	Lengths [numLens]fileTally    `json:"lengths"`
	Classes [numClasses]fileTally `json:"classes"`
	Enum    *fileEnum             `json:"enum,omitempty"` // absent: not an enumeration
}

type fileEnum struct {
	Values map[string]fileTally `json:"values,omitempty"`
	Rest   fileTally            `json:"rest"`
}

// fileTally is [count, clients].
type fileTally [2]uint32

func (t tally) file() fileTally { return fileTally{t.n, uint32(t.crowd())} }

// Save writes the profiles as JSON. Observe keeps running meanwhile.
func (l *Learner) Save(w io.Writer) error {
	f := fileProfile{Version: fileVersion}
	profiles, _ := l.snapshot(func(*endpoint) bool { return true })
	l.mu.RLock()
	wild := variable(l.root, nil, nil)
	l.mu.RUnlock()
	l.idMu.Lock()
	f.RuleIDs = make(map[string]int, len(l.ids))
	for k, id := range l.ids {
		f.RuleIDs[k] = id
	}
	l.idMu.Unlock()
	endpoints := make([]fileEndpoint, 0, len(profiles))
	for _, p := range profiles {
		fe, err := p.file()
		if err != nil {
			return err
		}
		endpoints = append(endpoints, fe)
	}
	var err error
	if f.Endpoints, err = json.Marshal(endpoints); err != nil {
		return err
	}
	if len(wild) > 0 {
		if f.Variable, err = json.Marshal(wild); err != nil {
			return err
		}
	}
	return json.NewEncoder(w).Encode(f)
}

// variable collects the paths of the positions marked wild.
func variable(n *node, segs []segment, out []filePath) []filePath {
	if n.wild {
		out = append(out, toFilePath(segs))
	}
	for _, name := range sortedKeys(n.lit) {
		out = variable(n.lit[name], append(segs, segment{name}), out)
	}
	if n.param != nil {
		out = variable(n.param, append(segs, segment{}), out)
	}
	return out
}

func toFilePath(segs []segment) filePath {
	out := make(filePath, len(segs))
	for i, s := range segs {
		if !s.isParam() {
			out[i] = &s.lit
		}
	}
	return out
}

func (p profile) file() (f fileEndpoint, err error) {
	e := p.ep
	f = fileEndpoint{Method: methods[p.method], Path: toFilePath(p.segs), Samples: e.samples,
		Clients: uint32(e.clients.count()), First: e.first, Last: e.last}
	params := make([]fileParam, 0, len(e.params))
	for key, q := range e.params {
		fp := fileParam{Name: key.name, Origin: originName(key.origin), Body: key.body,
			Present: q.present, Skipped: q.skipped, First: q.first, Last: q.last, Empty: q.empty.file()}
		for i, t := range q.shapes {
			fp.Shapes[i] = t.file()
		}
		for i, t := range q.lens {
			fp.Lengths[i] = t.file()
		}
		for i, t := range q.classes {
			fp.Classes[i] = t.file()
		}
		if !q.enum.closed {
			en := &fileEnum{Values: map[string]fileTally{}}
			rest := q.enum.rest
			for _, x := range q.enum.entries {
				if x.text != "" {
					en.Values[x.text] = x.file()
				} else {
					rest.merge(x.tally)
				}
			}
			en.Rest = rest.file()
			fp.Enum = en
		}
		params = append(params, fp)
	}
	slices.SortFunc(params, func(a, b fileParam) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.Origin, b.Origin)*2 + btoi(a.Body) - btoi(b.Body)
	})
	if len(params) > 0 {
		f.Params, err = json.Marshal(params)
	}
	return f, err
}

// Load replaces the profiles with saved ones. If the file is not valid nothing changes.
// Client counts continue from the saved ones only once more clients than that were seen
// again, so that a restart does not count anybody twice.
func (l *Learner) Load(r io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(r, l.opt.MaxProfileBytes+1))
	if err != nil {
		return fmt.Errorf("learn: reading profiles: %w", err)
	}
	if int64(len(data)) > l.opt.MaxProfileBytes {
		return fmt.Errorf("learn: profiles are larger than %d bytes", l.opt.MaxProfileBytes)
	}
	var version struct {
		Version int `json:"version"`
	}
	if err := json.Unmarshal(data, &version); err != nil {
		return fmt.Errorf("learn: profiles: %w", err)
	}
	if version.Version != fileVersion {
		return fmt.Errorf("learn: profiles have version %d, want %d", version.Version, fileVersion)
	}
	var f fileProfile
	if err := decode(data, &f); err != nil {
		return fmt.Errorf("learn: profiles: %w", err)
	}
	root, endpoints, params, err := l.build(&f)
	if err != nil {
		return fmt.Errorf("learn: profiles: %w", err)
	}
	ids := make(map[string]int, len(f.RuleIDs))
	used := map[int]bool{}
	for key, id := range f.RuleIDs {
		if len(key) > 4*maxPathLen || used[id] || len(f.RuleIDs) > maxIDs {
			return errors.New("learn: profiles: bad rule ids")
		}
		used[id] = true
		// Ids from a range configured earlier are assigned anew.
		if id >= l.opt.IDBase && id < l.opt.IDBase+l.opt.IDCount {
			ids[key] = id
		}
	}

	l.mu.Lock()
	l.root = root
	l.endpoints, l.nodes = endpoints, root.size()
	l.params.Store(int64(params))
	l.mu.Unlock()
	l.idMu.Lock()
	l.ids = ids
	l.idMu.Unlock()
	return nil
}

func (p filePath) segments() ([]segment, error) {
	if len(p) > maxSegments {
		return nil, errors.New("path too deep")
	}
	segs := make([]segment, len(p))
	for i, s := range p {
		if s == nil {
			continue
		}
		if !safeLiteral(*s) {
			return nil, fmt.Errorf("bad path segment %.40q", *s)
		}
		segs[i].lit = *s
	}
	return segs, nil
}

func (l *Learner) build(f *fileProfile) (root *node, endpoints, params int, err error) {
	root = &node{}
	nodes := 0
	insert := func(p filePath) (*node, error) {
		segs, err := p.segments()
		if err != nil {
			return nil, err
		}
		n, created := root.insert(segs)
		if nodes += created; nodes > l.maxNodes() {
			return nil, errors.New("too many path segments")
		}
		return n, nil
	}
	now := l.opt.Now().Unix()
	err = decodeList(f.Endpoints, l.opt.MaxEndpoints, func(fe *fileEndpoint) error {
		n, err := insert(fe.Path)
		if err != nil {
			return err
		}
		m := methodIndex(fe.Method)
		if m < 0 || n.eps[m] != nil {
			return errors.New("unknown method or duplicate")
		}
		if n.eps[m], err = l.buildEndpoint(fe, now); err != nil {
			return err
		}
		endpoints++
		if params += len(n.eps[m].params); params > l.opt.MaxParams {
			return fmt.Errorf("more than %d parameters", l.opt.MaxParams)
		}
		return nil
	})
	if err != nil {
		return nil, 0, 0, fmt.Errorf("endpoints: %w", err)
	}
	err = decodeList(f.Variable, l.maxNodes()+1, func(p *filePath) error {
		n, err := insert(*p)
		if err == nil {
			n.wild = true
		}
		return err
	})
	if err != nil {
		return nil, 0, 0, fmt.Errorf("variable: %w", err)
	}
	return root, endpoints, params, nil
}

func validPeriod(first, last, now int64) bool {
	return 0 <= first && first <= last && last <= now+day // clocks may differ a little
}

func (l *Learner) buildEndpoint(f *fileEndpoint, now int64) (*endpoint, error) {
	if !validPeriod(f.First, f.Last, now) || f.Clients > f.Samples {
		return nil, errors.New("inconsistent counts or times")
	}
	e := &endpoint{uid: l.uid.Add(1), samples: f.Samples, first: f.First, last: f.Last,
		params: map[paramKey]*param{}}
	e.clients.base = f.Clients
	err := decodeList(f.Params, l.opt.MaxParamsPerEndpoint, func(fp *fileParam) error {
		key := paramKey{name: fp.Name, body: fp.Body}
		for o := fields.FromUnknown + 1; o <= fields.FromGraphQL; o++ {
			if learnable(o) && originName(o) == fp.Origin {
				key.origin = o
			}
		}
		if key.origin == fields.FromUnknown || !validName(key.name) || e.params[key] != nil {
			return errors.New("bad name or origin, or duplicate")
		}
		p, err := l.buildParam(fp, f.Samples, now)
		e.params[key] = p
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("params: %w", err)
	}
	return e, nil
}

func (l *Learner) buildParam(f *fileParam, samples uint32, now int64) (*param, error) {
	bad := errors.New("inconsistent counts or times")
	if !validPeriod(f.First, f.Last, now) || f.Present > samples || f.Skipped > samples {
		return nil, bad
	}
	ok := true
	load := func(t fileTally) tally {
		// The sketch never estimates more than 267 clients.
		ok = ok && t[1] <= t[0] && t[1] <= 1000 && (t[0] == 0 || t[1] > 0)
		return tally{n: t[0], base: uint16(min(t[1], 1000))}
	}
	p := &param{present: f.Present, skipped: f.Skipped, first: f.First, last: f.Last, empty: load(f.Empty)}
	var shapes, lens uint64
	for i, t := range f.Shapes {
		p.shapes[i] = load(t)
		shapes += uint64(t[0])
	}
	for i, t := range f.Lengths {
		p.lens[i] = load(t)
		lens += uint64(t[0])
	}
	for i, t := range f.Classes {
		p.classes[i] = load(t)
		ok = ok && uint64(t[0]) <= shapes
	}
	// Counters stop at their maximum, one by one, so beyond it the sums may differ.
	if !ok || shapes != lens && max(shapes, lens) < 1<<32-1 {
		return nil, bad
	}
	if f.Enum == nil {
		p.enum.closed = true
		return p, nil
	}
	if len(f.Enum.Values) > maxEnumTracked {
		return nil, errors.New("too many enumeration values")
	}
	p.enum.rest = load(f.Enum.Rest)
	for _, text := range sortedKeys(f.Enum.Values) {
		if !isIdentifier(text) {
			return nil, errors.New("bad enumeration value")
		}
		p.enum.entries = append(p.enum.entries, enumEntry{tally: load(f.Enum.Values[text]),
			hash: sum(l.valueKey, text), text: text})
	}
	if !ok || p.enum.total() > shapes && shapes < 1<<32-1 {
		return nil, bad
	}
	return p, nil
}
