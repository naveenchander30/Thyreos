package learn

import (
	"math/bits"
	"slices"
	"strings"
)

// node is one position in the tree of path templates. The tree is only changed under
// Learner.mu held for writing.
type node struct {
	lit   map[string]*node
	param *node
	wild  bool // every segment that is not in lit belongs to param
	eps   [len(methods)]*endpoint
	// variety is guarded by Learner.newcomers.mu.
	variety variety
}

// resolve follows segs through the tree, turning literals into parameters where the tree says
// so. It returns the endpoint, or nil. If an unknown literal was met, at is the node below
// which it is missing and i its index in segs.
func (n *node) resolve(method int, segs []segment) (ep *endpoint, at *node, i int) {
	for i = range segs {
		s := &segs[i]
		if n == nil {
			break // the remaining literals stay as they are
		}
		if s.isParam() {
			n = n.param
			continue
		}
		if child := n.lit[s.lit]; child != nil {
			n = child
			continue
		}
		if n.wild {
			s.lit = ""
			n = n.param
			continue
		}
		return nil, n, i
	}
	if n == nil {
		return nil, nil, 0
	}
	return n.eps[method], nil, 0
}

// insert creates the nodes for segs. It returns the last one and how many are new.
func (n *node) insert(segs []segment) (last *node, created int) {
	for _, s := range segs {
		if s.isParam() {
			if n.param == nil {
				n.param = &node{}
				created++
			}
			n = n.param
			continue
		}
		child := n.lit[s.lit]
		if child == nil {
			child = &node{}
			created++
			if n.lit == nil {
				n.lit = map[string]*node{}
			}
			n.lit[strings.Clone(s.lit)] = child
		}
		n = child
	}
	return n, created
}

// size returns the number of nodes below n.
func (n *node) size() int {
	total := 0
	for _, child := range n.lit {
		total += 1 + child.size()
	}
	if n.param != nil {
		total += 1 + n.param.size()
	}
	return total
}

// walk calls f for every endpoint, in a fixed order. segs is only valid during the call.
func (n *node) walk(segs []segment, f func(method int, segs []segment, ep *endpoint)) {
	for m, ep := range n.eps {
		if ep != nil {
			f(m, segs, ep)
		}
	}
	for _, name := range sortedKeys(n.lit) {
		n.lit[name].walk(append(segs, segment{name}), f)
	}
	if n.param != nil {
		n.param.walk(append(segs, segment{}), f)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// weight returns the samples below n and the largest client count of any endpoint.
func (n *node) weight() (samples uint64, crowd int) {
	n.walk(nil, func(_ int, _ []segment, ep *endpoint) {
		samples += uint64(ep.samples)
		crowd = max(crowd, ep.clients.count())
	})
	return samples, crowd
}

// collapse makes the position below n a parameter and merges into it the literals that look
// like values rather than like names of their own; see the package documentation.
func (n *node) collapse(l *Learner) {
	n.wild = true
	n.variety = variety{}
	names := sortedKeys(n.lit)
	weights := make([]uint64, len(names))
	crowds := make([]int, len(names))
	for i, name := range names {
		weights[i], crowds[i] = n.lit[name].weight()
	}
	var median uint64
	if len(names) > 0 {
		s := slices.Clone(weights)
		slices.Sort(s)
		median = s[len(s)/2]
	}
	crowded := len(names) >= l.opt.VaryDistinct
	for i, name := range names {
		if crowds[i] >= l.opt.MinClients && !(crowded && weights[i] <= 4*median) {
			continue
		}
		if n.param == nil {
			n.param = &node{}
		}
		n.param.merge(n.lit[name], l)
		delete(n.lit, name)
	}
	l.recount()
}

func (n *node) merge(o *node, l *Learner) {
	n.wild = n.wild || o.wild
	for m, ep := range o.eps {
		switch {
		case ep == nil:
		case n.eps[m] == nil:
			n.eps[m] = ep
		default:
			n.eps[m].merge(ep, l.opt.MaxParamsPerEndpoint)
		}
	}
	for _, name := range sortedKeys(o.lit) {
		if child := n.lit[name]; child != nil {
			child.merge(o.lit[name], l)
			continue
		}
		if n.lit == nil {
			n.lit = map[string]*node{}
		}
		n.lit[name] = o.lit[name]
	}
	if o.param != nil {
		if n.param == nil {
			n.param = o.param
		} else {
			n.param.merge(o.param, l)
		}
	}
}

// prune drops endpoints that drop selects and the nodes that lead nowhere afterwards. It
// reports whether n itself is empty. What was learned about a position (wild) goes with it.
func (n *node) prune(drop func(*endpoint) bool) bool {
	empty := true
	for m, ep := range n.eps {
		if ep != nil && drop(ep) {
			n.eps[m] = nil
		}
		empty = empty && n.eps[m] == nil
	}
	for name, child := range n.lit {
		if child.prune(drop) {
			delete(n.lit, name)
		} else {
			empty = false
		}
	}
	if n.param != nil {
		if n.param.prune(drop) {
			n.param = nil
		} else {
			empty = false
		}
	}
	return empty
}

// variety estimates how many different values a path position shows. Each client can only ever
// set the bits that its own hash selects, one in 16, so that no single client can make a
// position look varied.
type variety struct {
	bitmap [varietyBits / 64]uint64
}

const (
	varietyBits  = 256
	varietyShare = 16
)

func (v *variety) add(value, client uint64) {
	bit := value % varietyBits
	// Multiplying mixes the bit number into the client hash; the top bits then decide.
	if (client^bit)*0x9e3779b97f4a7c15>>60 != 0 {
		return
	}
	v.bitmap[bit/64] |= 1 << (bit % 64)
}

func (v *variety) count() int {
	set := 0
	for _, w := range v.bitmap {
		set += bits.OnesCount64(w)
	}
	return set
}
