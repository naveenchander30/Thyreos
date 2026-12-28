package learn

import (
	"slices"
	"strings"
)

const (
	maxEnumTracked = 16
	// A value's text is kept only if it makes up at least one in enumShare of the values, so
	// that a common password or name in a free field is not.
	enumShare = 20
)

// enumeration finds out whether a parameter only ever takes a few identifier-like values.
type enumeration struct {
	entries []enumEntry
	rest    tally // values that are not in entries
	// closed is set once many clients have sent many other values. It frees the entries.
	closed bool
}

type enumEntry struct {
	tally
	hash uint64
	text string // empty until EnumClients clients have sent the value
}

func (e *enumeration) add(o *observation, client uint64, opt *Options) {
	if e.closed {
		return
	}
	if o.value == "" {
		e.miss(tally{clients: tallyBit(client), n: 1})
		return
	}
	i := slices.IndexFunc(e.entries, func(x enumEntry) bool { return x.hash == o.hash })
	if i < 0 {
		i = e.slot(client)
		if i < 0 {
			e.miss(tally{clients: tallyBit(client), n: 1})
			return
		}
		e.entries[i].hash = o.hash
	}
	x := &e.entries[i]
	x.add(client)
	if x.text == "" && x.crowd() >= opt.EnumClients && uint64(x.n)*enumShare >= e.supported(opt) {
		x.text = strings.Clone(o.value)
	}
}

func (e *enumeration) total() uint64 {
	n := uint64(e.rest.n)
	for _, x := range e.entries {
		n += uint64(x.n)
	}
	return n
}

// supported is total without what too few clients sent, so that one busy client cannot keep
// the others' values from being recognised.
func (e *enumeration) supported(opt *Options) (n uint64) {
	if e.rest.crowd() >= opt.OutlierClients {
		n = uint64(e.rest.n)
	}
	for _, x := range e.entries {
		if x.crowd() >= opt.OutlierClients {
			n += uint64(x.n)
		}
	}
	return n
}

// maxOwnEntries is how many entries nobody else has confirmed one client can hold. Without
// it, a client that sends a new value each time would push out the values of all others
// before a second client repeats them.
const maxOwnEntries = 2

// slot returns the index of an empty entry, giving up one if necessary: one of the client's
// own if it holds too many, otherwise the one with the least support. It returns -1 if there
// is none.
func (e *enumeration) slot(client uint64) int {
	own, oldest, victim := 0, -1, -1
	for i, x := range e.entries {
		if x.text != "" {
			continue
		}
		if x.clients == tallyBit(client) {
			if own++; oldest < 0 {
				oldest = i
			}
		}
		if victim < 0 || x.crowd() < e.entries[victim].crowd() ||
			x.crowd() == e.entries[victim].crowd() && x.n < e.entries[victim].n {
			victim = i
		}
	}
	if own >= maxOwnEntries {
		victim = oldest
	} else if len(e.entries) < maxEnumTracked {
		e.entries = append(e.entries, enumEntry{})
		return len(e.entries) - 1
	}
	if victim < 0 {
		return -1
	}
	old := e.entries[victim].tally
	e.entries[victim] = enumEntry{}
	if e.miss(old); e.closed {
		return -1
	}
	return victim
}

func (e *enumeration) miss(t tally) {
	e.rest.merge(t)
	if e.rest.n >= 256 && e.rest.crowd() >= 32 && uint64(e.rest.n)*10 >= e.total() {
		*e = enumeration{closed: true}
	}
}

func (e *enumeration) merge(o *enumeration) {
	if e.closed || o.closed {
		*e = enumeration{closed: true}
		return
	}
	e.rest.merge(o.rest)
	for _, x := range o.entries {
		i := slices.IndexFunc(e.entries, func(y enumEntry) bool { return x.hash == y.hash })
		switch {
		case i >= 0:
			e.entries[i].tally.merge(x.tally)
			if e.entries[i].text == "" {
				e.entries[i].text = x.text
			}
		case len(e.entries) < maxEnumTracked:
			e.entries = append(e.entries, x)
		default:
			e.rest.merge(x.tally)
		}
	}
	e.miss(tally{})
}
