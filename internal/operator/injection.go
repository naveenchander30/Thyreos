package operator

import (
	"slices"
	"strings"

	"github.com/corazawaf/libinjection-go"
)

func detectXSS(in *Input) bool {
	if !libinjection.IsXSS(in.Value) {
		return false
	}
	in.capture(in.Value)
	return true
}

func detectSQLi(in *Input) bool {
	found, fingerprint := libinjection.IsSQLi(boundWords(in.Value))
	if found {
		in.capture(fingerprint)
	}
	return found
}

// libinjection scans the rest of a word again at each '.' and '`' in it, so a word costs
// about its length times the number of those. The limits are Coraza's, so that both engines
// inspect the same text.
const (
	maxValueCost  = 1 << 20
	freeWordCost  = 4096 // words up to this cost are never cut
	cutWordLength = 64
)

var endsSQLWord = func() (t [256]bool) {
	for _, c := range []byte(" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\v\f\r\"\xa0\x00") {
		t[c] = true
	}
	return t
}()

type sqlWord struct {
	start, end int
	cost       int
	cut        bool
}

// boundWords returns value unless scanning it would cost more than maxValueCost. Then it
// cuts words short, the most expensive first, until the cost is within the limit.
func boundWords(value string) string {
	if len(value) <= 1024 { // cannot cost more than its length squared
		return value
	}
	total := 0
	var words []sqlWord
	for i := 0; i < len(value); i++ {
		start, rescans := i, 0
		for i < len(value) && !endsSQLWord[value[i]] {
			if value[i] == '.' || value[i] == '`' {
				rescans++
			}
			i++
		}
		cost := rescans * (i - start)
		total += cost
		if cost > freeWordCost {
			words = append(words, sqlWord{start: start, end: i, cost: cost})
		}
	}
	if total <= maxValueCost {
		return value
	}
	byCost := make([]*sqlWord, len(words))
	for i := range words {
		byCost[i] = &words[i]
	}
	slices.SortStableFunc(byCost, func(a, b *sqlWord) int { return b.cost - a.cost })
	for _, w := range byCost {
		if total <= maxValueCost {
			break
		}
		kept := value[w.start : w.start+cutWordLength]
		w.cut = true
		total -= w.cost - cutWordLength*(strings.Count(kept, ".")+strings.Count(kept, "`"))
	}
	var out strings.Builder
	done := 0
	for _, w := range words {
		if !w.cut {
			continue
		}
		keep := w.start + cutWordLength
		out.WriteString(value[done:keep])
		// An odd number of backquotes in the removed part opened or closed an identifier.
		if strings.Count(value[keep:w.end], "`")%2 == 1 {
			out.WriteByte('`')
		}
		done = w.end
	}
	out.WriteString(value[done:])
	return out.String()
}
