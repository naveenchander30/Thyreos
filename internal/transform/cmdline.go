package transform

const (
	cmdDrop  = 1 + iota // shells ignore it inside a word: \ " ' ^
	cmdBlank            // separates words
	cmdJoin             // white space before it is dropped: / (
	cmdUpper
)

var cmdClass = func() (t [256]byte) {
	for _, c := range []byte(`\"'^`) {
		t[c] = cmdDrop
	}
	for _, c := range []byte(" ,;\t\r\n") {
		t[c] = cmdBlank
	}
	t['/'], t['('] = cmdJoin, cmdJoin
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = cmdUpper
	}
	return t
}()

// cmdLine undoes the usual ways of disguising a shell command.
func cmdLine(s string) string {
	i := cmdLineChange(s)
	if i == len(s) {
		return s
	}
	out := make([]byte, i, len(s))
	copy(out, s)
	blank := false // out ends with a space made from a run of blanks
	for ; i < len(s); i++ {
		c := s[i]
		switch cmdClass[c] {
		case cmdDrop:
		case cmdBlank:
			if !blank {
				out = append(out, ' ')
				blank = true
			}
		case cmdJoin:
			if blank {
				out = out[:len(out)-1]
				blank = false
			}
			out = append(out, c)
		case cmdUpper:
			c += 'a' - 'A'
			fallthrough
		default:
			out = append(out, c)
			blank = false
		}
	}
	return stringOf(out)
}

// cmdLineChange returns an index before which cmdLine changes nothing and which does not
// follow a space, or len(s) if it changes nothing at all.
func cmdLineChange(s string) int {
	prevSpace := false
	for i := range len(s) {
		c := s[i]
		class := cmdClass[c]
		if class == 0 {
			prevSpace = false
			continue
		}
		if class != cmdJoin && c != ' ' || prevSpace {
			if prevSpace {
				return i - 1
			}
			return i
		}
		prevSpace = c == ' '
	}
	return len(s)
}
