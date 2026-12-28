package transform

import (
	"path"
	"strings"
)

// normalizePath removes "//", "/./" and "/../" and keeps the slash of a directory.
func normalizePath(s string) string {
	if pathIsNormal(s) {
		return s
	}
	clean := path.Clean(s)
	if clean == "." {
		return ""
	}
	directory := s[len(s)-1] == '/' ||
		s[0] == '/' && (strings.HasSuffix(s, "/.") || strings.HasSuffix(s, "/.."))
	if !directory || clean == "/" {
		return clean
	}
	if len(s) == len(clean)+1 && s[len(s)-1] == '/' && strings.HasPrefix(s, clean) {
		return s
	}
	return clean + "/"
}

// pathIsNormal reports that s has no component for normalizePath to remove. It may miss
// some normal paths (those with "..").
func pathIsNormal(s string) bool {
	for start := 0; start < len(s); {
		n := strings.IndexByte(s[start:], '/')
		if n < 0 {
			n = len(s) - start
		}
		switch part := s[start : start+n]; part {
		case "":
			if start > 0 {
				return false
			}
		case ".", "..":
			return false
		}
		start += n + 1
	}
	return true
}

// normalizePathWin also accepts backslashes and undoes what Windows ignores in a file name:
// trailing dots and spaces, and the name of an alternate data stream.
func normalizePathWin(s string) string {
	if !strings.ContainsAny(s, `\:`) && !strings.Contains(s, "./") && !strings.Contains(s, " /") &&
		!strings.HasSuffix(s, ".") && !strings.HasSuffix(s, " ") {
		return normalizePath(s)
	}
	drive, rest := cutRelativeDrive(strings.ReplaceAll(s, `\`, "/"))
	drive, rest = cutRelativeDrive(drive + normalizePath(rest))
	// Cutting a stream can uncover dots and spaces, and cutting those can uncover a stream.
	drive, rest = cutRelativeDrive(cutStreams(drive + cutDotsAndSpaces(rest)))
	if out := drive + cutDotsAndSpaces(rest); out != s {
		return out
	}
	return s
}

func hasDrive(s string) bool {
	return len(s) >= 2 && s[1] == ':' && s[0]|0x20 >= 'a' && s[0]|0x20 <= 'z'
}

// cutRelativeDrive splits off a drive letter that is followed by a name instead of a slash.
// "C:..\x" is relative to the current directory of C:, so "C:.." is not one name.
func cutRelativeDrive(s string) (drive, rest string) {
	if hasDrive(s) && len(s) > 2 && s[2] != '/' {
		return s[:2], s[2:]
	}
	return "", s
}

// cutStreams removes ":stream" from the last component, and from the others the two
// spellings of the directory index, the only streams a path can go through.
func cutStreams(s string) string {
	drive := ""
	if hasDrive(s) {
		drive, s = s[:2], s[2:]
	}
	body, slash := strings.TrimSuffix(s, "/"), ""
	if len(body) < len(s) {
		slash = "/"
	}
	if strings.IndexByte(body, ':') < 0 {
		return drive + s
	}
	var out strings.Builder
	out.Grow(len(drive) + len(s))
	out.WriteString(drive)
	for {
		part, rest, more := strings.Cut(body, "/")
		if !more {
			part, _, _ = strings.Cut(part, ":")
			out.WriteString(part)
			break
		}
		out.WriteString(cutDirectoryIndex(part))
		out.WriteByte('/')
		body = rest
	}
	out.WriteString(slash)
	return out.String()
}

func cutDirectoryIndex(part string) string {
	for _, suffix := range [...]string{"::$INDEX_ALLOCATION", ":$I30:$INDEX_ALLOCATION"} {
		if n := len(part) - len(suffix); n >= 0 && strings.EqualFold(part[n:], suffix) {
			return part[:n]
		}
	}
	return part
}

// cutDotsAndSpaces removes trailing dots and spaces from every component. "." and ".." stay.
// A component of only dots and spaces disappears, but at either end of the path its slash
// stays.
func cutDotsAndSpaces(s string) string {
	out := make([]byte, 0, len(s))
	parts := 0
	write := func(part string) {
		if parts > 0 {
			out = append(out, '/')
		}
		out = append(out, part...)
		parts++
	}
	for more := true; more; {
		var part string
		part, s, more = strings.Cut(s, "/")
		if strings.Trim(part, ".") == "" {
			write(part)
			continue
		}
		part = strings.TrimRight(part, ". ")
		if part != "" || parts == 0 || !more {
			write(part)
		}
	}
	return stringOf(out)
}
