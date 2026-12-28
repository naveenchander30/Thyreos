package apiaware

import (
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// formats are the values of "format" that are checked.
var formats = map[string]func(string) bool{
	"uuid":      validUUID,
	"date":      validDate,
	"date-time": validDateTime,
	"email":     validEmail,
	"ipv4":      validIPv4,
	"ipv6":      validIPv6,
	"uri":       validURI,
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range len(s) {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if c := s[i] | 0x20; !isDigit(s[i]) && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

func validDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil && len(s) == 10
}

// validDateTime checks RFC 3339. time.Parse alone accepts more, and refuses leap seconds.
func validDateTime(s string) bool {
	if len(s) < len("2006-01-02T15:04:05Z") || len(s) > 64 || strings.Contains(s, ",") {
		return false
	}
	s = strings.ToUpper(s)
	if s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return false
	}
	if s[17:19] == "60" {
		s = s[:17] + "59" + s[19:]
	}
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

func validEmail(s string) bool {
	at := strings.LastIndexByte(s, '@')
	if at < 1 || at > 64 || len(s) > 254 {
		return false
	}
	local, domain := s[:at], s[at+1:]
	if local[0] == '.' || local[at-1] == '.' || strings.Contains(local, "..") {
		return false
	}
	for i := range len(local) {
		if c := local[i]; c <= ' ' || c == 0x7f || strings.IndexByte(`"(),:;<>@[\]`, c) >= 0 {
			return false
		}
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if !isDigit(c) && !isNameStart(c) && c != '-' && c < 0x80 || c == '_' {
				return false
			}
		}
	}
	return true
}

func validIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4()
}

func validIPv6(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6() && a.Zone() == ""
}

func validURI(s string) bool {
	for i := range len(s) {
		if s[i] <= ' ' || s[i] >= 0x7f || strings.IndexByte("<>\"{}|\\^`", s[i]) >= 0 {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme != ""
}
