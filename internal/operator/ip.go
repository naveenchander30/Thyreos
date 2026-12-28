package operator

import (
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// ipMatch holds sorted address ranges that do not overlap. IPv4 sorts before IPv6.
type ipMatch []ipRange

type ipRange struct{ first, last netip.Addr }

func newIPMatch(arg string, _ fs.FS) (Operator, error) {
	return parseIPMatch(strings.Split(arg, ","))
}

func newIPMatchFromFile(arg string, files fs.FS) (Operator, error) {
	lines, err := readLines(arg, files)
	if err != nil {
		return nil, err
	}
	var items []string
	for _, line := range lines {
		line, _, _ = strings.Cut(line, "#")
		items = append(items, strings.Split(line, ",")...)
	}
	return parseIPMatch(items)
}

func parseIPMatch(items []string) (Operator, error) {
	var all ipMatch
	for _, item := range items {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		r, err := parseIPRange(item)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	slices.SortFunc(all, func(a, b ipRange) int { return a.first.Compare(b.first) })
	merged := all[:0]
	for _, r := range all {
		if n := len(merged); n > 0 && r.first.Compare(merged[n-1].last) <= 0 {
			if merged[n-1].last.Less(r.last) {
				merged[n-1].last = r.last
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

// parseIPRange reads an address or a CIDR block. An IPv4 block written as IPv6
// (::ffff:10.0.0.0/104) is an IPv4 block.
func parseIPRange(s string) (ipRange, error) {
	cidr := s
	if !strings.Contains(s, "/") {
		if strings.Contains(s, ":") {
			cidr += "/128"
		} else {
			cidr += "/32"
		}
	}
	_, block, err := net.ParseCIDR(cidr)
	if err != nil {
		return ipRange{}, fmt.Errorf("invalid IP address or CIDR block %q", s)
	}
	last := slices.Clone(block.IP)
	for i := range last {
		last[i] |= ^block.Mask[i]
	}
	first, _ := netip.AddrFromSlice(block.IP)
	end, _ := netip.AddrFromSlice(last)
	if first.Is4In6() {
		first, end = first.Unmap(), end.Unmap()
	}
	return ipRange{first, end}, nil
}

func (o ipMatch) Match(in *Input) bool {
	ip, err := netip.ParseAddr(in.Value)
	if err != nil || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	i, found := slices.BinarySearchFunc(o, ip, func(r ipRange, ip netip.Addr) int {
		return r.first.Compare(ip)
	})
	return found || i > 0 && ip.Compare(o[i-1].last) <= 0
}
