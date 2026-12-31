package internal

import "net/netip"

// PrivateRangesCIDR returns a list of private CIDR range
// strings, which can be used as a configuration shortcut.
func PrivateRangesCIDR() []string {
	return []string{
		"192.168.0.0/16",
		"172.16.0.0/12",
		"10.0.0.0/8",
		"127.0.0.1/8",
		"fd00::/8",
		"::1",
	}
}

// UnmapPrefix converts an IPv4-mapped IPv6 prefix, such as
// ::ffff:10.0.0.0/104, to its IPv4 equivalent. The whole mapped range,
// ::ffff:0:0/96, is kept as is: lists of reserved ranges include it, and
// it must not start matching every IPv4 address.
func UnmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() > 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}
