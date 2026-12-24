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

// UnmapPrefix converts an IPv4-mapped IPv6 prefix (such as ::ffff:10.0.0.0/104
// or ::ffff:10.0.0.1/128) into its equivalent IPv4 prefix so that Prefix.Contains
// matches unmapped IPv4 addresses consistently.
func UnmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}
