package safehttp

import "net/netip"

var (
	// Nat64 carries the IPV4 address in the last 32 bits.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")

	// 6to4 carries the IPV4 address in bits 16-48
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// unmapEmbeddedIPv4 is the IPv4 address a NAT64 or 6to4 address reaches.
func unmapEmbeddedIPv4(addr netip.Addr) (result netip.Addr, ok bool) {
	b := addr.As16()
	switch {
	case !addr.Is6():
		return netip.Addr{}, false

	case nat64.Contains(addr):
		return netip.AddrFrom4([4]byte(b[12:16])), true

	case sixToFour.Contains(addr):
		return netip.AddrFrom4([4]byte(b[2:6])), true
	}

	return netip.Addr{}, false
}
