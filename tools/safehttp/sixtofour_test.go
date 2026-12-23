package safehttp

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestUnmapEmbeddedIPv4(t *testing.T) {
	cases := map[string]struct {
		addr   string
		want   string
		wantOK bool
	}{
		"NAT64 of metadata":      {addr: "64:ff9b::a9fe:a9fe", want: "169.254.169.254", wantOK: true},
		"NAT64 of public IPv4":   {addr: "64:ff9b::808:808", want: "8.8.8.8", wantOK: true},
		"6to4 of loopback":       {addr: "2002:7f00:1::", want: "127.0.0.1", wantOK: true},
		"6to4 with interface id": {addr: "2002:0a00:0001::1", want: "10.0.0.1", wantOK: true},
		"plain IPv4":             {addr: "127.0.0.1", wantOK: false},
		"plain IPv6":             {addr: "2606:4700:4700::1111", wantOK: false},
		"IPv4-mapped IPv6":       {addr: "::ffff:127.0.0.1", wantOK: false},
		"local-use NAT64 (/48)":  {addr: "64:ff9b:1::a9fe:a9fe", wantOK: false},
		"just outside NAT64 /96": {addr: "64:ff9b:0:0:1::a9fe:a9fe", wantOK: false},
		"just outside 6to4 /16":  {addr: "2003:7f00:1::", wantOK: false},
		"IPv6 loopback":          {addr: "::1", wantOK: false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.addr)

			got, ok := unmapEmbeddedIPv4(addr)

			assert.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, netip.MustParseAddr(tc.want), got)
			} else {
				assert.Equal(t, netip.Addr{}, got)
			}
		})
	}
}
