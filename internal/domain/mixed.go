package domain

import (
	"fmt"
	"net/netip"
	"strings"
)

// MixedProxySettings configures a single explicit HTTP/SOCKS5 proxy on the gateway.
type MixedProxySettings struct {
	Enabled bool      `json:"enabled"`
	Listen  string    `json:"listen"`
	Port    uint16    `json:"port"`
	Server  LineageID `json:"server"`
}

func (s MixedProxySettings) Normalize() (MixedProxySettings, error) {
	s.Listen = strings.TrimSpace(s.Listen)
	if !s.Enabled {
		return s, nil
	}
	addr, err := netip.ParseAddr(s.Listen)
	if err != nil || !addr.Is4() || !addr.IsPrivate() {
		return s, fmt.Errorf("enter a private IPv4 address assigned to the gateway")
	}
	if s.Port < 1024 {
		return s, fmt.Errorf("enter a port between 1024 and 65535")
	}
	if !ValidID(string(s.Server)) {
		return s, fmt.Errorf("choose a server")
	}
	return s, nil
}
