package domain

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const FakeIPPool = "198.18.0.0/15"

// DNSSettings describes the LAN DNS service. Domains contains manual suffixes, used without a Route.
type DNSSettings struct {
	Enabled  bool    `json:"enabled"`
	Listen   string  `json:"listen"`
	Clients  string  `json:"clients"`
	Upstream string  `json:"upstream"`
	Domains  string  `json:"domains"`
	Route    RouteID `json:"route,omitempty"`
}

func (s DNSSettings) Normalize() (DNSSettings, error) {
	s.Listen = strings.TrimSpace(s.Listen)
	s.Clients = strings.TrimSpace(s.Clients)
	s.Upstream = strings.TrimSpace(s.Upstream)
	if len(s.Domains) > 16000 || len(s.Upstream) > 1024 {
		return s, fmt.Errorf("DNS upstream or domain list is too long")
	}
	if !s.Enabled {
		return s, nil
	}
	listen, err := netip.ParseAddr(s.Listen)
	if err != nil || !listen.Is4() || !listen.IsPrivate() {
		return s, fmt.Errorf("enter a private IPv4 address assigned to the gateway")
	}
	clients, err := netip.ParsePrefix(s.Clients)
	if err != nil || !PrivateIPv4Prefix(clients) {
		return s, fmt.Errorf("enter the client network as a private IPv4 CIDR")
	}
	s.Clients = clients.Masked().String()
	if _, err := s.Resolver(); err != nil {
		return s, err
	}
	if s.Route != "" {
		if !ValidID(string(s.Route)) {
			return s, fmt.Errorf("choose an existing route")
		}
		return s, nil
	}
	domains := []string{}
	seen := map[string]bool{}
	for line := range strings.SplitSeq(s.Domains, "\n") {
		name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(line)), ".")
		if name == "" || seen[name] {
			continue
		}
		if !dnsName(name) {
			return s, fmt.Errorf("enter one domain suffix per line (invalid: %q)", name)
		}
		domains = append(domains, name)
		seen[name] = true
	}
	if len(domains) == 0 || len(domains) > 512 {
		return s, fmt.Errorf("enter between 1 and 512 domain suffixes")
	}
	s.Domains = strings.Join(domains, "\n")
	return s, nil
}

// PrivateIPv4Prefix reports whether the entire prefix belongs to one RFC 1918 range.
func PrivateIPv4Prefix(p netip.Prefix) bool {
	if !p.Addr().Is4() {
		return false
	}
	p = p.Masked()
	for _, block := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		parent := netip.MustParsePrefix(block)
		if p.Bits() >= parent.Bits() && parent.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// Resolver parses a bare DNS IP, or an explicit udp, tcp, https (DoH) or tls (DoT) URL.
func (s DNSSettings) Resolver() (*url.URL, error) {
	raw := s.Upstream
	if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
		if addr.Is6() {
			raw = "[" + raw + "]"
		}
		raw = "udp://" + raw
	}
	u, err := url.Parse(raw)
	bad := fmt.Errorf("enter a DNS IP address or a udp://, tcp://, https:// or tls:// DNS server")
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return nil, bad
	}
	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err != nil || addr.Zone() != "" {
		if !dnsName(strings.TrimSuffix(strings.ToLower(host), ".")) {
			return nil, bad
		}
	}
	if port := u.Port(); port != "" {
		if value, err := strconv.ParseUint(port, 10, 16); err != nil || value == 0 {
			return nil, bad
		}
	}
	switch u.Scheme {
	case "https":
		if u.Path == "" {
			u.Path = "/dns-query"
		}
	case "udp", "tcp", "tls":
		if u.Path != "" || u.RawQuery != "" || u.ForceQuery {
			return nil, bad
		}
	default:
		return nil, bad
	}
	return u, nil
}

func dnsName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
