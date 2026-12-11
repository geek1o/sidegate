package runtime

import (
	"fmt"
	"net/netip"
	"strings"

	"sidegate/internal/domain"
)

const mixedPrefix = "mixed."

// MixedPortAllowed keeps the DNS listener and relay's ports free even when DNS is off.
func MixedPortAllowed(port uint16) bool { return port != dnsPort && port != dnsRelayPort }

type mixedTarget struct {
	settings domain.MixedProxySettings
	server   domain.ServerRef
}

type mixedPlan struct {
	listen  netip.AddrPort
	clients netip.Prefix
	server  domain.ServerRef
}

func (m mixedTarget) plan(interfaces map[string][]netip.Prefix, cp corePlan) (mixedPlan, error) {
	if !m.settings.Enabled {
		return mixedPlan{}, nil
	}
	ip, err := netip.ParseAddr(m.settings.Listen)
	if err != nil || !ip.Is4() || !ip.IsPrivate() || m.settings.Port < 1024 || !MixedPortAllowed(m.settings.Port) {
		return mixedPlan{}, fmt.Errorf("invalid mixed proxy listener")
	}
	var clients netip.Prefix
	for name, prefixes := range interfaces {
		if name == "lo" || strings.HasPrefix(name, linkPrefix) || strings.HasPrefix(name, "wgclt") {
			continue
		}
		for _, prefix := range prefixes {
			if prefix.Addr() != ip || !domain.PrivateIPv4Prefix(prefix) {
				continue
			}
			if clients.IsValid() && clients != prefix.Masked() {
				return mixedPlan{}, fmt.Errorf("mixed proxy address has ambiguous client subnets")
			}
			clients = prefix.Masked()
		}
	}
	if !clients.IsValid() {
		return mixedPlan{}, fmt.Errorf("mixed proxy address must belong to a private IPv4 gateway subnet")
	}
	if _, ready := cp.Servers[m.server]; !ready {
		return mixedPlan{}, nil // The selected server is missing, awaiting a verdict, or refused.
	}
	return mixedPlan{listen: netip.AddrPortFrom(ip, m.settings.Port), clients: clients, server: m.server}, nil
}

func (m mixedPlan) tag() string { return mixedPrefix + m.listen.String() }

func (m mixedPlan) inbound() obj {
	return obj{
		"tag": m.tag(), "listen": m.listen.Addr().String(), "port": m.listen.Port(),
		"protocol": "socks", "settings": obj{"auth": "noauth", "udp": false},
	}
}

func (m mixedPlan) route() routeRule {
	return routeRule{RuleTag: m.tag() + "." + m.clients.String(), Outbound: outboundTag(m.server)}
}

func (m mixedPlan) routing() obj {
	rule := m.route()
	return obj{"ruleTag": rule.RuleTag, "inboundTag": []string{m.tag()}, "sourceIP": []string{m.clients.String()},
		"outboundTag": rule.Outbound}
}
