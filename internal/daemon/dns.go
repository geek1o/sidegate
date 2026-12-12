package daemon

import (
	"fmt"
	"net/http"

	"sidegate/internal/domain"
	gateway "sidegate/internal/runtime"
)

type putDNS struct {
	expected uint64
	settings domain.DNSSettings
}

func (cmd putDNS) request() domain.RequestID { return "" }

func (cmd putDNS) digest() string { return fmt.Sprintf("dns %d %#v", cmd.expected, cmd.settings) }

func (cmd putDNS) answer(_ *controller, s *stage) (int, any) { return settingsAnswer(s) }

func (cmd putDNS) perform(c *controller, s *stage) error {
	if cmd.expected != c.state.settingsRevision {
		return stale(c.state.settingsRevision)
	}
	dns, err := cmd.settings.Normalize()
	if err != nil {
		return refuse(KindValidation, RefusedDNSSettings, err.Error())
	}
	if dns.Enabled && dns.Route != "" {
		if _, ok := c.world.routes[dns.Route]; !ok {
			return refuse(KindValidation, RefusedDNSSettings, "That route is no longer available.")
		}
	}
	settings := c.state.settings
	settings.FakeDNS = dns
	c.storeSettings(s, settings)
	return nil
}

// dnsRoute takes the effective domain entries from the same unions as the data path.
func (c *controller) dnsRoute(dns domain.DNSSettings) gateway.DNSRoute {
	if !dns.Enabled || dns.Route == "" {
		return gateway.DNSRoute{}
	}
	route, exists := c.world.routes[dns.Route]
	if !exists {
		return gateway.DNSRoute{Default: domain.BlockExit()}
	}
	policy := gateway.DNSRoute{Default: route.Default}
	for _, rule := range route.Rules {
		match := c.matches(rule)
		if len(match.Domains) != 0 {
			policy.Rules = append(policy.Rules, gateway.DNSRule{Digest: match.Digest, Domains: match.Domains, Exit: rule.Exit})
		}
	}
	return policy
}

func parsePutDNS(r *http.Request, body []byte) (Command, *Answer) {
	expected, refused := precondition(r)
	if refused != nil {
		return nil, refused
	}
	if r.Header.Get("If-None-Match") == "*" {
		expected = noRevision
	}
	var dto struct {
		domain.DNSSettings
		Enabled *bool `json:"enabled"`
	}
	if refused := decode(body, &dto); refused != nil {
		return nil, refused
	}
	if dto.Enabled == nil {
		return nil, malformed()
	}
	dto.DNSSettings.Enabled = *dto.Enabled
	return putDNS{expected: uint64(expected), settings: dto.DNSSettings}, nil
}
