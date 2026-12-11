package daemon

import (
	"fmt"
	"net/http"

	"sidegate/internal/domain"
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
	settings := c.state.settings
	settings.FakeDNS = dns
	c.storeSettings(s, settings)
	return nil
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
