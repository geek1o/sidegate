package daemon

import (
	"fmt"
	"net/http"

	"sidegate/internal/domain"
	gateway "sidegate/internal/runtime"
)

type putMixedProxy struct {
	expected uint64
	settings domain.MixedProxySettings
}

func (cmd putMixedProxy) request() domain.RequestID { return "" }

func (cmd putMixedProxy) digest() string {
	return fmt.Sprintf("mixed %d %#v", cmd.expected, cmd.settings)
}

func (cmd putMixedProxy) answer(_ *controller, s *stage) (int, any) { return settingsAnswer(s) }

func (cmd putMixedProxy) perform(c *controller, s *stage) error {
	if cmd.expected != c.state.settingsRevision {
		return stale(c.state.settingsRevision)
	}
	mixed, err := cmd.settings.Normalize()
	if err != nil {
		return refuse(KindValidation, RefusedMixedProxy, err.Error())
	}
	if mixed.Enabled {
		if !gateway.MixedPortAllowed(mixed.Port) {
			return refuse(KindValidation, RefusedMixedProxy, "This port is reserved for FakeIP DNS.")
		}
		if lineage, ok := c.world.catalogue.Lookup(mixed.Server); !ok || lineage.Presence != domain.Present {
			return refuse(KindValidation, RefusedServerGone, "That server is no longer listed.")
		}
	}
	settings := c.state.settings
	settings.MixedProxy = mixed
	c.storeSettings(s, settings)
	return nil
}

func parsePutMixedProxy(r *http.Request, body []byte) (Command, *Answer) {
	expected, refused := precondition(r)
	if refused != nil {
		return nil, refused
	}
	if r.Header.Get("If-None-Match") == "*" {
		expected = noRevision
	}
	var dto struct {
		domain.MixedProxySettings
		Enabled *bool `json:"enabled"`
	}
	if refused := decode(body, &dto); refused != nil {
		return nil, refused
	}
	if dto.Enabled == nil {
		return nil, malformed()
	}
	dto.MixedProxySettings.Enabled = *dto.Enabled
	return putMixedProxy{expected: uint64(expected), settings: dto.MixedProxySettings}, nil
}
