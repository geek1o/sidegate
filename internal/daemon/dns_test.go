package daemon

import (
	"context"
	"slices"
	"testing"

	"sidegate/internal/domain"
)

func TestFakeDNSFollowsARefreshedVPNClientRoute(t *testing.T) {
	r := newRig(t, t.TempDir())
	r.single("video", "Video", "https://lists.example/video", "old.example\n203.0.113.0/24")
	if err := r.saveRoute("main", "Main", domain.DirectExit(), nil, on("video", domain.BlockExit())); err != nil {
		t.Fatal(err)
	}
	r.putSlot("vpn", exitIntent(t, "Main Client", domain.RouteExit("main")))
	settings := domain.DNSSettings{Enabled: true, Listen: "192.168.10.1", Clients: "192.168.10.0/24", Upstream: "1.1.1.1", VPNClient: "vpn"}
	if _, err := r.take(putDNS{expected: r.app.Settings().Revision, settings: settings}); err != nil {
		t.Fatal(err)
	}
	_, keyBefore, err := r.c.desired()
	if err != nil {
		t.Fatal(err)
	}
	r.applyRead("video", r.singleRead("new.example\n203.0.113.0/24"))
	_, keyAfter, err := r.c.desired()
	if err != nil || keyAfter == keyBefore {
		t.Fatalf("the DNS-only plan must change with the feed: %v", err)
	}
	policy := r.c.dnsRoute(settings)
	if !policy.Default.Direct() || len(policy.Rules) != 1 || !policy.Rules[0].Exit.Block() ||
		!slices.Equal(policy.Rules[0].Domains, []string{"domain:new.example"}) {
		t.Fatalf("the latest domain rule: %+v", policy)
	}
	_, err = r.take(DeleteRoute{ID: "main"})
	wantRefusal(t, "delete a route in use by DNS", err, KindReferenced, RefusedInUse)
	_, err = r.take(DeleteSlot{ID: "vpn"})
	wantRefusal(t, "delete a client in use by DNS", err, KindReferenced, RefusedInUse)
	_, err = r.take(EditSlot{ID: "vpn", Expected: r.c.state.slots["vpn"].Slot.Version, Edit: SetSlotExit(domain.DirectExit(), 0)})
	wantRefusal(t, "leave the route used by DNS", err, KindReferenced, RefusedInUse)

	if err := r.saveRoute("other", "Other", domain.BlockExit(), nil, on("video", domain.DirectExit())); err != nil {
		t.Fatal(err)
	}
	r.setExit("vpn", domain.RouteExit("other"))
	policy = r.c.dnsRoute(settings)
	if !policy.Default.Block() || len(policy.Rules) != 1 || !policy.Rules[0].Exit.Direct() {
		t.Fatalf("DNS did not follow the VPN client's new route and Direct exception: %+v", policy)
	}
}

func TestFakeDNSLegacyRouteUsesAnUnambiguousClient(t *testing.T) {
	r := newRig(t, t.TempDir())
	if err := r.saveRoute("main", "Main", domain.DirectExit(), nil, domain.RouteRule{ID: "ex", Inline: []string{"domain:example.org"}, Exit: domain.BlockExit()}); err != nil {
		t.Fatal(err)
	}
	r.putSlot("one", exitIntent(t, "One", domain.RouteExit("main")))
	mustExec(t, r.c.store.writer, `INSERT INTO settings (id, body) VALUES (1, ?)`, `{"fakeDNS":{"enabled":true,"route":"main"}}`)
	state, _, err := r.c.store.recover(context.Background(), r.clock, r.c.timings)
	if err != nil || !state.settings.FakeDNS.Enabled || state.settings.FakeDNS.VPNClient != "one" {
		t.Fatalf("unique client not restored: %+v, %v", state.settings.FakeDNS, err)
	}
	var persisted string
	if err := r.c.store.writer.QueryRow(`SELECT json_extract(body, '$.fakeDNS.vpnClient') FROM settings WHERE id=1`).Scan(&persisted); err != nil || persisted != "one" {
		t.Fatalf("migrated client not saved: %q, %v", persisted, err)
	}
	settings := domain.DNSSettings{Enabled: true}
	if got := recoverDNS(settings, "", r.c.state.slots); got.Enabled {
		t.Fatal("a legacy manual DNS list stayed enabled")
	}
	r.putSlot("two", exitIntent(t, "Two", domain.RouteExit("main")))
	if got := recoverDNS(settings, "main", r.c.state.slots); got.Enabled || got.VPNClient != "" {
		t.Fatalf("an ambiguous route selected a client: %+v", got)
	}
}
