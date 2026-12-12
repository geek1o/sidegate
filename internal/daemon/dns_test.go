package daemon

import (
	"slices"
	"testing"

	"sidegate/internal/domain"
)

func TestFakeDNSFollowsARefreshedRouteListWithoutASlot(t *testing.T) {
	r := newRig(t, t.TempDir())
	r.single("video", "Video", "https://lists.example/video", "old.example\n203.0.113.0/24")
	if err := r.saveRoute("main", "Main", domain.DirectExit(), nil, on("video", domain.BlockExit())); err != nil {
		t.Fatal(err)
	}
	settings := domain.DNSSettings{Enabled: true, Listen: "192.168.10.1", Clients: "192.168.10.0/24", Upstream: "1.1.1.1", Route: "main"}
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
	_, err = r.take(DeleteRoute{ID: settings.Route})
	wantRefusal(t, "delete a route in use by DNS", err, KindReferenced, RefusedInUse)
}
