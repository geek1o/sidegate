package unifi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"sidegate/internal/domain"
)

const trafficPath = "/v2/api/site/default/trafficroutes"

func trafficRoute(id, network string, blocks any) map[string]any {
	doc := map[string]any{
		"_id": id, "description": "route " + id, "enabled": true, "matching_target": "DOMAIN", "network_id": network,
		"target_devices": []any{map[string]any{"type": "ALL_CLIENTS"}},
	}
	if blocks != nil {
		doc["kill_switch_enabled"] = blocks
	}
	return doc
}

// The product reads a route's kill switch and never writes one: a pass that does everything else
// a pass can do sends nothing to the routes.
func TestAKillSwitchIsReadAndNeverWritten(t *testing.T) {
	c, app := setup(t)
	w := testWant("slot-a", "A", 1)
	report, err := c.Reconcile(context.Background(), []Want{w})
	if err != nil {
		t.Fatal(err)
	}
	w.Bound = report.Slots[0].NetworkID
	id := string(w.Bound)
	app.traffic = []map[string]any{trafficRoute("on", id, true), trafficRoute("off", id, false), trafficRoute("lacking", id, nil)}
	app.sent = nil
	w.Name = "Renamed"
	report, err = c.Reconcile(context.Background(), []Want{w})
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]any{}
	for _, r := range report.Inventory.Owned[0].Routes {
		read[r.ID] = nil
		if r.KillSwitch != nil {
			read[r.ID] = *r.KillSwitch
		}
	}
	if want := map[string]any{"on": true, "off": false, "lacking": nil}; !reflect.DeepEqual(read, want) {
		t.Fatalf("read %v, want %v", read, want)
	}
	if len(app.sent) == 0 {
		t.Fatal("the rename reached nothing, so this pass proves nothing")
	}
	for _, sent := range app.sent {
		if strings.Contains(sent.Path, "trafficroutes") {
			t.Fatalf("a pass wrote a route: %s %s", sent.Method, sent.Path)
		}
	}
}

func TestFakeIPPolicyIsReadFromTrafficRoutes(t *testing.T) {
	c, app := setup(t)
	want := testWant("slot-a", "A", 1)
	report, err := c.Reconcile(context.Background(), []Want{want})
	if err != nil {
		t.Fatal(err)
	}
	id := string(report.Slots[0].NetworkID)
	pool := trafficRoute("pool", id, true)
	pool["matching_target"] = "IP"
	pool["ip_addresses"] = []any{map[string]any{"ip_or_subnet": domain.FakeIPPool, "ports": []any{}, "port_ranges": []any{}}}
	wide := trafficRoute("wide", id, false)
	wide["matching_target"] = "INTERNET"
	app.traffic = []map[string]any{wide, pool}
	report, err = c.Reconcile(context.Background(), []Want{want})
	if err != nil {
		t.Fatal(err)
	}
	routes := report.Inventory.Owned[0].Routes
	if len(routes) != 2 || !routes[0].InternetWide || !routes[1].FakeIPPool || routes[1].KillSwitch == nil || !*routes[1].KillSwitch {
		t.Fatalf("traffic policy details: %+v", routes)
	}
}

func TestAMarkerClearedClientStaysOurs(t *testing.T) {
	for _, refused := range []bool{false, true} {
		t.Run(fmt.Sprintf("restoring it refused %v", refused), func(t *testing.T) {
			c, app := setup(t)
			w := testWant("slot-a", "A", 1)
			report, err := c.Reconcile(context.Background(), []Want{w})
			if err != nil {
				t.Fatal(err)
			}
			w.Bound = report.Slots[0].NetworkID
			app.network(w.Bound)["wireguard_client_configuration_filename"] = ""
			app.traffic = []map[string]any{trafficRoute("route", string(w.Bound), true)}
			if refused {
				app.intercept = func(rw http.ResponseWriter, r *http.Request) bool {
					if r.Method != http.MethodPut {
						return false
					}
					refuse(rw, "api.err.Nope")
					return true
				}
			}
			report, err = c.Reconcile(context.Background(), []Want{w})
			if err != nil {
				t.Fatal(err)
			}
			inv := report.Inventory
			if len(inv.Foreign) != 0 {
				t.Fatalf("it shows as foreign: %+v", inv.Foreign)
			}
			if len(inv.Owned) != 1 || inv.Owned[0].Slot != w.Slot || len(inv.Owned[0].Routes) != 1 {
				t.Fatalf("its routes are lost: %+v", inv.Owned)
			}
			if blocks := inv.Owned[0].Routes[0].KillSwitch; blocks == nil || !*blocks {
				t.Fatalf("kill switch %v", blocks)
			}
		})
	}
}

func TestTheInventoryNamesForeignClientsAndKeepsEnabled(t *testing.T) {
	c, app := setup(t)
	on := ownerClient(t, app, "wgclt6", "198.51.100.7", 6)
	off := ownerClient(t, app, "Theirs off", "198.51.100.8", 7)
	app.network(domain.NetworkID(on))["enabled"] = true
	app.network(domain.NetworkID(off))["enabled"] = false
	silent := ownerClient(t, app, "Theirs silent", "198.51.100.9", 8)

	report, err := c.Reconcile(context.Background(), []Want{testWant("slot-a", "A", 1)})
	if err != nil {
		t.Fatal(err)
	}
	want := []ForeignClient{{ID: domain.NetworkID(on), Name: "wgclt6", Enabled: true}, {ID: domain.NetworkID(off), Name: "Theirs off"}, {ID: domain.NetworkID(silent), Name: "Theirs silent", Enabled: true}}
	if !reflect.DeepEqual(report.Inventory.Foreign, want) {
		t.Fatalf("foreign %+v", report.Inventory.Foreign)
	}
	if got := report.Inventory.Owned; len(got) != 1 || got[0].Enabled == nil || !*got[0].Enabled || got[0].Name != "A" {
		t.Fatalf("a client just created: %+v", got)
	}
	if report.Inventory.Clients != 4 {
		t.Fatalf("%d clients", report.Inventory.Clients)
	}
	inspected, err := c.Inspect(context.Background())
	if err != nil || !reflect.DeepEqual(inspected.Foreign, want) {
		t.Fatalf("inspect %+v, %v", inspected.Foreign, err)
	}
}

func TestAClientTheOwnerDisabledStaysDisabled(t *testing.T) {
	c, app := setup(t)
	w := testWant("slot-a", "A", 1)
	report, err := c.Reconcile(context.Background(), []Want{w})
	if err != nil {
		t.Fatal(err)
	}
	w.Bound = report.Slots[0].NetworkID
	app.network(w.Bound)["enabled"] = false
	app.sent = nil

	w.Name = "Renamed"
	report, err = c.Reconcile(context.Background(), []Want{w})
	if err != nil {
		t.Fatal(err)
	}
	if len(app.sent) != 1 || strings.Contains(string(app.sent[0].Body), `"enabled"`) {
		t.Fatalf("a rename must write only the name: %s", app.sent[0].Body)
	}
	if got := report.Inventory.Owned[0]; got.Enabled == nil || *got.Enabled || got.Name != "Renamed" {
		t.Fatalf("owned %+v", got)
	}
	if app.network(w.Bound)["enabled"] != false {
		t.Fatal("the client was enabled")
	}
}

func TestARetainedClientKeepsItsRoutesInTheInventory(t *testing.T) {
	c, app := setup(t)
	report, err := c.Reconcile(context.Background(), []Want{testWant("slot-a", "A", 1)})
	if err != nil {
		t.Fatal(err)
	}
	id := report.Slots[0].NetworkID
	app.traffic = []map[string]any{trafficRoute("route", string(id), false)}
	report, err = c.Reconcile(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := report.Inventory.Owned
	if len(report.Retained) != 1 || len(got) != 1 || got[0].NetworkID != id || got[0].Slot != "slot-a" || got[0].Name != "A" || len(got[0].Routes) != 1 {
		t.Fatalf("owned %+v, retained %+v", got, report.Retained)
	}
}

func TestRoutesUnreadAfterAPassKeepTheResults(t *testing.T) {
	c, app := setup(t)
	app.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == trafficPath {
			w.WriteHeader(http.StatusServiceUnavailable)
			return true
		}
		return false
	}
	report, err := c.Reconcile(context.Background(), []Want{testWant("slot-a", "A", 1)})
	var failure *Error
	if !errors.As(err, &failure) || failure.Kind != Unavailable {
		t.Fatalf("err %v", err)
	}
	if report.Slots[0].Action != Created || report.Inventory.Owned != nil {
		t.Fatalf("report %+v", report)
	}
}

// A pass reads the routes to the owner's clients as well as ours, and a client it lists nowhere has none.
func TestAPassReadsTheRoutesToTheOwnersClients(t *testing.T) {
	c, app := setup(t)
	theirs := domain.NetworkID(ownerClient(t, app, "Theirs", "198.51.100.7", 6))
	app.traffic = []map[string]any{trafficRoute("route", string(theirs), nil)}
	report, err := c.Reconcile(context.Background(), []Want{testWant("slot-a", "A", 1)})
	if err != nil {
		t.Fatal(err)
	}
	inspected, err := c.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ours := report.Slots[0].NetworkID
	for pass, inv := range map[string]Inventory{"reconcile": report.Inventory, "inspect": inspected} {
		if !inv.Routed(theirs) || inv.Routed(ours) || inv.Routed("gone") {
			t.Errorf("%s: routed theirs %t, ours %t, gone %t", pass, inv.Routed(theirs), inv.Routed(ours), inv.Routed("gone"))
		}
	}
}

// Both passes name every network no slot can share a name with: the built-in LAN, a VLAN and the owner's
// VPN Clients, and never one of ours, adopted, bound or kept.
func TestTheInventoryNamesWhatNoSlotCanTake(t *testing.T) {
	c, app := setup(t)
	app.networks = nil
	for _, n := range []struct{ name, purpose string }{{"Default", "corporate"}, {"Kids", "vlan-only"}, {"Guest", "guest"}} {
		app.networks = append(app.networks, map[string]any{"_id": app.id(), "name": n.name, "purpose": n.purpose})
	}
	ownerClient(t, app, "Theirs", "198.51.100.7", 6)
	kept, w := testWant("slot-kept", "Kept", 2), testWant("slot-a", "A", 1)
	wants := bind(t, c, w, kept)
	app.traffic = []map[string]any{trafficRoute("route", string(wants[1].Bound), nil)}
	report, err := c.Reconcile(context.Background(), wants[:1])
	if err != nil || len(report.Retained) != 1 {
		t.Fatalf("retained %+v, %v", report.Retained, err)
	}
	inspected, err := c.Inspect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"Default", "Guest", "Kids", "Theirs"}
	for pass, inv := range map[string]Inventory{"reconcile": report.Inventory, "inspect": inspected} {
		if !reflect.DeepEqual(inv.TakenNames, want) {
			t.Errorf("%s: %q, want %q", pass, inv.TakenNames, want)
		}
	}

	app.network(wants[0].Bound)["wireguard_client_configuration_filename"] = ""
	report, err = c.Reconcile(context.Background(), wants[:1])
	if err != nil || !reflect.DeepEqual(report.Inventory.TakenNames, want) {
		t.Errorf("a bound client whose marker was cleared: %q, %v", report.Inventory.TakenNames, err)
	}
}
