package daemon

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"sidegate/internal/catalogue"
	"sidegate/internal/domain"
	gateway "sidegate/internal/runtime"
	"sidegate/internal/unifi"
)

// localPrefixes is every network the gateway's own interfaces hold, loopback aside, so a new slot's
// tunnel lands on none of them. Each UniFi LAN and VLAN is its ip_subnet on a bridge of the gateway's,
// so this holds those too. A read that fails avoids nothing, and so does an address whose mask isn't
// a prefix length, rather than every tunnel. Tests replace it.
var localPrefixes = func() []netip.Prefix {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		prefix, err := netip.ParsePrefix(ipNet.String())
		if err == nil && prefix.Bits() > 0 && !prefix.Addr().IsLoopback() {
			out = append(out, prefix.Masked())
		}
	}
	return out
}

// Command is one owner write. It knows its idempotency key, what makes it the same request again,
// how it stages itself, and what it answers from that stage.
type Command interface {
	request() domain.RequestID
	digest() string
	perform(c *controller, s *stage) error
	answer(c *controller, s *stage) (int, any)
}

// PutSlot creates a slot, also at the ID of one still being deleted.
type PutSlot struct {
	Request domain.RequestID
	ID      domain.SlotID
	Intent  domain.SlotIntent
}

// EditSlot is one owner edit of a live slot at version Expected.
type EditSlot struct {
	Request  domain.RequestID
	Expected domain.IntentRevision
	ID       domain.SlotID
	Edit     SlotEdit
}

// SlotEdit is a rename, a switch of the Exit for good or for a hold, a keep of a timed switch's Exit for
// good, or a return now to the Exit it would return to. Its constructors build each.
type SlotEdit struct {
	kind slotEditKind
	name string
	exit domain.Exit
	hold time.Duration // How long a timed switch holds. Zero switches for good.
}

type slotEditKind uint8

const (
	editRename slotEditKind = iota + 1
	editSetExit
	editKeep
	editRevertNow
)

// Holds are the lengths a timed switch takes.
var Holds = []time.Duration{time.Hour, 4 * time.Hour, 24 * time.Hour}

func RenameSlot(name string) SlotEdit { return SlotEdit{kind: editRename, name: name} }

// SetSlotExit points a slot at exit for good with a zero hold, or else for hold, one of Holds, after which
// it returns to the Exit it is on for good.
func SetSlotExit(exit domain.Exit, hold time.Duration) SlotEdit {
	return SlotEdit{kind: editSetExit, exit: exit, hold: hold}
}

// KeepSlotExit makes a timed switch's Exit the slot's for good.
func KeepSlotExit() SlotEdit { return SlotEdit{kind: editKeep} }

// RevertSlotNow ends a timed switch now, back on the Exit it would return to.
func RevertSlotNow() SlotEdit { return SlotEdit{kind: editRevertNow} }

// next is the intent the edit leaves current in at now. Picking the Exit a timed switch returns to goes
// back there at once, whatever the hold. Picking the Exit it is on for a hold starts the hold again,
// toward the same return. A switch on top of a timed one returns where the first would have, and no
// switch is timed to return where it already is.
func (e SlotEdit) next(current domain.SlotIntent, now time.Time) (domain.SlotIntent, error) {
	name, exit, base := current.Name(), current.Exit(), current.Base()
	var back *domain.Revert
	if r, armed := current.Revert(); armed {
		back = &r
	}
	switch e.kind {
	case editRename:
		name = e.name
	case editKeep:
		back = nil
	case editRevertNow:
		exit, back = base, nil
	case editSetExit:
		if e.hold != 0 && !slices.Contains(Holds, e.hold) {
			return domain.SlotIntent{}, refuse(KindValidation, RefusedMalformed, holdRefusal)
		}
		exit, back = e.exit, nil
		if e.hold != 0 && e.exit != base {
			back = &domain.Revert{Exit: base, At: now.UTC().Add(e.hold)}
		}
	default:
		return domain.SlotIntent{}, refuse(KindValidation, RefusedMalformed, "That edit isn't one a slot takes.")
	}
	intent, err := domain.NewIntent(name, exit, back)
	if errors.Is(err, domain.ErrNoName) {
		return intent, refuse(KindValidation, RefusedNoName, sentence(err))
	}
	return intent, err
}

const holdRefusal = "A timed switch holds for 1, 4 or 24 hours."

// returnSlot is a timed switch falling due: the slot goes back to the Exit it is on for good, as the
// owner's return now would take it.
type returnSlot struct{ ID domain.SlotID }

type DeleteSlot struct {
	Request  domain.RequestID
	Expected domain.IntentRevision
	ID       domain.SlotID
}

// SourceInput is one owner write of a source, with exactly one of Remote or Manual.
type SourceInput struct {
	Name   string
	Remote *RemoteInput
	Manual *ManualInput
}

type RemoteInput struct {
	URL          domain.Secret // Empty keeps the stored one.
	UserAgent    string        // Empty is catalogue.DefaultUserAgent.
	RefreshEvery time.Duration // Zero follows the provider hint.
	Paused       bool
}

// ManualInput carries pasted text with the document the handler parsed from it, so a
// large paste can't stall the controller. A nil Document keeps the stored text.
type ManualInput struct {
	Text     domain.Secret
	Document *catalogue.Document
}

// PutSource creates a source when Expected is zero, and replaces one otherwise.
type PutSource struct {
	Request  domain.RequestID
	Expected domain.IntentRevision
	ID       domain.SourceID
	Input    SourceInput
}

type DeleteSource struct {
	Request  domain.RequestID
	Expected domain.IntentRevision
	ID       domain.SourceID
}

// RefreshSource fetches a source now, first storing UserAgent on it when that is set.
type RefreshSource struct {
	Request   domain.RequestID
	ID        domain.SourceID
	UserAgent string
}

// MarkAnnouncement records the provider announcement text the owner last marked read (or clears it
// when Seen is empty), at once and with no precondition, so marking a notice read never collides
// with Settings or a rename.
type MarkAnnouncement struct {
	Request domain.RequestID
	ID      domain.SourceID
	Seen    string
}

// PutGroup creates a group when Expected is zero, and replaces one otherwise. Ticked is a create's,
// each server once: a replace keeps the ticks stored, which change only by TickServer.
type PutGroup struct {
	Request  domain.RequestID
	Expected domain.IntentRevision
	ID       domain.GroupID
	Name     string
	Members  domain.Members
	Ticked   []domain.LineageID
}

// TickServer ticks Server in Group, or unticks it.
type TickServer struct {
	Request domain.RequestID
	Group   domain.GroupID
	Server  domain.LineageID
	Ticked  bool
}

type DeleteGroup struct {
	Request  domain.RequestID
	Expected domain.IntentRevision
	ID       domain.GroupID
}

// EnableClient turns back on a slot's VPN Client the owner turned off in UniFi.
type EnableClient struct {
	Request domain.RequestID
	ID      domain.SlotID
}

// RecreateClient gives a slot whose VPN Client was deleted in UniFi a new one. The owner points its
// routes at the new one, since they went with the old.
type RecreateClient struct {
	Request domain.RequestID
	ID      domain.SlotID
}

// PutSettings replaces the retention. It keeps CheckForUpdates, which changes only by
// PutCheckForUpdates, so the box and the Retention form never write over each other.
type PutSettings struct {
	Request       domain.RequestID
	Expected      uint64
	RetentionDays int
}

// PutCheckForUpdates turns the page's check for a newer release on or off, at once and with no
// precondition, as a tick is.
type PutCheckForUpdates struct {
	Request domain.RequestID
	On      bool
}

func (cmd PutSlot) request() domain.RequestID          { return cmd.Request }
func (cmd EditSlot) request() domain.RequestID         { return cmd.Request }
func (cmd returnSlot) request() domain.RequestID       { return "" }
func (cmd DeleteSlot) request() domain.RequestID       { return cmd.Request }
func (cmd PutSource) request() domain.RequestID        { return cmd.Request }
func (cmd DeleteSource) request() domain.RequestID     { return cmd.Request }
func (cmd RefreshSource) request() domain.RequestID    { return cmd.Request }
func (cmd MarkAnnouncement) request() domain.RequestID { return cmd.Request }
func (cmd PutGroup) request() domain.RequestID         { return cmd.Request }
func (cmd DeleteGroup) request() domain.RequestID      { return cmd.Request }
func (cmd TickServer) request() domain.RequestID       { return cmd.Request }
func (cmd PutSettings) request() domain.RequestID      { return cmd.Request }
func (cmd EnableClient) request() domain.RequestID     { return cmd.Request }
func (cmd RecreateClient) request() domain.RequestID {
	return cmd.Request
}
func (cmd PutCheckForUpdates) request() domain.RequestID { return cmd.Request }

func (cmd PutSlot) digest() string {
	wire, _ := encodeIntent(cmd.Intent)
	return fmt.Sprintf("slot %s %s", cmd.ID, wire)
}
func (cmd EditSlot) digest() string {
	exit, _ := encodeExit(cmd.Edit.exit)
	return fmt.Sprintf("editslot %s %d %d %q %s %d", cmd.ID, cmd.Expected, cmd.Edit.kind, cmd.Edit.name, exit, cmd.Edit.hold)
}
func (cmd returnSlot) digest() string   { return fmt.Sprintf("return %s", cmd.ID) }
func (cmd DeleteSlot) digest() string   { return fmt.Sprintf("delslot %s %d", cmd.ID, cmd.Expected) }
func (cmd DeleteSource) digest() string { return fmt.Sprintf("delsub %s %d", cmd.ID, cmd.Expected) }
func (cmd RefreshSource) digest() string {
	return fmt.Sprintf("refresh %s %q", cmd.ID, cmd.UserAgent)
}
func (cmd MarkAnnouncement) digest() string {
	return fmt.Sprintf("announcement %s %q", cmd.ID, cmd.Seen)
}
func (cmd PutGroup) digest() string {
	wire, _ := encodeGroup(domain.Group{Name: cmd.Name, Members: cmd.Members, Ticked: cmd.Ticked})
	return fmt.Sprintf("group %s %d %s", cmd.ID, cmd.Expected, wire)
}
func (cmd DeleteGroup) digest() string { return fmt.Sprintf("delgroup %s %d", cmd.ID, cmd.Expected) }
func (cmd TickServer) digest() string {
	return fmt.Sprintf("tick %s %s %t", cmd.Group, cmd.Server, cmd.Ticked)
}
func (cmd EnableClient) digest() string   { return fmt.Sprintf("enable %s", cmd.ID) }
func (cmd RecreateClient) digest() string { return fmt.Sprintf("recreate %s", cmd.ID) }
func (cmd PutSettings) digest() string {
	return fmt.Sprintf("settings %d %d", cmd.Expected, cmd.RetentionDays)
}
func (cmd PutCheckForUpdates) digest() string { return fmt.Sprintf("checkforupdates %t", cmd.On) }

func answered() (int, any) { return http.StatusOK, struct{}{} }

func (cmd DeleteSlot) answer(*controller, *stage) (int, any)   { return answered() }
func (cmd DeleteSource) answer(*controller, *stage) (int, any) { return answered() }
func (cmd DeleteGroup) answer(*controller, *stage) (int, any)  { return answered() }
func (cmd RefreshSource) answer(*controller, *stage) (int, any) {
	return http.StatusAccepted, struct{}{}
}
func (cmd EnableClient) answer(*controller, *stage) (int, any) {
	return http.StatusAccepted, struct{}{}
}
func (cmd RecreateClient) answer(*controller, *stage) (int, any) {
	return http.StatusAccepted, struct{}{}
}

func (cmd PutSlot) answer(c *controller, s *stage) (int, any)    { return c.slotAnswer(s, cmd.ID) }
func (cmd EditSlot) answer(c *controller, s *stage) (int, any)   { return c.slotAnswer(s, cmd.ID) }
func (cmd returnSlot) answer(c *controller, s *stage) (int, any) { return c.slotAnswer(s, cmd.ID) }

// slotAnswer is the slot as the stage leaves it, staged or, by an edit that changed nothing, as stored.
func (c *controller) slotAnswer(s *stage, id domain.SlotID) (int, any) {
	row := c.state.slots[id]
	for _, staged := range s.tx.Slots {
		if staged.Slot.ID == id {
			row = staged
		}
	}
	var report gateway.SlotReport
	for _, r := range c.last.Slots {
		if r.Slot == row.Slot.ID {
			report = r
		}
	}
	owners := maps.Clone(c.state.owners)
	maps.Copy(owners, s.tx.Owners)
	return http.StatusOK, c.slotView(row, owners, report, s.now, s.next)
}

func (cmd PutSource) answer(c *controller, s *stage) (int, any) { return c.sourceAnswer(s) }
func (cmd MarkAnnouncement) answer(c *controller, s *stage) (int, any) {
	if len(s.tx.Sources) > 0 {
		return c.sourceAnswer(s)
	}
	return c.sourceAnswerFor(s, c.state.sources[cmd.ID])
}

// sourceAnswer is the source a write staged, with the diff of the document it read.
func (c *controller) sourceAnswer(s *stage) (int, any) {
	return c.sourceAnswerFor(s, s.tx.Sources[0])
}

func (c *controller) sourceAnswerFor(s *stage, source domain.Source) (int, any) {
	fetches := c.state.fetches
	if len(s.tx.Fetches) > 0 {
		fetches = maps.Clone(fetches)
		maps.Copy(fetches, s.tx.Fetches)
	}
	fs := fetches[source.ID]
	var diff *refreshEvent
	if d, ok := c.diffs[source.ID]; ok {
		diff = &d
	}
	if len(s.tx.RefreshEvents) > 0 {
		diff = &s.tx.RefreshEvents[0]
	}
	sources := maps.Clone(c.state.sources)
	sources[source.ID] = source
	return http.StatusOK, sourceView(source, sourceNames(sources, fetches)[source.ID], fs, s.next, c.due(source, fs), diff, c.facts(domain.SourceOwner(source.ID), domain.SourceExit(source.ID), s.next, s.now))
}

func (cmd PutGroup) answer(c *controller, s *stage) (int, any) {
	return http.StatusOK, groupView(s.next.groups[cmd.ID], s.next, c.facts(domain.GroupOwner(cmd.ID), domain.GroupExit(cmd.ID), s.next, s.now))
}

func (cmd TickServer) answer(c *controller, s *stage) (int, any) {
	return http.StatusOK, groupView(s.next.groups[cmd.Group], s.next, c.facts(domain.GroupOwner(cmd.Group), domain.GroupExit(cmd.Group), s.next, s.now))
}

func (cmd PutSettings) answer(_ *controller, s *stage) (int, any) { return settingsAnswer(s) }
func (cmd PutCheckForUpdates) answer(_ *controller, s *stage) (int, any) {
	return settingsAnswer(s)
}

func settingsAnswer(s *stage) (int, any) {
	return http.StatusOK, SettingsView{Settings: *s.tx.Settings, Revision: s.tx.Meta["settings_revision"]}
}

func (cmd PutSlot) perform(c *controller, s *stage) error {
	if err := validateSlotID(cmd.ID); err != nil {
		return err
	}
	if _, armed := cmd.Intent.Revert(); armed {
		// A timed switch is an edit of a slot that is on an Exit already, so a slot is made on its Exit for good.
		return refuse(KindValidation, RefusedMalformed, "A slot is made on its Exit for good.")
	}
	row, exists := c.state.slots[cmd.ID]
	if exists && !row.Deleting {
		return stale(uint64(row.Slot.Version))
	}
	if c.nameTaken(cmd.ID, nameKey(cmd.Intent.Name())) {
		return refuse(KindValidation, RefusedNameTaken, "That name is already in use.")
	}
	if err := admitExit(cmd.Intent.Exit(), c.world, c.state.sources); err != nil {
		return err
	}
	before := row
	next := domain.IntentRevision(c.state.retired[retiredSlot(cmd.ID)]) + 1
	if exists {
		// A delete frees its id at once for the page, while the runtime and UniFi may
		// still be taking it down.
		next = row.Slot.Version + 1
		row = row.remade()
		c.endRoutes(s, before.ruleKeys(c.world.routes))
	} else {
		// The host slot holds no VPN Client, so neither its allocation nor its row counts here.
		var taken []domain.Allocation
		for _, other := range c.state.slots {
			if !other.isHost() {
				taken = append(taken, other.Slot.Allocation)
			}
		}
		if c.clientsKnown && len(c.foreign)+len(taken) >= unifi.Limit {
			return refuse(KindCapacity, RefusedClientsFull, "Every VPN Client UniFi allows is in use.")
		}
		keys, secrets, err := c.newKeys()
		if err != nil {
			return err
		}
		allocation, err := domain.Allocate(taken, localPrefixes(), keys)
		if errors.Is(err, domain.ErrNoAllocation) {
			return refuse(KindCapacity, RefusedSlotsFull, "Every slot is taken.")
		}
		if err != nil {
			return err
		}
		row = slotRow{Slot: domain.Slot{ID: cmd.ID, Allocation: allocation}}
		s.tx.Secrets = secrets
		s.then(func() {
			for ref, secret := range secrets {
				c.state.secrets[ref] = secret
			}
		})
	}
	row.CreatedAt = s.now
	row.Slot.Intent, row.Slot.Version = cmd.Intent, next
	if exists && !c.sameSlotMatches(before.Slot.Intent, cmd.Intent) {
		row.RoutingOp = c.routingOp(cmd.ID, s.now)
	}
	c.rehome(s, before, row, false)
	c.stageSlot(s, row)
	return nil
}

func (cmd EditSlot) perform(c *controller, s *stage) error {
	if err := validateSlotID(cmd.ID); err != nil {
		return err
	}
	row, exists := c.state.slots[cmd.ID]
	switch {
	case !exists || row.Deleting:
		return refuse(KindNotFound, RefusedSlotGone, "That slot is gone.")
	case row.Slot.Version != cmd.Expected:
		return stale(uint64(row.Slot.Version))
	}
	intent, err := cmd.Edit.next(row.Slot.Intent, s.now)
	if err != nil {
		return err
	}
	return c.edit(s, row, intent)
}

func (cmd returnSlot) perform(c *controller, s *stage) error {
	row := c.state.slots[cmd.ID]
	intent, err := RevertSlotNow().next(row.Slot.Intent, s.now)
	if err != nil {
		return err
	}
	return c.edit(s, row, intent)
}

// edit stages a live slot's next intent at the next version. An edit that changes nothing stages
// nothing. An Exit the slot is on, or one its timed switch returns to, needs no admission, so keeping
// it or going back to it never fails: a policy that finds it gone or empty closes the slot as it
// would any. A rename or a hold started again leaves the owners and the flows alone.
func (c *controller) edit(s *stage, before slotRow, intent domain.SlotIntent) error {
	was := before.Slot.Intent
	if intent == was {
		return nil
	}
	if name := nameKey(intent.Name()); nameKey(was.Name()) != name && c.nameTaken(before.Slot.ID, name) {
		return refuse(KindValidation, RefusedNameTaken, "That name is already in use.")
	}
	if exit := intent.Exit(); exit != was.Exit() && exit != was.Base() {
		if err := admitExit(exit, c.world, c.state.sources); err != nil {
			return err
		}
	}
	row := before
	row.Slot.Intent, row.Slot.Version = intent, before.Slot.Version+1
	if dns := c.state.settings.FakeDNS; dns.Enabled && dns.VPNClient == row.Slot.ID && dnsClientRoute(row) == "" {
		return refuse(KindReferenced, RefusedInUse, "Change the VPN client in FakeIP DNS before choosing a non-route exit.")
	}
	if !c.sameSlotMatches(was, intent) {
		row.RoutingOp = c.routingOp(row.Slot.ID, s.now)
	}
	row = c.dropRules(s, before, row, c.world.routes, c.world.routes)
	c.rehome(s, before, row, true)
	c.stageSlot(s, row)
	return nil
}

// stageSlot stages one slot's next row, and the routes and returns of every slot as the world reads them.
func (c *controller) stageSlot(s *stage, row slotRow) {
	rows := maps.Clone(c.state.slots)
	rows[row.Slot.ID] = row
	s.tx.Slots = append(s.tx.Slots, row)
	uses, reverts := usesOf(rows, c.world.routes), revertsOf(rows)
	if !slices.Equal(uses, s.next.uses) || !slices.Equal(reverts, s.next.reverts) {
		s.next = s.next.with(worldChange{uses: uses, reverts: reverts})
	}
	s.then(func() { c.state.slots[row.Slot.ID] = row })
}

// expireDue returns every live slot whose timed switch has fallen due, each in a commit of its own in
// ID order, so each starts from the owners the one before it left. An editor holding a version from
// before gets 412.
func (c *controller) expireDue(ctx context.Context, now time.Time) error {
	for _, id := range slices.Sorted(maps.Keys(c.state.slots)) {
		row := c.state.slots[id]
		if r, armed := row.Slot.Intent.Revert(); !armed || row.Deleting || now.Before(r.At) {
			continue
		}
		if _, err := c.perform(ctx, now, returnSlot{ID: id}, "", nil, false); err != nil {
			return err
		}
	}
	return nil
}

// sameSlotMatches says two slot intents' rules match the same unions in the same order.
func (c *controller) sameSlotMatches(a, b domain.SlotIntent) bool {
	ar, aRoute := a.Exit().Route()
	br, bRoute := b.Exit().Route()
	switch {
	case !aRoute && !bRoute, ar == br:
		return true
	case aRoute != bRoute:
		return false
	}
	return c.sameMatches(c.world.routes[ar], c.world.routes[br], c.state.slices)
}

// ruleKeys is each of the slot's rules' routes.
func (r slotRow) ruleKeys(routes map[domain.RouteID]domain.Route) []domain.RouteKey {
	return r.keys(routes)[1:]
}

// dropRules is row without what its rules that before had and it hasn't carried. Their service ends now,
// since no rule sends traffic their way once this lands.
func (c *controller) dropRules(s *stage, before, row slotRow, beforeRoutes, afterRoutes map[domain.RouteID]domain.Route) slotRow {
	kept := map[domain.RuleID]routeState{}
	var gone []domain.RouteKey
	held := row.ruleKeys(afterRoutes)
	for _, key := range before.ruleKeys(beforeRoutes) {
		if !slices.Contains(held, key) {
			gone = append(gone, key)
		} else if route, decided := before.Rules[key.Rule]; decided {
			kept[key.Rule] = route
		}
	}
	row.Rules = kept
	c.endRoutes(s, gone)
	return row
}

// endRoutes ends the service of routes whose rules go, with the moves they owed.
func (c *controller) endRoutes(s *stage, routes []domain.RouteKey) {
	for _, key := range routes {
		s.tx.Landings = append(s.tx.Landings, endOf(key, s.now))
	}
	s.then(func() {
		for _, key := range routes {
			delete(c.state.pending, key)
		}
	})
}

// nameKey is what two names share when UniFi reads them as one.
func nameKey(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

// nameTaken says another live VPN Client's slot, or a UniFi network that isn't ours, has the name a key
// stands for. The host slot's name is no UniFi network's.
// UniFi is read as of its last pass, and a race with it is the next pass's clientNameTaken.
func (c *controller) nameTaken(id domain.SlotID, key string) bool {
	if _, taken := c.takenNames[key]; taken {
		return true
	}
	for other, row := range c.state.slots {
		if other != id && !row.Deleting && !row.isHost() && nameKey(row.Slot.Intent.Name()) == key {
			return true
		}
	}
	return slices.ContainsFunc(c.foreign, func(f unifi.ForeignClient) bool { return nameKey(f.Name) == key })
}

// choiceChanged is what a new Exit does to an owner's memory: any improvement was for what was chosen
// before, by the owner that chose it, and a finished refill was the old pool's. A failure campaign stays,
// since a failure is one under any Exit.
func (m policyMemory) choiceChanged() policyMemory {
	if m.Campaign.on(improvePath) {
		m.Campaign = nil
	}
	m.Election = nil
	m.RefilledAt = time.Time{}
	m.SlowClean = 0
	return m
}

// admitExit refuses what the owner can't newly point a slot at (including routes).
func admitExit(exit domain.Exit, w world, sources map[domain.SourceID]domain.Source) error {
	if id, ok := exit.Route(); ok {
		if _, known := w.routes[id]; !known {
			return routeGone()
		}
		return nil
	}
	return admitLeafExit(exit, w, sources)
}

// admitLeafExit refuses what the owner can't newly point a route's default or rule at. A server is valid until
// it is a tombstone, whatever group holds it. A group, a source or All servers with no server it would
// use is refused, since a route on it could only close.
func admitLeafExit(exit domain.Exit, w world, sources map[domain.SourceID]domain.Source) error {
	if exit.IsRoute() {
		return refuse(KindValidation, RefusedMalformed, sentence(domain.ErrNestedRoute))
	}
	if id, ok := exit.Group(); ok {
		if _, known := w.groups[id]; !known {
			return refuse(KindValidation, RefusedGroupGone, "That group is gone.")
		}
		if len(w.members[id]) == 0 {
			return refuse(KindValidation, RefusedGroupEmpty, "That group has no servers. Change its filter first.")
		}
	}
	if id, ok := exit.Source(); ok {
		if _, known := sources[id]; !known {
			return refuse(KindValidation, RefusedSourceGone, "That source is gone.")
		}
		if len(w.sourceMembers(id)) == 0 {
			return refuse(KindValidation, RefusedEmpty, "That source has no servers now.")
		}
	}
	if exit.All() && len(w.all.members) == 0 {
		return refuse(KindValidation, RefusedBuiltInEmpty, "No source has a server now.")
	}
	if id, ok := exit.Server(); ok {
		if l, known := w.catalogue.Lookup(id); !known || l.Presence == domain.Tombstone {
			return refuse(KindValidation, RefusedServerGone, "That server is gone.")
		}
	}
	return nil
}

// validateSlotID refuses an ID no VPN Client's slot can have, the host slot's among them, so no write to
// a slot reaches the Gateway services exit.
func validateSlotID(id domain.SlotID) error {
	if id == hostSlotID {
		return refuse(KindValidation, RefusedReservedID, "The ID gateway is the Gateway services exit's.")
	}
	return validateID(string(id), "slot")
}

func validateID(id, noun string) error {
	if !domain.ValidID(id) {
		return refuse(KindValidation, RefusedBadID, fmt.Sprintf("A %s ID is 1 to 32 letters, digits, dashes and underscores.", noun))
	}
	return nil
}

func (cmd DeleteSlot) perform(c *controller, s *stage) error {
	if err := validateSlotID(cmd.ID); err != nil {
		return err
	}
	row, exists := c.state.slots[cmd.ID]
	switch {
	case !exists || row.Deleting:
		return refuse(KindNotFound, RefusedSlotGone, "That slot is gone.")
	case cmd.Expected != 0 && row.Slot.Version != cmd.Expected:
		return stale(uint64(row.Slot.Version))
	case c.state.settings.FakeDNS.Enabled && cmd.ID == c.state.settings.FakeDNS.VPNClient:
		return refuse(KindReferenced, RefusedInUse, "Choose another VPN client in FakeIP DNS before deleting this client.")
	case len(c.owned[cmd.ID].Routes) > 0,
		c.key.syncer != nil && row.Slot.Allocation.NetworkID != "" && !row.Slot.Allocation.Unrouted:
		return refuse(KindReferenced, RefusedRouted, "UniFi routes still point at this slot. Remove them in UniFi first.")
	}
	before := row
	row = row.deleted(c.world.routes)
	c.rehome(s, before, row, true)
	c.stageSlot(s, row)
	return nil
}

// clientOf finds a live slot whose client is in the state a command needs.
func (c *controller) clientOf(id domain.SlotID, want ClientState, reason Reason, refusal string) (slotRow, error) {
	if err := validateSlotID(id); err != nil {
		return slotRow{}, err
	}
	row, ok := c.state.slots[id]
	switch {
	case !ok || row.Deleting:
		return row, refuse(KindNotFound, RefusedSlotGone, "That slot is gone.")
	case c.clientState(row) != want:
		return row, refuse(KindValidation, reason, refusal)
	}
	return row, nil
}

func (cmd EnableClient) perform(c *controller, s *stage) error {
	if _, err := c.clientOf(cmd.ID, ClientDisabled, RefusedNotDisabled, "This slot's VPN Client isn't turned off in UniFi."); err != nil {
		return err
	}
	s.tx.Meta[enablingMeta+string(cmd.ID)] = 1
	s.then(func() { c.state.enabling[cmd.ID] = true })
	return nil
}

func (cmd RecreateClient) perform(c *controller, s *stage) error {
	row, err := c.clientOf(cmd.ID, ClientDeleted, RefusedClientExists, "This slot's VPN Client is still in UniFi.")
	if err != nil {
		return err
	}
	row, _ = row.withClient("", false)
	s.tx.Slots = append(s.tx.Slots, row)
	s.then(func() { c.state.slots[cmd.ID] = row })
	return nil
}

func (cmd PutSettings) perform(c *controller, s *stage) error {
	if cmd.Expected != c.state.settingsRevision {
		return stale(c.state.settingsRevision)
	}
	settings := c.state.settings
	settings.AnalyticsRetentionDays = cmd.RetentionDays
	if err := settings.validate(); err != nil {
		return err
	}
	c.storeSettings(s, settings)
	return nil
}

func (cmd PutCheckForUpdates) perform(c *controller, s *stage) error {
	settings := c.state.settings
	settings.CheckForUpdates = cmd.On
	c.storeSettings(s, settings)
	return nil
}

// storeSettings stages settings at the next settings revision. Every write moves it, one that
// changed nothing included, so the page settles a write on a read at or past its answer.
func (c *controller) storeSettings(s *stage, settings Settings) {
	next := c.state.settingsRevision + 1
	s.tx.Settings = &settings
	s.tx.Meta["settings_revision"] = next
	s.then(func() {
		c.state.settings, c.state.settingsRevision = settings, next
		c.app.writer.SetRollupRetention(time.Duration(settings.AnalyticsRetentionDays) * 24 * time.Hour)
	})
}

// refuseReferenced is one 409 for groups, sources, routes and lists alike, naming the referencing slots
// or routes by what the owner calls them, and listing them as usedBy does.
func (c *controller) refuseReferenced(what string, refs []Reference, fix string) error {
	names := make([]string, 0, len(refs))
	for _, ref := range refs {
		names = append(names, c.refName(ref))
	}
	return &CommandError{Kind: KindReferenced, Reason: RefusedInUse, Message: fmt.Sprintf("%s is used by %s. %s", what, strings.Join(names, ", "), fix), UsedBy: usageRefs(refs)}
}

// refName is a slot's name, or a route's name with its rule's place (or Default).
func (c *controller) refName(ref Reference) string {
	switch {
	case ref.Slot != "" && ref.Revert:
		return fmt.Sprintf("%s (when its timed switch ends)", c.state.slots[ref.Slot].Slot.Intent.Name())
	case ref.Slot != "":
		return c.state.slots[ref.Slot].Slot.Intent.Name()
	}
	route := c.world.routes[ref.Route]
	if ref.Rule == "" {
		return fmt.Sprintf("%s (Default)", route.Name)
	}
	for i, rule := range route.Rules {
		if rule.ID == ref.Rule {
			return fmt.Sprintf("%s (rule %d)", route.Name, i+1)
		}
	}
	return route.Name
}
