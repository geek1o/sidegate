package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"sidegate/internal/domain"
	"sidegate/internal/fetch"
	"sidegate/internal/rulelist"
)

// PutRoute creates a route when Expected is zero, and replaces one otherwise. Reads holds, for each
// bundle a rule newly refers to a tag of that isn't loaded, the one read the handler made of it before
// the commit, for every such tag of it.
type PutRoute struct {
	Request  domain.RequestID
	Expected domain.IntentRevision
	ID       domain.RouteID
	Name     string
	Default  domain.Exit
	Rules    []domain.RouteRule
	Reads    map[domain.MatchSourceID]rulelist.SourceRead
}

type DeleteRoute struct {
	Request  domain.RequestID
	Expected domain.IntentRevision
	ID       domain.RouteID
}

func (cmd PutRoute) request() domain.RequestID    { return cmd.Request }
func (cmd DeleteRoute) request() domain.RequestID { return cmd.Request }

func (cmd PutRoute) digest() string {
	def, _ := encodeExit(cmd.Default)
	text := fmt.Sprintf("route %s %d %q %s", cmd.ID, cmd.Expected, cmd.Name, def)
	for _, r := range cmd.Rules {
		exit, _ := encodeExit(r.Exit)
		text += fmt.Sprintf(" %s %q %v %s", r.ID, r.Inline, r.Refs, exit)
	}
	return text
}

func (cmd DeleteRoute) digest() string { return fmt.Sprintf("delroute %s %d", cmd.ID, cmd.Expected) }

func (cmd PutRoute) answer(c *controller, s *stage) (int, any) {
	all := maps.Clone(c.state.slices)
	maps.Copy(all, s.tx.Slices)
	for _, ref := range s.tx.DeletedSlices {
		delete(all, ref)
	}
	return http.StatusOK, viewOfRoute(s.next.routes[cmd.ID], all, c.matcher, s.next)
}

func (cmd DeleteRoute) answer(*controller, *stage) (int, any) { return answered() }

func (c *controller) routeNameTaken(id domain.RouteID, key string) bool {
	for other, route := range c.world.routes {
		if other != id && nameKey(route.Name) == key {
			return true
		}
	}
	return false
}

// perform stores a route, the tags it newly loads of bundles with it, and goes without every slice no
// rule stands for any more, in one commit. A rule that matches something else ends the flows of every
// slot on the route.
func (cmd PutRoute) perform(c *controller, s *stage) error {
	current, exists := c.world.routes[cmd.ID]
	switch {
	case exists && cmd.Expected == 0:
		return stale(uint64(current.Revision))
	case !exists && cmd.Expected != 0:
		return routeGone()
	case exists && domain.IntentRevision(current.Revision) != cmd.Expected:
		return stale(uint64(current.Revision))
	}
	if !exists {
		if err := validateID(string(cmd.ID), "route"); err != nil {
			return err
		}
	}
	if trimmed := strings.TrimSpace(cmd.Name); trimmed == "" {
		return refuse(KindValidation, RefusedNoName, "A route needs a name.")
	} else if utf8.RuneCountInString(trimmed) > domain.MaxNameLength {
		return refuse(KindValidation, RefusedNameTooLong, fmt.Sprintf("A name is at most %d characters.", domain.MaxNameLength))
	}
	if name := nameKey(cmd.Name); (!exists || nameKey(current.Name) != name) && c.routeNameTaken(cmd.ID, name) {
		return refuse(KindValidation, RefusedNameTaken, "That name is already in use.")
	}
	if !exists && len(cmd.Rules) == 0 {
		return refuse(KindValidation, RefusedNoRule, "A new route needs at least one rule.")
	}
	rev := current.Revision + 1
	if !exists {
		rev = domain.RouteRevision(c.state.retired[retiredRoute(cmd.ID)]) + 1
	}
	route, err := domain.NewRoute(cmd.ID, rev, cmd.Name, cmd.Default, cmd.Rules)
	if err != nil {
		return routeRefused(err)
	}
	if !exists || current.Default != route.Default {
		if err := admitLeafExit(route.Default, c.world, c.state.sources); err != nil {
			return err
		}
	}
	loaded, err := c.admitRules(current, exists, route.Rules, cmd.Reads, s.now)
	if err != nil {
		return err
	}
	beforeRoutes := c.world.routes
	nextRoutes := maps.Clone(beforeRoutes)
	nextRoutes[cmd.ID] = route
	all := maps.Clone(c.state.slices)
	maps.Copy(all, loaded)
	for i, rule := range route.Rules {
		if c.matcher.matches(rule, all).Empty() {
			return &CommandError{Kind: KindValidation, Reason: RefusedSliceEmpty, Message: "That rule matches nothing yet.", Rule: &RuleFault{Index: i}}
		}
	}
	if !c.withinBudget(nextRoutes, all) {
		return overBudget()
	}
	s.tx.Routes = append(s.tx.Routes, route)
	c.stageSlices(s, loaded, nextRoutes)

	matchChanged := exists && !c.sameMatches(current, route, all)
	var affected []domain.SlotID
	afterRows := maps.Clone(c.state.slots)
	for _, id := range slices.Sorted(maps.Keys(c.state.slots)) {
		row := c.state.slots[id]
		if rid, on := row.Slot.Intent.Exit().Route(); row.Deleting || !on || rid != cmd.ID {
			continue
		}
		before := row
		if matchChanged {
			row.RoutingOp = c.routingOp(id, s.now)
		}
		row = c.dropRules(s, before, row, beforeRoutes, nextRoutes)
		afterRows[id] = row
		affected = append(affected, id)
		s.tx.Slots = append(s.tx.Slots, row)
	}
	if len(affected) > 0 {
		c.rehomeRows(s, c.state.slots, afterRows, beforeRoutes, nextRoutes, affected)
		changed := make(map[domain.SlotID]slotRow, len(affected))
		for _, id := range affected {
			changed[id] = afterRows[id]
		}
		s.then(func() { maps.Copy(c.state.slots, changed) })
	}
	s.next = s.next.with(worldChange{routes: []domain.Route{route}, uses: usesOf(afterRows, nextRoutes)})
	return nil
}

// stageSlices stores loaded, and deletes every slice that goes once routes are saved, as one commit.
func (c *controller) stageSlices(s *stage, loaded map[domain.SliceRef]domain.Slice, routes map[domain.RouteID]domain.Route) {
	all := maps.Clone(c.state.slices)
	maps.Copy(all, loaded)
	gone := collectable(all, c.state.lists, referenced(routes))
	if len(loaded) == 0 && len(gone) == 0 {
		return
	}
	if s.tx.Slices == nil {
		s.tx.Slices = map[domain.SliceRef]domain.Slice{}
	}
	maps.Copy(s.tx.Slices, loaded)
	s.tx.DeletedSlices = append(s.tx.DeletedSlices, gone...)
	sources := map[domain.MatchSourceID]bool{}
	for ref := range loaded {
		sources[ref.Source] = true
	}
	s.then(func() {
		maps.Copy(c.state.slices, loaded)
		for _, ref := range gone {
			delete(c.state.slices, ref)
		}
		for id := range sources {
			c.fetchGens[id]++
		}
	})
}

// routeRefused is the refusal of what domain.NewRoute refused, naming the rule.
func routeRefused(err error) error {
	var rule domain.RuleError
	var at *RuleFault
	if errors.As(err, &rule) {
		at = &RuleFault{Index: rule.Index}
	}
	refusal := func(reason Reason) error {
		return &CommandError{Kind: KindValidation, Reason: reason, Message: sentence(err), Rule: at}
	}
	switch {
	case errors.Is(err, domain.ErrTooManyRules):
		return refusal(RefusedTooManyRules)
	case errors.Is(err, domain.ErrRepeatedRef):
		return refusal(RefusedRepeatedRef)
	case errors.Is(err, domain.ErrEmptyRule):
		return refusal(RefusedRuleEmpty)
	case errors.Is(err, domain.ErrTooManyInline), errors.Is(err, domain.ErrTooManyRefs):
		return refusal(RefusedTooManyEntries)
	case errors.Is(err, domain.ErrNoName):
		return refusal(RefusedNoName)
	case errors.Is(err, domain.ErrNameTooLong):
		return refusal(RefusedNameTooLong)
	}
	return refusal(RefusedMalformed)
}

// admitRules refuses a rule that refers to a list that isn't there or a slice it can't hold, one that
// newly refers to a slice nothing is loaded of nor read for it, or to a profile's cell its profile no
// longer holds, and one pointed newly at an Exit a rule can't take. A rule the route had, by its ID,
// keeps its Exit and what it referred to. It gives the slices the reads load.
func (c *controller) admitRules(before domain.Route, exists bool, rules []domain.RouteRule, reads map[domain.MatchSourceID]rulelist.SourceRead, now time.Time) (map[domain.SliceRef]domain.Slice, error) {
	was := map[domain.RuleID]domain.RouteRule{}
	had := map[domain.SliceRef]bool{}
	if exists {
		for _, rule := range before.Rules {
			was[rule.ID] = rule
		}
		for _, ref := range before.Refs() {
			had[ref] = true
		}
	}
	for id, read := range reads {
		if l, ok := c.state.lists[id]; ok && l.Revision != read.Basis.Revision {
			return nil, errReadOutrun
		}
	}
	loaded := map[domain.SliceRef]domain.Slice{}
	for i, rule := range rules {
		for _, ref := range rule.Refs {
			if err := c.admitRef(ref, had[ref], reads, loaded, now); err != nil {
				refusal := err.(*CommandError)
				refusal.Rule, refusal.Ref = &RuleFault{Index: i}, &SliceRefDTO{Source: ref.Source, Slice: ref.Slice}
				return nil, refusal
			}
		}
		if old, kept := was[rule.ID]; kept && old.Exit == rule.Exit {
			continue
		}
		if err := admitLeafExit(rule.Exit, c.world, c.state.sources); err != nil {
			if refusal, ok := err.(*CommandError); ok {
				refusal.Rule = &RuleFault{Index: i}
			}
			return nil, err
		}
	}
	return loaded, nil
}

// admitRef refuses one ref, adding what a read loads of it to loaded. A ref the route had keeps what it
// stands for.
func (c *controller) admitRef(ref domain.SliceRef, had bool, reads map[domain.MatchSourceID]rulelist.SourceRead, loaded map[domain.SliceRef]domain.Slice, now time.Time) error {
	l, known := c.state.lists[ref.Source]
	switch {
	case !known:
		return refuse(KindValidation, RefusedListGone, "That list is gone.")
	case !validSlice(l, ref.Slice):
		return refuse(KindValidation, RefusedBadSelection, "That list holds nothing of that name.")
	case had:
		return nil
	}
	stored, ok := c.state.slices[ref]
	switch l.holds() {
	case domain.HoldsGeoDat:
		read, readFor := reads[ref.Source]
		if ok && stored.Loaded() && stored.Failure == "" {
			return nil
		}
		if !readFor {
			return refuse(KindValidation, RefusedSliceEmpty, "That tag isn't loaded yet. Save again.")
		}
		got, asked := read.Tags[ref.Slice]
		switch {
		case read.Outcome != fetch.Updated:
			return fetchRefusal(fetch.FailureCode(read.Next.Failure), read.Next.MissingTags)
		case !asked:
			return refuse(KindValidation, RefusedSliceEmpty, "That tag isn't loaded yet. Save again.")
		case got.Failure != "":
			return fetchRefusal(got.Failure, got.Missing)
		}
		loaded[ref] = domain.Slice{Entries: got.Snapshot, UpdatedAt: now}
		return nil
	case domain.HoldsProfile:
		switch {
		case ok && stored.Failure == string(rulelist.FailMissingUpstream):
			return refuse(KindValidation, RefusedBucketRemoved, "That routing profile no longer holds it.")
		case !ok:
			return refuse(KindValidation, RefusedSliceEmpty, "That routing profile holds none of it.")
		}
		return nil
	}
	if !ok || stored.Entries.Empty() {
		return refuse(KindValidation, RefusedSliceEmpty, "That list has no entries loaded yet.")
	}
	return nil
}

// sameMatches says two routes' rules match the same unions in the same order, whatever their Exits are.
func (c *controller) sameMatches(a, b domain.Route, all map[domain.SliceRef]domain.Slice) bool {
	return slices.EqualFunc(a.Rules, b.Rules, func(x, y domain.RouteRule) bool {
		return x.ID == y.ID && c.matcher.matches(x, c.state.slices).Digest == c.matcher.matches(y, all).Digest
	})
}

func (cmd DeleteRoute) perform(c *controller, s *stage) error {
	current, exists := c.world.routes[cmd.ID]
	switch {
	case !exists:
		return routeGone()
	case cmd.Expected != 0 && domain.IntentRevision(current.Revision) != cmd.Expected:
		return stale(uint64(current.Revision))
	}
	if used := c.world.routeUsedBy(cmd.ID); len(used) > 0 {
		return c.refuseReferenced("This route", used, "Change their Exit first.")
	}
	if dns := c.state.settings.FakeDNS; dns.Enabled && dns.Route == cmd.ID {
		return refuse(KindReferenced, RefusedInUse, "Choose another route in FakeIP DNS before deleting this route.")
	}
	key := retiredRoute(cmd.ID)
	s.tx.DeletedRoutes = []domain.RouteID{cmd.ID}
	s.tx.Retired = map[string]uint64{key: uint64(current.Revision)}
	s.next = s.next.with(worldChange{removedRoutes: []domain.RouteID{cmd.ID}})
	s.then(func() { c.state.retired[key] = uint64(current.Revision) })
	rest := maps.Clone(c.world.routes)
	delete(rest, cmd.ID)
	c.stageSlices(s, nil, rest)
	return nil
}

// SliceRefDTO is schema.ts's SliceRef: a list, and "" for the whole of it, a bundle's tag, or a routing
// profile's cell ("proxy:domains").
type SliceRefDTO struct {
	Source domain.MatchSourceID `json:"source"`
	Slice  string               `json:"slice"`
}

func sliceRefDTOs(refs []domain.SliceRef) []SliceRefDTO {
	out := make([]SliceRefDTO, 0, len(refs))
	for _, r := range refs {
		out = append(out, SliceRefDTO{Source: r.Source, Slice: r.Slice})
	}
	return out
}

// RouteRuleView is schema.ts's RouteRuleView: one rule, and how many entries of each kind its union
// holds.
type RouteRuleView struct {
	ID      domain.RuleID `json:"id"`
	Inline  []string      `json:"inline"`
	Refs    []SliceRefDTO `json:"refs"`
	Exit    ExitDTO       `json:"exit"`
	Domains int           `json:"domains"`
	IPs     int           `json:"ips"`
}

// RouteView is schema.ts's RouteView.
type RouteView struct {
	ID       domain.RouteID       `json:"id"`
	Revision domain.RouteRevision `json:"revision"`
	Name     string               `json:"name"`
	Default  ExitDTO              `json:"default"`
	Rules    []RouteRuleView      `json:"rules"`
	UsedBy   []UsageRef           `json:"usedBy"`
}

func viewOfRoute(route domain.Route, all map[domain.SliceRef]domain.Slice, m *matcher, w world) RouteView {
	rules := make([]RouteRuleView, 0, len(route.Rules))
	for _, r := range route.Rules {
		set := m.matches(r, all)
		rules = append(rules, RouteRuleView{ID: r.ID, Inline: append([]string{}, r.Inline...), Refs: sliceRefDTOs(r.Refs), Exit: exitDTO(r.Exit),
			Domains: len(set.Domains), IPs: len(set.IPs)})
	}
	return RouteView{ID: route.ID, Revision: route.Revision, Name: route.Name, Default: exitDTO(route.Default), Rules: rules, UsedBy: usageRefs(w.routeUsedBy(route.ID))}
}

// RouteInputDTO is schema.ts's RouteInput.
type RouteInputDTO struct {
	Name    string              `json:"name"`
	Default ExitDTO             `json:"default"`
	Rules   []RouteRuleInputDTO `json:"rules"`
}

// RouteRuleInputDTO is schema.ts's RouteRuleInput. A new rule leaves its id to the daemon. Its entries
// are as the owner typed them, each read as a pasted line is.
type RouteRuleInputDTO struct {
	ID     domain.RuleID `json:"id,omitempty"`
	Inline []string      `json:"inline"`
	Refs   []SliceRefDTO `json:"refs"`
	Exit   ExitDTO       `json:"exit"`
}

// faultNames is how a refusal names why an entry is none.
var faultNames = map[rulelist.Fault]string{rulelist.Invalid: "invalid", rulelist.Private: "private", rulelist.IPv6: "ipv6", rulelist.Conditional: "invalid"}

// inlineOf reads a rule's entries as typed into the core's syntax, each once in the order first typed,
// and the first that is none as its fault.
func inlineOf(rule int, raw []string) ([]string, *RuleFault) {
	out, seen, bytes := []string{}, map[string]bool{}, 0
	for i, entry := range raw {
		bytes += len(entry) + 1
		at, fault := rulelist.ParseEntry(entry)
		if fault != 0 {
			return nil, &RuleFault{Index: rule, Entry: &EntryFault{Index: i, Entry: entry, Fault: faultNames[fault]}}
		}
		if !seen[at] {
			seen[at] = true
			out = append(out, at)
		}
	}
	if bytes > domain.MaxInlineBytes {
		return nil, &RuleFault{Index: rule}
	}
	return out, nil
}

// admitRules reads the rules a write sends, a new one's ID made here.
func (dto RouteInputDTO) admitRules() ([]domain.RouteRule, *Answer) {
	if dto.Rules == nil {
		return nil, webRefusal(http.StatusBadRequest, "validation", RefusedMalformed, "A route's rules is a list, [] for none.")
	}
	rules := make([]domain.RouteRule, 0, len(dto.Rules))
	for i, rr := range dto.Rules {
		at := &RuleFault{Index: i}
		if rr.Inline == nil || rr.Refs == nil {
			return nil, (&CommandError{Kind: KindValidation, Reason: RefusedMalformed, Message: "A rule's inline and refs are lists, [] for none.", Rule: at}).answer()
		}
		inline, fault := inlineOf(i, rr.Inline)
		switch {
		case fault != nil && fault.Entry != nil:
			return nil, (&CommandError{Kind: KindValidation, Reason: RefusedBadEntry, Message: fmt.Sprintf("%q is no domain or public IPv4 range.", fault.Entry.Entry), Rule: fault}).answer()
		case fault != nil:
			return nil, (&CommandError{Kind: KindValidation, Reason: RefusedTooManyEntries, Message: sentence(domain.ErrTooManyInline), Rule: fault}).answer()
		}
		rule := domain.RouteRule{ID: rr.ID, Inline: inline}
		for _, ref := range rr.Refs {
			rule.Refs = append(rule.Refs, domain.SliceRef{Source: ref.Source, Slice: ref.Slice})
		}
		if rule.ID == "" {
			rule.ID = newRuleID()
		} else if err := validateID(string(rule.ID), "rule"); err != nil {
			return nil, admission(err)
		}
		exit, err := rr.Exit.admit()
		if err != nil {
			return nil, admission(err)
		}
		if exit.IsRoute() {
			return nil, (&CommandError{Kind: KindValidation, Reason: RefusedMalformed, Message: sentence(domain.ErrNestedRoute), Rule: at}).answer()
		}
		rule.Exit = exit
		rules = append(rules, rule)
	}
	return rules, nil
}

// putRoute reads, outside the controller under the request's key, each bundle a rule newly refers to
// tags of that aren't loaded: one read of each for all its tags, under one deadline for the whole save.
// A read a commit of its list outran is made again.
func (w *web) putRoute() http.Handler {
	return w.outside("put route", maxSourceBody, func(_ http.ResponseWriter, r *http.Request, body []byte) pageDecision {
		decision := decided(w.tryRoute(r, body))
		if r.Context().Err() != nil {
			return nil
		}
		return decision
	})
}

func (w *web) tryRoute(r *http.Request, body []byte) (Command, *Answer) {
	expected, refused := precondition(r)
	if refused != nil {
		return nil, refused
	}
	var dto RouteInputDTO
	if refused := decode(body, &dto); refused != nil {
		return nil, refused
	}
	def, err := dto.Default.admit()
	if err != nil {
		return nil, admission(err)
	}
	if def.IsRoute() {
		return nil, invalid(RefusedMalformed, sentence(domain.ErrNestedRoute))
	}
	rules, refused := dto.admitRules()
	if refused != nil {
		return nil, refused
	}
	cmd := PutRoute{Expected: replaceable(r, expected), ID: domain.RouteID(r.PathValue("id")), Name: dto.Name, Default: def, Rules: rules}
	pub := w.app.published.Load()
	had := map[domain.SliceRef]bool{}
	for _, ref := range pub.world.routes[cmd.ID].Refs() {
		had[ref] = true
	}
	tags := map[domain.MatchSourceID][]string{}
	for _, rule := range rules {
		for _, ref := range rule.Refs {
			l := pub.lists[ref.Source]
			if s, ok := pub.slices[ref]; had[ref] || l.holds() != domain.HoldsGeoDat || !validSlice(l, ref.Slice) || ok && s.Loaded() && s.Failure == "" {
				continue
			}
			tags[ref.Source] = append(tags[ref.Source], ref.Slice)
		}
	}
	if len(tags) == 0 {
		return cmd, nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), syncReadTimeout)
	defer cancel()
	cmd.Reads = map[domain.MatchSourceID]rulelist.SourceRead{}
	for _, id := range slices.Sorted(maps.Keys(tags)) {
		l := pub.lists[id]
		f, _ := l.Feed()
		location, err := w.app.Queries.state.secret(r.Context(), f.Location)
		if err != nil {
			log.Printf("put route: %v", err)
			return nil, unavailable()
		}
		kind, _, _ := f.Holds.GeoDat()
		cmd.Reads[id] = w.app.readSource(ctx, rulelist.SourceRequest{Basis: rulelist.SourceBasis{Source: id, Revision: l.Revision}, Location: domain.NewSecret(location),
			Holds: domain.HoldsGeoDat, Bundle: kind, Tags: tags[id]})
		if r.Context().Err() != nil {
			return nil, nil
		}
	}
	return cmd, nil
}

func parseDeleteRoute(r *http.Request, _ []byte) (Command, *Answer) {
	expected, refused := ifMatch(r)
	if refused != nil {
		return nil, refused
	}
	return DeleteRoute{Expected: expected, ID: domain.RouteID(r.PathValue("id"))}, nil
}
