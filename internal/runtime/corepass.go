package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"sidegate/internal/domain"
)

// corePass is one pass's access to the core. Every read and write the pass makes goes through it, in
// the order it happens, and every call that answers is heard here, whichever caller made it. coreAPI
// keeps the reads; the writes exist only here.
type corePass struct {
	x        *xray
	view     *view
	gates    *gates
	verified map[domain.SlotID]slotShown // See Worker.verified.
	remarked []domain.ServerRef          // Servers whose outbounds this pass took away to add again with their marks.
}

func (w *Worker) corePass() *corePass {
	return &corePass{x: w.core, view: &view{}, gates: w.gates, verified: w.verified}
}

// setOf is items as a set, for a lookup made once per server.
func setOf[T comparable](items []T) map[T]bool {
	set := make(map[T]bool, len(items))
	for _, item := range items {
		set[item] = true
	}
	return set
}

// hear is the one place the pass hears the core: the view, then the gates.
func (c *corePass) hear(e event) {
	c.view.hear(e)
	c.gates.hear(e)
}

// unit reads the core's unit and hears the start it names.
func (c *corePass) unit(ctx context.Context) (coreObservation, error) {
	obs, err := c.x.unit(ctx)
	if err == nil {
		c.hear(startRead{epoch: obs.Epoch})
	}
	return obs, err
}

// start reads which start of the core unit runs, "" for none, and hears it.
func (c *corePass) start(ctx context.Context) (domain.CoreEpoch, error) {
	props, err := c.x.unitProps(ctx)
	if err != nil {
		return "", err
	}
	epoch := running(props)
	c.hear(startRead{epoch: epoch})
	return epoch, nil
}

// listInbounds lists the core's inbounds and hears the list.
func (c *corePass) listInbounds(ctx context.Context) ([]string, error) {
	listed, err := c.x.api.listInbounds(ctx)
	if err == nil {
		c.hear(inboundList(listed))
	}
	return listed, err
}

// read is observe with its failure kept in the observation.
func (c *corePass) read(ctx context.Context, want corePlan) coreObservation {
	obs, err := c.observe(ctx, want)
	obs.readErr = err
	return obs
}

// inventory is adoption's read: the core's start and what it holds, of no slot.
func (c *corePass) inventory(ctx context.Context) (coreObservation, error) {
	return c.observe(ctx, corePlan{})
}

// observe reads the unit and, when it is active, the API. want only says which
// balancers to read back; nothing from it enters the observation.
func (c *corePass) observe(ctx context.Context, want corePlan) (coreObservation, error) {
	return c.observeCore(ctx, want, true)
}

// observeCore is observe. adopt lets a running core read as listening elsewhere; a start this pass made
// listens where this daemon dials, so its read is only the API's answer.
func (c *corePass) observeCore(ctx context.Context, want corePlan, adopt bool) (coreObservation, error) {
	obs, err := c.unit(ctx)
	if err != nil {
		return obs, err
	}
	if !obs.Running {
		c.hear(goodRead{obs: obs})
		return obs, nil
	}
	// A core an older unit started, or one that never bound the API's socket, listens where this daemon
	// never dials. It reads as holding nothing, which closes every gate it serves, and reconcile restarts
	// it.
	if adopt && obs.staleEnv && !c.x.startedHere {
		obs.elsewhere = true
		c.hear(goodRead{obs: obs})
		return obs, nil
	}
	obs.inbounds, err = c.listInbounds(ctx)
	if adopt && c.x.unreached(startedCore{obs.Epoch, obs.PID}, err) {
		obs.elsewhere = true
		c.hear(goodRead{obs: obs})
		return obs, nil
	}
	if err != nil {
		return obs, fmt.Errorf("core API: %w", err)
	}
	if obs.outbounds, err = c.x.api.listOutbounds(ctx); err != nil {
		return obs, fmt.Errorf("core API: %w", err)
	}
	c.hear(outboundList(obs.outbounds))
	if obs.rules, err = c.x.api.listRules(ctx); err != nil {
		return obs, fmt.Errorf("core API: %w", err)
	}
	c.hear(ruleList(obs.rules))
	if slices.Contains(obs.inbounds, probeTag) {
		if obs.users, err = c.x.api.inboundUsers(ctx, probeTag); err != nil {
			return obs, fmt.Errorf("core API: %w", err)
		}
	}
	obs.Capabilities = Capabilities{Protocols: renderedProtocols, HotOutbounds: true, HotInbounds: true,
		ProbeUserRouting: slices.Contains(obs.inbounds, probeTag)}

	outbounds := setOf(obs.outbounds)
	others := want.others(obs.rules)
	for _, s := range want.Slots {
		if err := c.slot(ctx, s, &obs, outbounds, others); err != nil {
			return obs, fmt.Errorf("core API: %w", err)
		}
	}
	users, rules := setOf(obs.users), setOf(obs.rules)
	for _, ref := range want.Probes {
		e, tag := probeEmail(ref), outboundTag(ref)
		if users[e] && rules[routeRule{RuleTag: e, Outbound: tag}] && outbounds[tag] {
			obs.Probes = append(obs.Probes, ref)
		}
	}
	c.hear(goodRead{obs: obs})
	return obs, nil
}

// others is the core's rules that are no planned slot's and no probe's.
type others struct {
	foreign bool // Another writer's, which can match anything.
	stale   bool // Of a slot the plan doesn't serve, which match only its inbounds.
}

func (p corePlan) others(rules []routeRule) others {
	var o others
	dnsRules := dnsRouteRules(p)
	planned := map[domain.SlotID]bool{}
	for _, s := range p.Slots {
		planned[s.ID] = true
	}
	for _, r := range slotRules(rules) {
		if slices.Contains(dnsRules, r) || p.DNS.Enabled && r.RuleTag == dnsTag(p.DNS) && strings.HasPrefix(r.Outbound, dnsOutPrefix) {
			continue
		}
		id, ours := ruleSlot(r.RuleTag)
		o.foreign = o.foreign || !ours
		o.stale = o.stale || ours && !planned[id]
	}
	return o
}

// slot reads s's routes into obs and checks them. A slot is applied when every call about it answered
// and none rules it out. Only its own rules count, with any of another writer's: a sibling whose rules
// differ owes a rewrite of its own, after which every slot is read again. A slot applied on lists older
// than planned, or beside stale rules, serves on and owes a rewrite. What a slot's TCP listens as before
// a cutover says where its connections go meanwhile, and applies nothing.
func (c *corePass) slot(ctx context.Context, s coreSlot, obs *coreObservation, outbounds map[string]bool, others others) error {
	lists, held := s.held(ownRules(s.ID, obs.rules), c.verified[s.ID])
	held = held && !others.foreign
	as, listens := obs.listens(s.ID, s.sniffs())
	if !listens {
		obs.checks[s.ID] = checkUnmade
		return nil
	}
	routes, live, err := c.routed(ctx, s.ID, as, outbounds)
	if err != nil {
		return err
	}
	obs.Serving[domain.RouteKey{Slot: s.ID}] = live
	shown, whole := s.shown(lists), held && len(routes) == len(slotNetworks)*len(routeSamples)
	answers := append([]answer{inboundList(obs.inbounds), outboundList(obs.outbounds), ruleList(obs.rules)}, routes...)
	var overrides []string // The default's first.
	for _, r := range s.routes() {
		info, err := c.balancer(ctx, r.key)
		if isNotFound(err) {
			whole = false
			continue
		}
		if err != nil {
			return err
		}
		obs.Capabilities.OverrideReadback = true
		answers = append(answers, balancerAnswer{route: r.key, override: info.Override, found: true})
		overrides = append(overrides, info.Override)
		if r.key.Rule != "" {
			obs.Serving[r.key] = []string{}
			if outbounds[info.Override] {
				obs.Serving[r.key] = []string{info.Override}
			}
		}
	}
	current := !others.stale && slices.EqualFunc(lists, s.lists(), shownList.equal)
	switch {
	case !whole:
		obs.checks[s.ID] = checkFailed
	case !slices.ContainsFunc(answers, func(a answer) bool { return a.rulesOut(s.ID, shown) }):
		obs.Applied[s.ID] = shown
		obs.checks[s.ID] = checkFailed
		if current {
			obs.checks[s.ID] = checkPassed
		}
	case as != s.sniffs() && current:
		obs.checks[s.ID] = checkUnmade // The cutover waits for no rewrite.
	case current && slices.Equal(live, overrides[:1]) && s.moves(overrides):
		obs.checks[s.ID] = checkOverrideOnly
	default:
		obs.checks[s.ID] = checkFailed
	}
	return nil
}

// moves says one of the overrides the slot's routes read back with isn't the route's own.
func (s coreSlot) moves(overrides []string) bool {
	return !slices.EqualFunc(s.routes(), overrides, func(r coreRoute, override string) bool { return servedTag(r.selection) == override })
}

// balancer reads a route's balancer and hears it, NotFound included.
func (c *corePass) balancer(ctx context.Context, route domain.RouteKey) (balancerInfo, error) {
	info, err := c.x.api.balancer(ctx, balancerTag(route))
	switch {
	case err == nil:
		c.hear(balancerAnswer{route: route, override: info.Override, found: true})
	case isNotFound(err):
		c.hear(balancerAnswer{route: route})
	}
	return info, err
}

// routeSamples are the destination ports routed asks the router about: HTTPS
// and one from the dynamic range.
var routeSamples = []uint32{443, 49152}

// routed asks the router where the default route's next TCP and UDP connections to each
// sample port go, and returns every answer it got. They go in by the TCP inbound that sniffs or by the
// one that doesn't, and to no destination, so no rule's list matches. live is nothing unless every
// answer is a live outbound: an override naming a missing tag, or no matching
// rule, sends traffic to the default outbound, block. It is a check, not a proof.
// ListRule shows no matchers, and a rule can match only the destinations nobody
// asked about, so readback never proves the core routes as planned. That is why
// reconcile rewrites routing from the plan before a gate opens.
func (c *corePass) routed(ctx context.Context, slot domain.SlotID, sniffs bool, outbounds map[string]bool) (routes []answer, live []string, err error) {
	inbounds := listeners(slot, sniffs)
	for i, network := range slotNetworks {
		for _, port := range routeSamples {
			tag, ok, err := c.x.api.routeOf(ctx, inbounds[i], network.code, port)
			if err != nil {
				return routes, nil, err
			}
			route := routeAnswer{route: domain.RouteKey{Slot: slot}, tag: tag, matched: ok}
			c.hear(route)
			routes = append(routes, route)
			if !ok || !outbounds[tag] {
				return routes, nil, nil
			}
			if !slices.Contains(live, tag) {
				live = append(live, tag)
			}
		}
	}
	return routes, live, nil
}

// reconcile makes the running core match want and reports what it verified. It
// is the only entry point that changes the core, and it is level-triggered:
// called again with the same plan it changes nothing unless rewrite. Routing is
// rewritten from the plan when rewrite says so, even where readback agrees with
// the plan, and when a core with no serving slot reads back other rules.
// Hot order follows the design: add outbounds, inbounds, and users; drop what
// went down; replace routing; override and read back; cut over the TCP listeners
// that must sniff or stop; then retire what nothing references. One step
// failing stops only what depends on it, so an override lands whether or not the
// routing rewrite did. It always returns the core as last read, its read failure
// inside, so its caller judges the gates from what did land.
func (c *corePass) reconcile(ctx context.Context, want corePlan, obs coreObservation, rewrite bool) (coreObservation, []string, error) {
	var steps []string
	if want.empty() {
		if obs.state.stopped() {
			c.x.pruneGeo(want)
			return obs, nil, nil
		}
		if err := c.systemctl(ctx, "stop"); err != nil {
			return obs, nil, err
		}
		c.x.pruneGeo(want)
		return c.read(ctx, want), []string{"core stop"}, nil
	}
	if err := c.x.syncGeo(want); err != nil {
		return obs, steps, err
	}
	// The optional LAN listener is installed hot, so a port conflict never keeps the core from starting.
	startup := want
	startup.Mixed = mixedPlan{}
	config, err := c.x.config(startup)
	if err != nil {
		return obs, nil, err
	}
	if (!obs.Running || obs.elsewhere || obs.dnsChanged(want.DNS)) && want.DNS.Enabled {
		if !slices.ContainsFunc(obs.inbounds, isDNSInbound) && !obs.elsewhere {
			if err := checkDNSPort(); err != nil {
				return obs, nil, err
			}
		}
		env := []string{assetEnv(c.x.geoDir)}
		if _, err := c.x.runEnv(ctx, env, config.config, c.x.binary, "run", "-test", "-config", "stdin:", "-format", "json"); err != nil {
			return obs, nil, fmt.Errorf("test Xray DNS configuration: %w", err)
		}
	}
	if !obs.Running {
		if obs.state.changing() {
			return obs, nil, fmt.Errorf("core unit is %s", obs.state)
		}
		if err := errors.Join(writeAtomic(c.x.configPath, config.config), prepareSockets(c.x.sockets)); err != nil {
			return obs, nil, err
		}
		if err := c.systemctl(ctx, "start"); err != nil {
			return obs, nil, err
		}
		c.x.startedHere = true
		steps = append(steps, coreStartStep)
		if obs, err = c.awaitAPI(ctx, want); err != nil {
			return obs, steps, err
		}
		rewrite = false // The core just read its routing from the plan.
	} else if obs.elsewhere || obs.dnsChanged(want.DNS) {
		// The core listens where this daemon never dials: an older unit started it, without the asset
		// environment a rule's assets need, or a config an older daemon wrote. One restart puts it on
		// the unit systemd holds now and on this config.
		if err := errors.Join(writeAtomic(c.x.configPath, config.config), prepareSockets(c.x.sockets)); err != nil {
			return obs, nil, err
		}
		if err := c.systemctl(ctx, "restart"); err != nil {
			return obs, nil, err
		}
		c.x.startedHere = true
		steps = append(steps, coreRestartStep)
		if obs, err = c.awaitAPI(ctx, want); err != nil {
			return obs, steps, err
		}
		rewrite = false
	}

	rewrite = rewrite || !obs.hasDNSRules(want)
	did, applyErr := c.hotApply(ctx, want, obs, rewrite)
	steps = append(steps, did...)
	if len(did) > 0 || applyErr != nil {
		obs = c.read(ctx, want)
	}
	if applyErr != nil || obs.readErr != nil {
		return obs, steps, applyErr
	}
	if !config.in(c.x.configPath) {
		if err := writeAtomic(c.x.configPath, config.config); err != nil {
			return obs, steps, err
		}
	}
	c.x.pruneGeo(want)
	return obs, steps, nil
}

// awaitAPI waits for a core this pass just started to answer at the API's socket, and fails once
// apiTimeout passes without an answer.
func (c *corePass) awaitAPI(ctx context.Context, want corePlan) (coreObservation, error) {
	deadline := time.Now().Add(apiTimeout)
	for {
		obs, err := c.observeCore(ctx, want, false)
		if err == nil && obs.Running {
			return obs, nil
		}
		if time.Now().After(deadline) {
			return obs, fmt.Errorf("core API did not come up: %v", err)
		}
		select {
		case <-ctx.Done():
			return obs, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (c *corePass) hotApply(ctx context.Context, want corePlan, obs coreObservation, rewrite bool) ([]string, error) {
	var steps []string
	var errs []error
	installed := want.installed()

	var missing []domain.ServerRef
	held := setOf(obs.outbounds)
	if want.DNS.Enabled {
		tag := dnsOutboundTag(want)
		if !held[tag] {
			if err := c.addConfig(ctx, noSlot, "ado", obj{"outbounds": []obj{dnsOutbound(want)}}); err != nil {
				return nil, fmt.Errorf("load DNS policy: %w", err)
			}
			steps = append(steps, "core add outbound "+tag)
		}
	}
	for _, ref := range want.Remark {
		server, ok := want.Servers[ref]
		if !ok || !held[outboundTag(ref)] {
			continue
		}
		root, hops := server.Closure()
		removed := true
		for _, h := range hops {
			if tag := hopTag(ref, root, h.ID); held[tag] {
				if err := c.removeOutbound(ctx, tag); err != nil {
					errs, removed = append(errs, err), false
					continue
				}
				held[tag] = false
				steps = append(steps, "core remove outbound "+tag)
			}
		}
		if removed {
			c.remarked = append(c.remarked, ref)
		}
	}
	for _, ref := range installed {
		if !held[outboundTag(ref)] {
			missing = append(missing, ref)
		}
	}
	if len(missing) > 0 {
		outbounds, err := renderOutbounds(want, missing)
		if err == nil {
			err = c.addConfig(ctx, noSlot, "ado", obj{"outbounds": outbounds})
		}
		if err != nil {
			errs = append(errs, err)
		} else {
			for _, ref := range missing {
				steps = append(steps, "core add outbound "+outboundTag(ref))
			}
		}
	}

	var inbounds []obj
	listed, leaving := setOf(obs.inbounds), map[string]bool{}
	for _, s := range want.Slots {
		if other := tcpListener(s.ID, !s.sniffs()); listed[other] {
			leaving[tcpListener(s.ID, s.sniffs())], leaving[other] = true, true // cutOver's.
		}
	}
	for _, in := range renderInbounds(want, c.x.sockets) {
		if tag := in["tag"].(string); !listed[tag] && !leaving[tag] {
			inbounds = append(inbounds, in)
		}
	}
	did, err := c.addInbounds(ctx, inbounds)
	steps = append(steps, did...)
	if err != nil {
		errs = append(errs, err)
	}
	if slices.Contains(did, "core add inbound "+probeTag) {
		users, err := c.x.api.inboundUsers(ctx, probeTag)
		if err != nil {
			errs = append(errs, err)
		} else {
			obs.users = users
		}
	}
	users := setOf(obs.users)
	for _, ref := range want.probeUsers() {
		if e := probeEmail(ref); !users[e] {
			if err := c.addUser(ctx, e, uuidString(probeUser(ref))); err != nil {
				errs = append(errs, err)
				continue
			}
			steps = append(steps, "core add probe user "+e)
		}
	}

	every := func(domain.Selection) bool { return true }
	rewriting := rewrite || len(want.Slots) == 0 && !slices.Equal(slotRules(obs.rules), slotRules(want.rules()))
	rewritten := true
	if rewriting {
		// A rewrite can take as long as its call may. What went down is dropped before it, and not after.
		for _, s := range want.Slots {
			if _, ok := obs.Applied[s.ID]; ok {
				continue
			}
			did, _ := c.point(ctx, s, domain.Selection.IsDownBlocked, nil) // Tried again below, once every balancer is there.
			steps = append(steps, did...)
		}
		if err := c.addConfig(ctx, everySlot, "adrules", obj{"routing": renderRouting(want)}); err != nil {
			errs, rewritten = append(errs, err), false
		} else {
			steps = append(steps, routingStep)
		}
	} else {
		did, err := c.hotRules(ctx, want, obs)
		steps = append(steps, did...)
		if err != nil {
			errs, rewritten = append(errs, err), false
		}
	}

	for _, s := range want.Slots {
		// A rewrite that failed may have landed, so it resets every override as one that answered does.
		if _, ok := obs.Applied[s.ID]; ok && len(steps) == 0 && !rewriting {
			continue
		}
		// Unless this pass's rewrite landed, the core may still feed a rule's balancer an older list,
		// which must not leave by an exit planned for a newer one.
		var lagging map[domain.RuleID]bool
		if !rewriting || !rewritten {
			lagging = s.lagging(ownRules(s.ID, obs.rules), c.verified[s.ID])
		}
		did, err := c.point(ctx, s, every, lagging)
		steps = append(steps, did...)
		errs = append(errs, err)
	}
	if !rewritten {
		// Routing the core still holds can reference what this plan left behind.
		return steps, errors.Join(errs...)
	}

	keepUsers := map[string]bool{}
	for _, ref := range want.probeUsers() {
		keepUsers[probeEmail(ref)] = true
	}
	for _, e := range obs.users {
		if !keepUsers[e] {
			if err := c.removeUser(ctx, e); err != nil {
				errs = append(errs, err)
				continue
			}
			steps = append(steps, "core remove probe user "+e)
		}
	}
	did, err = c.cutOver(ctx, want, obs, rewriting)
	steps = append(steps, did...)
	errs = append(errs, err)
	// Whatever else the core holds is no plan's: a hostile write, or a leftover of another version. It
	// goes whatever its tag.
	keepIn := map[string]bool{apiTag: true, probeTag: true}
	if want.DNS.Enabled {
		keepIn[dnsTag(want.DNS)] = true
	}
	if want.Mixed.listen.IsValid() {
		keepIn[want.Mixed.tag()] = true
	}
	for _, s := range want.Slots {
		for _, t := range listeners(s.ID, s.sniffs()) {
			keepIn[t] = true
		}
	}
	for _, t := range obs.inbounds {
		if !keepIn[t] && !leaving[t] {
			if err := c.removeInbound(ctx, t); err != nil {
				errs = append(errs, err)
				continue
			}
			steps = append(steps, "core remove inbound "+t)
		}
	}
	keepOut := map[string]bool{apiTag: true, blockTag: true, directTag: true}
	if want.DNS.Enabled {
		keepOut[dnsOutboundTag(want)] = true
	}
	outbounds, err := renderOutbounds(want, installed)
	if err != nil {
		return steps, errors.Join(append(errs, err)...)
	}
	for _, o := range outbounds {
		keepOut[o["tag"].(string)] = true
	}
	for ref, server := range want.Waiting {
		root, hops := server.Closure()
		for _, h := range hops {
			keepOut[hopTag(ref, root, h.ID)] = true
		}
	}
	for _, t := range obs.outbounds {
		if !keepOut[t] {
			if err := c.removeOutbound(ctx, t); err != nil {
				errs = append(errs, err)
				continue
			}
			steps = append(steps, "core remove outbound "+t)
		}
	}
	return steps, errors.Join(errs...)
}

// point overrides each of s's routes that only says to what it serves, where its balancer names
// anything else. A lagging rule goes to block instead: its list may not be the one its exit is for.
func (c *corePass) point(ctx context.Context, s coreSlot, only func(domain.Selection) bool, lagging map[domain.RuleID]bool) ([]string, error) {
	var steps []string
	var errs []error
	for _, r := range s.routes() {
		if !only(r.selection) {
			continue
		}
		target := servedTag(r.selection)
		if lagging[r.key.Rule] {
			target = blockTag
		}
		info, err := c.balancer(ctx, r.key)
		if err == nil && info.Override != target {
			if err = c.override(ctx, r.key, target); err == nil {
				steps = append(steps, "core override "+balancerTag(r.key)+" -> "+target)
			}
		}
		errs = append(errs, err)
	}
	return steps, errors.Join(errs...)
}

// cutOver replaces the TCP inbound of each slot that must begin to sniff or stop. The slot's rules come
// first, and the old inbound goes before the new one comes: the two share the port, and a connection the
// old one took would be matched by its address alone. landed says this pass's rewrite put every slot's
// rules in place. Otherwise a slot waits until they read back as planned.
func (c *corePass) cutOver(ctx context.Context, want corePlan, obs coreObservation, landed bool) ([]string, error) {
	var steps []string
	var errs []error
	for _, s := range want.Slots {
		old := tcpListener(s.ID, !s.sniffs())
		if !slices.Contains(obs.inbounds, old) {
			continue
		}
		if _, held := s.held(ownRules(s.ID, obs.rules), slotShown{}); !landed && !held {
			continue
		}
		if err := c.removeInbound(ctx, old); err != nil {
			errs = append(errs, err)
			continue
		}
		steps = append(steps, "core remove inbound "+old)
		did, err := c.addInbounds(ctx, []obj{slotInbound(s, "tcp")})
		steps = append(steps, did...)
		errs = append(errs, err)
	}
	return steps, errors.Join(errs...)
}

// hotRules adds independently managed rules want has and the core lacks, and removes the ones it holds that want
// doesn't, each by its tag, so nothing else in the routing moves. Every other rule but a planned slot's,
// which a rewrite owns, goes too: it is no plan's. One with no tag can't be named, and the rewrite its
// slots then owe drops it. A plan's changes go in one call each way. A stale rule goes first, since one
// of the same tag may be what replaces it.
func (c *corePass) hotRules(ctx context.Context, want corePlan, obs coreObservation) ([]string, error) {
	var steps, stale []string
	var missing []obj
	wanted, held, leaving := setOf(want.rules()), setOf(obs.rules), map[string]bool{}
	planned := map[domain.SlotID]bool{}
	for _, s := range want.Slots {
		planned[s.ID] = true
	}
	for _, r := range obs.rules {
		id, slots := ruleSlot(r.RuleTag)
		if r.RuleTag == "" || wanted[r] || slots && planned[id] || leaving[r.RuleTag] {
			continue
		}
		stale = append(stale, r.RuleTag)
		leaving[r.RuleTag] = true
	}
	for _, r := range renderHotRules(want) {
		tag, outbound := r["ruleTag"].(string), r["outboundTag"].(string)
		if leaving[tag] || !held[routeRule{RuleTag: tag, Outbound: outbound}] {
			missing = append(missing, r)
		}
	}
	if len(stale) > 0 {
		// A tag is another writer's choice, so `--` keeps one that begins with a dash from reading as a flag.
		args := append([]string{"api", "rmrules", c.x.apiServer(), "--"}, stale...)
		if _, err := c.x.run(ctx, nil, c.x.binary, args...); err != nil {
			return steps, err
		}
		for _, tag := range stale {
			if isProbeRule(tag) {
				steps = append(steps, "core remove probe rule "+tag)
			} else {
				steps = append(steps, "core remove rule "+tag)
			}
		}
	}
	if len(missing) > 0 {
		if err := c.addConfig(ctx, noSlot, "adrules", obj{"routing": obj{"rules": missing}}, "-append"); err != nil {
			return steps, err
		}
		for _, r := range missing {
			tag := r["ruleTag"].(string)
			if isProbeRule(tag) {
				steps = append(steps, "core add probe rule "+tag)
			} else {
				steps = append(steps, "core add rule "+tag)
			}
		}
	}
	return steps, nil
}

// relisten replaces a slot's UDP inbound, the one way to move its UDP. The core holds one session per
// client address, and a destroyed reply socket only gets it another (PacketWriter), but a closed
// worker's sessions get no more datagrams, so the next one starts a session on the current override.
// The TCP inbound stays, so a connection opened meanwhile meets its listener. Datagrams that arrive
// in the UDP gap, a few ms (lab step swapgap), are dropped. before is the start its caller read just
// before, nil when that read failed. The write is heard once, before the removal, so the add follows
// the removal straight away.
func (c *corePass) relisten(ctx context.Context, s coreSlot, before *domain.CoreEpoch) error {
	c.hear(slotScope(s.ID))
	if err := c.send(ctx, noSlot, handlerService+"RemoveInbound", pbString(nil, 1, inboundTag(s.ID, "udp"))); err != nil {
		return err
	}
	_, err := c.addInbound(ctx, slotInbound(s, "udp"), noSlot, before, true)
	return err
}

// added is what one add of an inbound answered.
type added uint8

const (
	addDone    added = iota // The call answered success.
	addPresent              // "existing tag found": the core held the tag, and this add changed nothing.
	addUnbound              // Any other failure: the tag may be listed with nothing bound.
)

// addInbounds adds each of inbounds the core doesn't list just before, each by its own call, since
// `xray api adi` stops at the first that fails, and a port held under one slot would then keep every
// inbound after it out. A slot whose add fails gets no other add this pass. When a read before an add
// fails, the add is made anyway, and its cleanup has nothing from that read.
func (c *corePass) addInbounds(ctx context.Context, inbounds []obj) ([]string, error) {
	var steps []string
	failed := map[domain.SlotID]bool{}
	var errs []error
	for _, in := range inbounds {
		tag := in["tag"].(string)
		id, slot := inboundSlot(tag)
		if slot && failed[id] {
			continue
		}
		before, startErr := c.start(ctx)
		listed, listErr := c.listInbounds(ctx)
		if listErr == nil && slices.Contains(listed, tag) {
			continue
		}
		scope := noSlot
		if slot {
			scope = slotScope(id)
		}
		got, err := c.addInbound(ctx, in, scope, known(before, startErr), listErr == nil)
		switch got {
		case addDone:
			steps = append(steps, "core add inbound "+tag)
		case addPresent:
			// The core changed since the list read before, so a read judges the slot.
			steps = append(steps, "core inbound "+tag+" already listed")
		case addUnbound:
			if slot {
				failed[id] = true
			}
		}
		errs = append(errs, err)
	}
	return steps, errors.Join(errs...)
}

// known is a start read's answer, nil when it failed.
func known(epoch domain.CoreEpoch, err error) *domain.CoreEpoch {
	if err != nil {
		return nil
	}
	return &epoch
}

// addInbound adds one inbound, with scope the slots its write is heard on. before is the start read
// just before it, nil when unread, and absent says the list just before lacked its tag. Xray lists an
// inbound's tag before it binds and keeps it when the bind fails, so a slot would read as listening
// with nothing on its port. A failed add is heard as it returns. Its cleanup reads the list and then
// the start again, each tried once more alone if it fails, and the start it reads scopes the failure.
// The tag is removed only when the list before lacked it, the list after holds it and the start is
// the same on both sides, since only this Worker writes inbounds: a core started between them holds
// its config's inbounds, bound, and keeps them.
func (c *corePass) addInbound(ctx context.Context, inbound obj, scope wrote, before *domain.CoreEpoch, absent bool) (added, error) {
	err := c.addConfig(ctx, scope, "adi", obj{"inbounds": []obj{inbound}})
	tag := inbound["tag"].(string)
	switch {
	case err == nil:
		return addDone, nil
	case strings.Contains(err.Error(), "existing tag found"):
		return addPresent, nil
	}
	id, slot := inboundSlot(tag)
	if slot {
		c.hear(addFailed{slot: id})
	}
	listed, listErr := twice(func() ([]string, error) { return c.listInbounds(ctx) })
	now, nowErr := twice(func() (domain.CoreEpoch, error) { return c.start(ctx) })
	if slot && nowErr == nil {
		c.hear(addScoped{slot: id, on: now})
	}
	switch {
	case nowErr != nil:
		return addUnbound, errors.Join(err, nowErr)
	case before == nil:
		return addUnbound, errors.Join(err, fmt.Errorf("the core's start before the add of %s went unread, so nothing is removed", tag))
	case now != *before || now == "":
		return addUnbound, errors.Join(err, fmt.Errorf("the core's start changed during the add of %s: %q, then %q", tag, *before, now))
	case listErr != nil:
		return addUnbound, errors.Join(err, fmt.Errorf("core API: %w", listErr))
	case !absent || !slices.Contains(listed, tag):
		return addUnbound, err
	}
	if rmErr := c.removeInbound(ctx, tag); rmErr != nil {
		return addUnbound, errors.Join(err, fmt.Errorf("remove %s, which the failed add left listed: %w", tag, rmErr))
	}
	return addUnbound, err
}

// twice runs read, and once more if it fails.
func twice[T any](read func() (T, error)) (T, error) {
	v, err := read()
	if err != nil {
		v, err = read()
	}
	return v, err
}

// systemctl starts or stops the core unit, which changes every slot.
func (c *corePass) systemctl(ctx context.Context, verb string) error {
	c.hear(everySlot)
	_, err := c.x.run(ctx, nil, "systemctl", verb, CoreUnitName)
	return err
}

// rulesTimeout is what `xray api adrules` gives its call, in whole seconds: its own 3 s is too short for
// a routing with large lists, and commandTimeout ends the process.
const rulesTimeout = "-timeout=8"

// addConfig runs the pinned binary's `xray api` for the calls that need Xray's
// JSON-to-protobuf conversion. These run only when the plan changes.
func (c *corePass) addConfig(ctx context.Context, scope wrote, command string, payload obj, flags ...string) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	c.hearWrite(scope)
	args := slices.Concat([]string{"api", command}, flags, []string{c.x.apiServer()})
	var env []string
	if command == "adrules" {
		args = append(args, rulesTimeout)
	}
	if (command == "adrules" || command == "ado") && c.x.geoDir != "" {
		env = []string{assetEnv(c.x.geoDir)}
	}
	args = append(args, "stdin:")
	_, err = c.x.runEnv(ctx, env, body, c.x.binary, args...)
	return err
}

// override points a route's balancer at target.
func (c *corePass) override(ctx context.Context, route domain.RouteKey, target string) error {
	return c.send(ctx, slotScope(route.Slot), routingService+"OverrideBalancerTarget", pbString(pbString(nil, 1, balancerTag(route)), 2, target))
}

func (c *corePass) removeInbound(ctx context.Context, tag string) error {
	scope := noSlot
	if id, slot := inboundSlot(tag); slot {
		scope = slotScope(id)
	}
	return c.send(ctx, scope, handlerService+"RemoveInbound", pbString(nil, 1, tag))
}

func (c *corePass) removeOutbound(ctx context.Context, tag string) error {
	return c.send(ctx, noSlot, handlerService+"RemoveOutbound", pbString(nil, 1, tag))
}

// addUser adds a probe user with no flow to the probe inbound through AlterInbound.
func (c *corePass) addUser(ctx context.Context, email, id string) error {
	account := typedMessage("xray.proxy.vless.Account", pbString(nil, 1, id))
	user := pbBytes(pbString(nil, 2, email), 3, account)
	operation := typedMessage("xray.app.proxyman.command.AddUserOperation", pbBytes(nil, 1, user))
	return c.send(ctx, noSlot, handlerService+"AlterInbound", pbBytes(pbString(nil, 1, probeTag), 2, operation))
}

func (c *corePass) removeUser(ctx context.Context, email string) error {
	operation := typedMessage("xray.app.proxyman.command.RemoveUserOperation", pbString(nil, 1, email))
	return c.send(ctx, noSlot, handlerService+"AlterInbound", pbBytes(pbString(nil, 1, probeTag), 2, operation))
}

// send makes one gRPC write, heard with its scope before it is sent.
func (c *corePass) send(ctx context.Context, scope wrote, method string, request []byte) error {
	c.hearWrite(scope)
	_, err := c.x.api.call(ctx, method, request)
	return err
}

// hearWrite hears a write that can change a slot. A write that changes none is not an event.
func (c *corePass) hearWrite(scope wrote) {
	if scope.every || len(scope.slots) > 0 {
		c.hear(scope)
	}
}
