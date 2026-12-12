package runtime

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"sidegate/internal/domain"
)

// Capabilities are certified against the running core's API, never assumed from
// its version string. A missing capability rejects the intent that needs it.
type Capabilities struct {
	Protocols        []domain.Protocol
	HotOutbounds     bool
	HotInbounds      bool
	ProbeUserRouting bool
	OverrideReadback bool
}

// coreSlot is a slot the core serves, each route of it on what the route resolves to: Selection is the
// default's.
type coreSlot struct {
	ID        domain.SlotID
	Port      uint16
	Mark      uint32
	Selection domain.Selection
	Rules     []coreRule
	FakeIP    bool
}

// coreRule is one of a slot's rules, as RuleTarget has it.
type coreRule struct {
	ID           domain.RuleID
	Digest       string
	Domains, IPs []string
	Selection    domain.Selection
}

// coreRoute is one route of a coreSlot and the Selection it resolves to.
type coreRoute struct {
	key       domain.RouteKey
	selection domain.Selection
}

// routes is the slot's default and then its rules in order.
func (s coreSlot) routes() []coreRoute {
	routes := []coreRoute{{domain.RouteKey{Slot: s.ID}, s.Selection}}
	for _, r := range s.Rules {
		routes = append(routes, coreRoute{domain.RouteKey{Slot: s.ID, Rule: r.ID}, r.Selection})
	}
	return routes
}

// sniffs says the slot's TCP inbound reads a connection's hostname, which only a rule's domains can
// match. It can hold a connection whose server speaks first, so a slot with no rule holding a domain,
// only addresses or none, doesn't.
func (s coreSlot) sniffs() bool {
	return slices.ContainsFunc(s.Rules, func(r coreRule) bool { return len(r.Domains) > 0 })
}

// shown is the slot as planned, with the lists its rules hold.
func (s coreSlot) shown(lists []shownList) slotShown {
	shown := slotShown{routes: map[domain.RuleID]domain.Selection{}, lists: lists, sniffs: s.sniffs()}
	for _, r := range s.routes() {
		shown.routes[r.key.Rule] = r.selection
	}
	return shown
}

// lists is what the slot's rules hold once renderRouting is applied.
func (s coreSlot) lists() []shownList {
	var lists []shownList
	for _, r := range s.Rules {
		var tags []string
		if len(r.Domains) > 0 {
			tags = append(tags, ruleTag(s.ID, r, "d"))
		}
		if len(r.IPs) > 0 {
			tags = append(tags, ruleTag(s.ID, r, "i"))
		}
		lists = append(lists, shownList{rule: r.ID, digest: r.Digest, tags: tags})
	}
	return lists
}

// held reads which lists own, the slot's rules in the core, hold: each rule's planned one, or the one
// verified shows it on the exit planned. It is false for any other rule, order or count.
func (s coreSlot) held(own []routeRule, verified slotShown) ([]shownList, bool) {
	var lists []shownList
	for i, l := range s.lists() {
		if !leads(own, l.tags) {
			was, ok := s.verifiedOn(i, verified)
			if !ok || !leads(own, was.tags) {
				return nil, false
			}
			l = was
		}
		lists, own = append(lists, l), own[len(l.tags):]
	}
	return lists, slices.Equal(own, unclaimed.rules(s.ID))
}

// verifiedOn is the list verified, the slot as it last read back, shows s's rule i holding, if it showed
// that list on the exit s plans for the rule. A list verified on another exit isn't one the planned exit
// was ever given.
func (s coreSlot) verifiedOn(i int, verified slotShown) (shownList, bool) {
	rule := s.Rules[i].ID
	on, served := verified.routes[rule]
	was := slices.IndexFunc(verified.lists, func(v shownList) bool { return v.rule == rule })
	if !served || was < 0 || servedTag(on) != servedTag(s.Rules[i].Selection) {
		return shownList{}, false
	}
	return verified.lists[was], true
}

// lagging is the rules of s whose balancers own, the slot's rules in the core, feed from neither their
// planned lists nor, on the exit planned, the ones verified, the slot as it last read back, shows them
// on. A list that changed alone serves on, as verified, until its rewrite lands; any other list, or
// none, could leave by an exit it was never given.
func (s coreSlot) lagging(own []routeRule, verified slotShown) map[domain.RuleID]bool {
	fed := map[domain.RuleID][]string{}
	for _, r := range own {
		if rest, ok := strings.CutPrefix(r.RuleTag, "r."+string(s.ID)+"."); ok && r.Outbound == "" {
			rule, _, _ := strings.Cut(rest, ".")
			fed[domain.RuleID(rule)] = append(fed[domain.RuleID(rule)], r.RuleTag)
		}
	}
	lagging := map[domain.RuleID]bool{}
	for i, l := range s.lists() {
		if slices.Equal(fed[l.rule], l.tags) {
			continue
		}
		if was, ok := s.verifiedOn(i, verified); !ok || !slices.Equal(fed[l.rule], was.tags) {
			lagging[l.rule] = true
		}
	}
	return lagging
}

// leads says rules begin with tags, each feeding a balancer.
func leads(rules []routeRule, tags []string) bool {
	return len(rules) >= len(tags) && slices.EqualFunc(rules[:len(tags)], tags, func(r routeRule, tag string) bool { return r == routeRule{RuleTag: tag} })
}

type corePlan struct {
	DNS      domain.DNSSettings
	DNSRoute DNSRoute
	Mixed    mixedPlan
	Servers  map[domain.ServerRef]domain.Server
	Slots    []coreSlot                         // Serving slots only.
	Probes   []domain.ServerRef                 // Installed and published in Topology.
	Draining []domain.ServerRef                 // Installed but withdrawn from Topology until the drain ends.
	Waiting  map[domain.ServerRef]domain.Server // No verdict yet: no route, but a live outbound stays.
	Marks    map[domain.ServerRef]uint32        // Each server's mark (marks.go), its class and its ID.
	// Remark is the servers whose outbounds the core holds with a mark this plan can't keep, which are
	// added again with theirs.
	Remark []domain.ServerRef
}

// mark is the mark ref dials with. One the plan gives none, as a config test's, dials as a feed's,
// which markGuard filters most.
func (p corePlan) mark(ref domain.ServerRef) uint32 {
	if mark, ok := p.Marks[ref]; ok {
		return mark
	}
	return serverMark(0, false)
}

func (p corePlan) empty() bool {
	return !p.DNS.Enabled && len(p.Slots) == 0 && len(p.Probes) == 0 && len(p.Draining) == 0 && len(p.Waiting) == 0
}

// coreObservation is read back from the unit and the API; nothing in it is
// copied from a plan.
type coreObservation struct {
	readErr      error // Why the read stopped short; then nothing below proves anything.
	Running      bool
	Epoch        domain.CoreEpoch
	PID          int
	Capabilities Capabilities
	Applied      map[domain.SlotID]slotShown  // Slots whose readback serves every route exactly as planned.
	Serving      map[domain.RouteKey][]string // Live outbounds the router picks now for a route's new TCP and UDP connections. A rule the core lacks has no entry.
	Probes       []domain.ServerRef           // Probe routes whose user, rule, and outbound all exist.
	Outdated     bool                         // The core isn't the pinned binary, or runs without the environment its unit gives it now.
	Versions     CoreVersions

	// staleEnv says a unit another release rendered started it, without the environment this one's
	// gives it, such as XRAY_LOCATION_ASSET, so it can't load the rule assets.
	staleEnv bool
	// elsewhere says it runs but listens where this daemon never dials, so only a restart reaches it.
	elsewhere bool

	state     unitState
	checks    map[domain.SlotID]check
	inbounds  []string
	outbounds []string
	rules     []routeRule
	users     []string
}

// CoreUnitName is the systemd unit CoreUnit renders.
const CoreUnitName = "sidegate-core.service"

// unitState is the core unit's systemd ActiveState. A core runs only while its unit is active with a
// main process.
type unitState string

const (
	unitActive       unitState = "active"
	unitActivating   unitState = "activating" // Systemd's wait before a crash restart reads as this too.
	unitDeactivating unitState = "deactivating"
	unitInactive     unitState = "inactive"
	unitFailed       unitState = "failed"
)

// stopped says no core runs and none is on its way: the unit is inactive, failed or not loaded.
func (s unitState) stopped() bool { return s == unitInactive || s == unitFailed || s == "" }

// changing says systemd is starting or stopping the core, so a start now would race it.
func (s unitState) changing() bool { return s == unitActivating || s == unitDeactivating }

const (
	apiTag    = "api"
	blockTag  = "block"
	directTag = "direct"
	probeTag  = "probe"
)

// apiTimeout is the wait a core gets to answer at the API's socket once started. Tests shorten it.
var apiTimeout = 10 * time.Second

// The API and the probe inbound listen on filesystem sockets in the run dir's core directory, which
// only root may enter, so no other user can reach them or take their place while the core is down: a
// loopback port is anyone's to bind then. Xray creates each with the mode its listen address names.
// Never an abstract socket, which has no permissions and anyone can bind first.
const (
	apiSocket   = "api.sock"
	probeSocket = "probe.sock"
)

// coreSockets is the directory under runDir that holds the core's sockets.
func coreSockets(runDir string) string { return filepath.Join(runDir, "core") }

// listenOn is Xray's listen address for a socket at path, which it creates mode 0600.
func listenOn(path string) string { return path + ",0600" }

// prepareSockets makes dir root's alone and takes away the sockets a core that died left in it, which
// would keep the next one from binding. It runs before every start the daemon makes; the core's stop hook
// takes them away too, before systemd restarts a core that died.
func prepareSockets(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !info.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s isn't a directory of ours alone", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return removeSockets(dir)
}

// removeSockets takes away each core socket in dir that no live core holds.
// Xray holds an advisory flock on <socket>.lock while its listener is alive;
// skipping any locked socket keeps CloseGates safe to run while a core is live,
// while still removing stale sockets left behind after a crash.
func removeSockets(dir string) error {
	var errs []error
	for _, name := range []string{apiSocket, probeSocket} {
		path := filepath.Join(dir, name)
		lock, err := os.Open(path + ".lock")
		switch {
		case err == nil:
			err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
			if errors.Is(err, syscall.EWOULDBLOCK) {
				lock.Close()
				continue
			}
			if err != nil {
				lock.Close()
				errs = append(errs, err)
				continue
			}
			if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				errs = append(errs, rmErr)
			}
			lock.Close()
		case errors.Is(err, os.ErrNotExist):
			if rmErr := os.Remove(path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				errs = append(errs, rmErr)
			}
		default:
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// xray drives the pinned Xray build running in its own systemd unit. The daemon
// is not its parent: a daemon restart or upgrade leaves it serving, and the next
// reconcile adopts it through its API. Every tag, user, and rule tag is derived
// from a ServerRef or SlotID, so readback alone says what is applied and adoption
// needs no bookkeeping that could be lost.
type xray struct {
	tools
	binary     string                             // DataDir/current/xray, the release's pinned core.
	configPath string                             // RunDir/xray.json, rewritten after every applied change.
	geoDir     string                             // RunDir/geo, content-addressed .dat rule assets for XRAY_LOCATION_ASSET.
	sockets    string                             // RunDir/core, the API's and the probe inbound's sockets.
	freeSpace  func(dir string) (diskSpace, bool) // The space free beside dir, and false where unknown. Nil is diskFree.
	proc       string                             // Where a running core's binary is found: /proc, so a core whose file is gone still answers.
	api        coreAPI
	judged     atomic.Pointer[verdicts]
	learned    func() // Wakes a pass once a version read lands.
	rendered   rendered

	// startedHere is set once this runtime started or restarted the core, so a unit systemd still holds
	// without the asset environment costs one restart, not one a pass.
	startedHere bool
	// missing is the start whose API socket a read last found nothing listening on, and since when.
	missing struct {
		core  startedCore
		since time.Time
	}

	mu       sync.Mutex
	dialed   startedCore       // The start the API's kept connections were made to.
	versions map[string]string // The one read of `xray version`, by pinned path or by core epoch; empty while it runs.
	reads    sync.WaitGroup    // The reads out, which hold the runtime lock, so Run waits for them before it lets go.
}

// CoreVersions names the release's pinned core and the core running, each as `xray version`
// prints it. Running is empty while no core runs or its version isn't read yet, and Release while
// the release's isn't.
type CoreVersions struct{ Release, Running string }

// verdicts is what one binary said about the servers it was asked about, immutable once
// published, so a pass reads it without waiting for a job that is still running.
type verdicts struct {
	binary string
	of     map[domain.ServerRef]verdict // A server it hasn't judged has no entry, so it reads as pending.
	err    error                        // Why the last job stopped short of judging everything.
}

// verdict is the pinned core's word on one server. The zero verdict is pending.
type verdict struct {
	state  verdictState
	reason string // Why it refused the server.
}

type verdictState uint8

const (
	verdictPending  verdictState = iota // Not judged: the server gets no route, but a live outbound stays.
	verdictAccepted                     // The pinned core loads it.
	verdictRefused                      // The pinned core won't load it, or the renderer can't express it.
)

func newXray(options Options) *xray {
	sockets := coreSockets(options.RunDir)
	return &xray{
		binary:     filepath.Join(options.DataDir, "current", "xray"),
		configPath: filepath.Join(options.RunDir, "xray.json"),
		geoDir:     filepath.Join(options.RunDir, "geo"),
		sockets:    sockets,
		proc:       "/proc",
		api:        newCoreAPI(filepath.Join(sockets, apiSocket)),
		learned:    func() {},
		versions:   map[string]string{},
	}
}

// apiServer is the API as `xray api --server` dials it.
func (x *xray) apiServer() string { return "--server=unix://" + filepath.Join(x.sockets, apiSocket) }

// unreached says core, running, holds nothing at the API's socket, as err from a dial there shows, and
// has held nothing there for apiTimeout, the wait the daemon gives a core it starts. Such a core was
// started from a config an older daemon wrote, by a restart that isn't this daemon's, so it listens where
// this one never dials. A start still within the wait is only unread.
func (x *xray) unreached(core startedCore, err error) bool {
	if !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ECONNREFUSED) {
		x.missing.core = startedCore{}
		return false
	}
	if x.missing.core != core {
		x.missing.core, x.missing.since = core, time.Now()
	}
	return time.Since(x.missing.since) >= apiTimeout
}

// startedCore is one start of the core: its unit's invocation and main process.
type startedCore struct {
	epoch domain.CoreEpoch
	pid   int
}

// heard records the start a unit read names, as every read of the unit's properties does. Another than the API's connections were made to drops
// them, so no call rides a connection to a listener the core now running doesn't hold.
func (x *xray) heard(now startedCore) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.dialed != now {
		x.dialed = now
		x.api.closeIdle()
	}
}

// version is what binary has said its version is, empty while unread. It is the only place a
// version is read, and it reads each key once: a binary never changes under its pinned path, and a
// running core never changes within its epoch. The first call for a key starts its read off the
// caller's path, so no caller waits on a binary and none reads a key a second time. A read that
// fails, since the binary is gone, timed out or said something else, leaves the key unread, so a
// later call starts it again. One that answers wakes a pass.
func (x *xray) version(ctx context.Context, key, binary string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	if said, ok := x.versions[key]; ok {
		return said
	}
	x.versions[key] = ""
	x.reads.Go(func() {
		said := x.readVersion(ctx, binary)
		x.mu.Lock()
		if said == "" {
			delete(x.versions, key)
		} else {
			x.versions[key] = said
		}
		x.mu.Unlock()
		if said != "" {
			x.learned()
		}
	})
	return ""
}

func (x *xray) readVersion(ctx context.Context, binary string) string {
	out, err := x.run(ctx, nil, binary, "version")
	if err != nil {
		return ""
	}
	l := lines(out)
	if len(l) == 0 {
		return ""
	}
	f := strings.Fields(l[0])
	if len(f) < 2 || f[0] != "Xray" {
		return ""
	}
	return f[1]
}

// Tags. Outbound roots are "o.", dependency hops "h.", so a balancer selector,
// which Xray matches by prefix, never selects a hop. The digest suffix has a
// fixed length, so no root tag is a prefix of another.

func refTag(ref domain.ServerRef) string {
	return string(ref.Lineage) + "." + hex.EncodeToString(ref.Digest[:8])
}
func outboundTag(ref domain.ServerRef) string { return "o." + refTag(ref) }
func probeEmail(ref domain.ServerRef) string  { return "p." + refTag(ref) }

// slotNetworks are a slot's inbounds, one per network on its one port, so a move can replace the UDP
// worker alone. code is the network as TestRoute takes it.
var slotNetworks = []struct {
	name string
	code uint64
}{{"tcp", networkTCP}, {"udp", networkUDP}}

func inboundTag(slot domain.SlotID, network string) string {
	return "s." + string(slot) + "." + network
}

// sniffed marks the tag of a TCP inbound that sniffs, so the tag alone says which one listens.
const sniffed = ".s"

// listeners is the tags of a slot's inbounds, in the order of slotNetworks.
func listeners(slot domain.SlotID, sniffs bool) []string {
	tcp := inboundTag(slot, "tcp")
	if sniffs {
		tcp += sniffed
	}
	return []string{tcp, inboundTag(slot, "udp")}
}

// tcpListener is the slot's TCP inbound that sniffs, or the one that doesn't.
func tcpListener(slot domain.SlotID, sniffs bool) string { return listeners(slot, sniffs)[0] }

// matchedInbounds is what every rule of a slot matches: its inbounds whichever way its TCP listens, so
// the listener can be replaced with no rule moved.
func matchedInbounds(slot domain.SlotID) []string {
	return []string{tcpListener(slot, false), tcpListener(slot, true), inboundTag(slot, "udp")}
}

// inboundSlot is the slot an inbound tag s.<slot> or s.<slot>.<network> belongs to, sniffed or not. A
// slot ID has no dot.
func inboundSlot(tag string) (domain.SlotID, bool) {
	rest, ok := strings.CutPrefix(tag, "s.")
	id, _, _ := strings.Cut(rest, ".")
	return domain.SlotID(id), ok
}

// balancerTag names a route's balancer, and the rule that feeds a slot's default one. The tag lasts the
// route's life, and the route moves by override.
func balancerTag(route domain.RouteKey) string {
	if route.Rule == "" {
		return "b." + string(route.Slot)
	}
	return "b." + string(route.Slot) + "." + string(route.Rule)
}

// ruleTag names the core's rule for one kind of entry of r's list. The core ANDs the kinds in one rule,
// so each has its own. ListRule shows no matchers, so the tag holds the list's whole digest: two lists
// whose digests share a prefix never read back as one.
func ruleTag(slot domain.SlotID, r coreRule, kind string) string {
	return "r." + string(slot) + "." + string(r.ID) + "." + kind + "." + r.Digest
}

// ruleSlot is the slot a rule tag b.<slot> or r.<slot>.<rule>.<kind>.<digest> belongs to.
func ruleSlot(tag string) (domain.SlotID, bool) {
	if id, ok := strings.CutPrefix(tag, "b."); ok {
		return domain.SlotID(id), true
	}
	rest, ok := strings.CutPrefix(tag, "r.")
	id, _, _ := strings.Cut(rest, ".")
	return domain.SlotID(id), ok
}

// ownRules is slot's own rules of rules, in order.
func ownRules(slot domain.SlotID, rules []routeRule) []routeRule {
	return slices.DeleteFunc(slices.Clone(rules), func(r routeRule) bool {
		id, ours := ruleSlot(r.RuleTag)
		return !ours || id != slot
	})
}

// servedTag is the outbound a Selection's traffic leaves by. Down is dropped as Block is.
func servedTag(sel domain.Selection) string {
	if server, serving := sel.Server(); serving {
		return outboundTag(server)
	}
	if sel.IsDirect() {
		return directTag
	}
	return blockTag
}

// probeUser derives the VLESS user ID of ref's probe route (RFC 4122 variant,
// version 5 layout over a SHA-256 prefix).
func probeUser(ref domain.ServerRef) [16]byte {
	sum := sha256.Sum256(append([]byte(ref.Lineage+"/"), ref.Digest[:]...))
	var id [16]byte
	copy(id[:], sum[:16])
	id[6] = id[6]&0x0f | 0x50
	id[8] = id[8]&0x3f | 0x80
	return id
}

func uuidString(id [16]byte) string {
	h := hex.EncodeToString(id[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// installed lists every server the core must hold an outbound for.
func (p corePlan) installed() []domain.ServerRef {
	set := map[domain.ServerRef]bool{}
	for _, s := range p.Slots {
		for _, r := range s.routes() {
			if server, ok := r.selection.Server(); ok {
				set[server] = true
			}
		}
	}
	for _, r := range slices.Concat(p.Probes, p.Draining) {
		set[r] = true
	}
	return slices.SortedFunc(maps.Keys(set), func(a, b domain.ServerRef) int { return cmp.Compare(outboundTag(a), outboundTag(b)) })
}

func (p corePlan) probeUsers() []domain.ServerRef {
	return slices.SortedFunc(slices.Values(slices.Concat(p.Probes, p.Draining)), func(a, b domain.ServerRef) int {
		return cmp.Compare(probeEmail(a), probeEmail(b))
	})
}

type obj = map[string]any

// render is the only place that knows Xray's JSON. Its pieces are also the
// payloads of hot adds, so a restart from the file and a hot apply agree.
//
//	log:        warnings to the journal, access off
//	api:        HandlerService, RoutingService, StatsService on the API socket in sockets
//	stats:      per-outbound uplink/downlink; no observatory
//	inbounds:   per slot, two tunnel (dokodemo) inbounds on 127.0.0.1:Port, one tcp and one udp, each
//	            with tproxy sockopt and the slot's mark, followRedirect, and sniffing only on the TCP of a
//	            slot with rules, for routing alone, so a connection still goes where it was addressed;
//	            one VLESS probe inbound on the probe socket in sockets, one user per probe root
//	outbounds:  "block" first, so it is the default for any routing miss and an
//	            override naming a missing tag fails closed; "direct", the WAN; then
//	            "o.<ref>" per root and "h.<ref>.<hop>" per dependency hop
//	routing:    inbound slot -> its rules' balancers in order, then its own; probe user -> its root
//	balancers:  random over exactly the selected root, direct or block, also pinned by override.
//	            No fallbackTag: with random it needs an observatory.
func render(want corePlan, sockets string) ([]byte, error) {
	outbounds, err := renderOutbounds(want, want.installed())
	if err != nil {
		return nil, err
	}
	if want.DNS.Enabled {
		outbounds = append(outbounds, dnsOutbound(want))
	}
	config := obj{
		"log": obj{"loglevel": "warning", "access": "none"},
		"api": obj{"tag": apiTag, "listen": listenOn(filepath.Join(sockets, apiSocket)),
			"services": []string{"HandlerService", "RoutingService", "StatsService"}},
		"stats":     obj{},
		"policy":    obj{"system": obj{"statsOutboundUplink": true, "statsOutboundDownlink": true}},
		"inbounds":  renderInbounds(want, sockets),
		"outbounds": append([]obj{{"tag": blockTag, "protocol": "blackhole"}, directOutbound()}, outbounds...),
		"routing":   renderRouting(want),
	}
	if want.DNS.Enabled {
		config["fakedns"] = obj{"ipPool": domain.FakeIPPool, "poolSize": 65535}
		config["dns"] = obj{"servers": []string{"fakedns", "localhost"}}
	}
	return json.MarshalIndent(config, "", "  ")
}

// directOutbound is where a slot on Direct leaves. It needs no mark: UniFi's route marks are set on
// forwarded traffic in PREROUTING, and a socket of the core's own goes out through OUTPUT and the
// main table, as its connections to servers do. That same path skips the firewall forwarded traffic
// meets, and the core's freedom has no default block for a tunnel inbound, so these rules keep a
// client from reaching the gateway and its other networks by way of a slot (lab step direct).
func directOutbound() obj {
	return obj{"tag": directTag, "protocol": "freedom", "settings": obj{"domainStrategy": "AsIs", "finalRules": []obj{
		{"action": "block", "ip": []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}},
	}}}
}

// slotInbound is s's inbound for one network. Both carry the mark: accepted TCP sockets inherit it,
// which is how a close finds them, and UDP replies are sent with it.
func slotInbound(s coreSlot, network string) obj {
	in := obj{
		"tag": inboundTag(s.ID, network), "listen": "127.0.0.1", "port": s.Port, "protocol": "tunnel",
		"settings":       obj{"network": network, "followRedirect": true},
		"streamSettings": obj{"sockopt": obj{"tproxy": "tproxy", "mark": s.Mark}},
	}
	if network == "tcp" && s.sniffs() {
		in["tag"] = tcpListener(s.ID, true)
		in["sniffing"] = obj{"enabled": true, "destOverride": []string{"http", "tls"}, "routeOnly": true}
	}
	if s.FakeIP {
		if sniff, ok := in["sniffing"].(obj); ok {
			sniff["destOverride"] = []string{"fakedns", "http", "tls"}
		} else {
			in["sniffing"] = obj{"enabled": true, "destOverride": []string{"fakedns"}, "metadataOnly": true}
		}
	}
	return in
}

func renderInbounds(want corePlan, sockets string) []obj {
	var inbounds []obj
	if want.DNS.Enabled {
		inbounds = append(inbounds, dnsInbound(want.DNS))
	}
	if want.Mixed.listen.IsValid() {
		inbounds = append(inbounds, want.Mixed.inbound())
	}
	for _, s := range want.Slots {
		for _, n := range slotNetworks {
			inbounds = append(inbounds, slotInbound(s, n.name))
		}
	}
	clients := []obj{}
	for _, ref := range want.probeUsers() {
		clients = append(clients, obj{"id": uuidString(probeUser(ref)), "email": probeEmail(ref)})
	}
	return append(inbounds, obj{
		"tag": probeTag, "listen": listenOn(filepath.Join(sockets, probeSocket)), "protocol": "vless",
		"settings": obj{"decryption": "none", "clients": clients},
	})
}

// marshal is for what render builds of strings, numbers, slices and maps alone, which can't fail.
func marshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// sorted is the plan's slots by ID. Slot rules match disjoint inbounds and probe rules disjoint users,
// so their order routes nothing differently. Sorting makes it one payload for one routing.
func (p corePlan) sorted() []coreSlot {
	return slices.SortedFunc(slices.Values(p.Slots), func(a, b coreSlot) int { return cmp.Compare(a.ID, b.ID) })
}

func renderRouting(want corePlan) obj {
	rules, balancers := append([]obj{}, dnsRouting(want)...), []obj{}
	for _, s := range want.sorted() {
		inbounds := matchedInbounds(s.ID)
		for _, r := range s.Rules {
			tag := balancerTag(domain.RouteKey{Slot: s.ID, Rule: r.ID})
			if len(r.Domains) > 0 {
				rules = append(rules, obj{"ruleTag": ruleTag(s.ID, r, "d"), "inboundTag": inbounds, "domain": []string{siteRef(r.Digest)}, "balancerTag": tag})
			}
			if len(r.IPs) > 0 {
				rules = append(rules, obj{"ruleTag": ruleTag(s.ID, r, "i"), "inboundTag": inbounds, "ip": []string{ipRef(r.Digest)}, "balancerTag": tag})
			}
		}
		tag := balancerTag(domain.RouteKey{Slot: s.ID})
		rules = append(rules, obj{"ruleTag": tag, "inboundTag": inbounds, "balancerTag": tag})
		for _, r := range s.routes() {
			balancers = append(balancers, obj{"tag": balancerTag(r.key), "selector": []string{servedTag(r.selection)}, "strategy": obj{"type": "random"}})
		}
	}
	return obj{"domainStrategy": "AsIs", "rules": append(rules, renderHotRules(want)...), "balancers": balancers}
}

func renderHotRules(want corePlan) []obj {
	var rules []obj
	if want.Mixed.listen.IsValid() {
		rules = append(rules, want.Mixed.routing())
	}
	for _, ref := range want.probeUsers() {
		rules = append(rules, obj{"ruleTag": probeEmail(ref), "inboundTag": []string{probeTag},
			"user": []string{probeEmail(ref)}, "outboundTag": outboundTag(ref)})
	}
	return rules
}

// rulesKey names what a rewrite of want would write that ListRule shows: each slot's rules in order, by
// the lists they hold. What a route is on moves by override, and how a slot listens by its inbound.
// Probe rules are left out: each is added and removed by itself, so a probe route coming or going owes no
// slot a rewrite, and a rewrite, which resets every slot's overrides, never runs for one.
func rulesKey(want corePlan) string {
	h := sha256.New()
	if want.DNS.Enabled {
		fmt.Fprintln(h, dnsTag(want.DNS))
		fmt.Fprintln(h, dnsOutboundTag(want))
	}
	for _, s := range want.sorted() {
		fmt.Fprintf(h, "slot %s\n", s.ID)
		for _, r := range s.Rules {
			fmt.Fprintf(h, "rule %s %s\n", r.ID, r.Digest)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// fullKey names everything the core's slots are: their rules, and what each route is on.
func fullKey(want corePlan) string {
	h := sha256.New()
	fmt.Fprintln(h, rulesKey(want))
	for _, s := range want.sorted() {
		for _, r := range s.routes() {
			fmt.Fprintln(h, balancerTag(r.key), servedTag(r.selection))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// rendered is the last config rendered, by what it was rendered from, so a pass that changes nothing
// renders none.
type rendered struct {
	key    string
	config []byte
	sum    [sha256.Size]byte
}

// config is render(want). A ServerRef's server never changes, so its tag stands for it, with the mark
// it dials with.
func (x *xray) config(want corePlan) (rendered, error) {
	h := sha256.New()
	fmt.Fprintln(h, fullKey(want))
	for _, s := range want.sorted() {
		fmt.Fprintln(h, s.ID, s.Port, s.Mark)
	}
	for _, ref := range want.installed() {
		fmt.Fprintln(h, outboundTag(ref), want.mark(ref))
	}
	for _, ref := range want.probeUsers() {
		fmt.Fprintln(h, probeEmail(ref))
	}
	key := hex.EncodeToString(h.Sum(nil))
	if x.rendered.key == key {
		return x.rendered, nil
	}
	config, err := render(want, x.sockets)
	if err != nil {
		return rendered{}, err
	}
	x.rendered = rendered{key: key, config: config, sum: sha256.Sum256(config)}
	return x.rendered, nil
}

// in says the file at path holds the config.
func (r rendered) in(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return err == nil && [sha256.Size]byte(h.Sum(nil)) == r.sum
}

// rules is what ListRule reads back once renderRouting is applied.
func (p corePlan) rules() []routeRule {
	out := dnsRouteRules(p)
	for _, s := range p.sorted() {
		out = append(out, s.shown(s.lists()).rules(s.ID)...)
	}
	if p.Mixed.listen.IsValid() {
		out = append(out, p.Mixed.route())
	}
	for _, ref := range p.probeUsers() {
		out = append(out, routeRule{RuleTag: probeEmail(ref), Outbound: outboundTag(ref)})
	}
	return out
}

func isProbeRule(tag string) bool { return strings.HasPrefix(tag, "p.") }

// slotRules excludes rules maintained individually by the worker.
func slotRules(rules []routeRule) []routeRule {
	return slices.DeleteFunc(slices.Clone(rules), func(r routeRule) bool {
		return isProbeRule(r.RuleTag) || strings.HasPrefix(r.RuleTag, mixedPrefix)
	})
}

// renderOutbounds renders refs' closures. Shared candidates appear once.
func hopTag(ref domain.ServerRef, root, id domain.HopID) string {
	if id == root {
		return outboundTag(ref)
	}
	return "h." + refTag(ref) + "." + string(id)
}

func renderOutbounds(want corePlan, refs []domain.ServerRef) ([]obj, error) {
	var out []obj
	for _, ref := range refs {
		server, ok := want.Servers[ref]
		if !ok {
			return nil, fmt.Errorf("server %s is not in the plan", refTag(ref))
		}
		root, _ := server.Closure()
		outbounds, err := closureOutbounds(server, func(id domain.HopID) string { return hopTag(ref, root, id) }, renderHop, want.mark(ref))
		if err != nil {
			return nil, fmt.Errorf("server %s %w", refTag(ref), err)
		}
		out = append(out, outbounds...)
	}
	slices.SortFunc(out, func(a, b obj) int { return cmp.Compare(a["tag"].(string), b["tag"].(string)) })
	return out, nil
}

// ServerOutbounds is server's closure as the outbounds of an Xray config of its own, each tagged by its
// hop's ID and dialing the next through its sockopt, in dial order from the root. It is text to read and
// edit, not a config the core runs, so it writes a server the core would fail to dial as it is.
func ServerOutbounds(server domain.Server) ([]map[string]any, error) {
	return closureOutbounds(server, func(id domain.HopID) string { return string(id) }, renderOutbound, 0)
}

// closureOutbounds renders server's hops, each dialing the next through its sockopt. A hop that opens
// a socket of its own carries mark, which markGuard filters on; a zero mark sets none.
func closureOutbounds(server domain.Server, tag func(domain.HopID) string, render func(string, domain.Hop) (obj, error), mark uint32) ([]obj, error) {
	_, hops := server.Closure()
	out := make([]obj, 0, len(hops))
	for _, h := range hops {
		o, err := render(tag(h.ID), h)
		if err != nil {
			return nil, fmt.Errorf("hop %s: %w", h.ID, err)
		}
		switch {
		case h.DialVia != "":
			o["streamSettings"].(obj)["sockopt"] = obj{"dialerProxy": tag(h.DialVia)}
		case mark != 0:
			o["streamSettings"].(obj)["sockopt"] = obj{"mark": mark}
		}
		out = append(out, o)
	}
	return out, nil
}

var renderedProtocols = []domain.Protocol{domain.VLESS, domain.VMess, domain.Trojan, domain.Shadowsocks, domain.SOCKS, domain.HTTPConnect, domain.Hysteria2}

// renderHop is h as an outbound the core runs, with what it may make the core hold bounded.
func renderHop(tag string, h domain.Hop) (obj, error) {
	o, err := outbound(tag, h, true)
	if err != nil {
		return nil, err
	}
	// Vision refuses UDP/443 after the dial unless the flow carries -udp443, which Xray keeps on the client
	// and strips from the wire, so every Vision server takes it. The pxa slots still drop UDP/443 in the
	// kernel; the host slot lets it through for TURN and WebRTC. Only the config the core runs says it:
	// a server's own text, from renderOutbound, keeps the flow it was given.
	if p, _, _, _, flow := h.Protocol.Fields(); p == domain.VLESS && flow == domain.VisionFlow {
		o["settings"].(obj)["vnext"].([]obj)[0]["users"].([]obj)[0]["flow"] = domain.VisionFlow + "-udp443"
	}
	return o, nil
}

// renderOutbound is h as an Xray outbound, refusing only what an outbound can't say. It is the server
// as it was given, which reads back as the same server.
func renderOutbound(tag string, h domain.Hop) (obj, error) { return outbound(tag, h, false) }

// outbound is h as an Xray outbound, for the core to run when core is set.
func outbound(tag string, h domain.Hop, core bool) (obj, error) {
	p, credential, username, cipher, flow := h.Protocol.Fields()
	server := obj{"address": h.Endpoint.Host, "port": h.Endpoint.Port}
	var protocol string
	switch p {
	case domain.VLESS:
		user := obj{"id": credential.Reveal(), "encryption": cmp.Or(h.Protocol.VLESSEncryption().Reveal(), "none")}
		if flow != "" {
			user["flow"] = flow
		}
		protocol, server["users"] = "vless", []obj{user}
	case domain.VMess:
		protocol, server["users"] = "vmess", []obj{{"id": credential.Reveal(), "security": cmp.Or(cipher, "auto")}}
	case domain.Trojan:
		protocol, server["password"] = "trojan", credential.Reveal()
	case domain.Shadowsocks:
		protocol, server["method"], server["password"] = "shadowsocks", cipher, credential.Reveal()
	case domain.SOCKS, domain.HTTPConnect:
		protocol = map[domain.Protocol]string{domain.SOCKS: "socks", domain.HTTPConnect: "http"}[p]
		if username != "" {
			server["users"] = []obj{{"user": username, "pass": credential.Reveal()}}
		}
	case domain.Hysteria2: // The credential travels in the stream's hysteriaSettings.
		protocol = "hysteria"
	default:
		return nil, fmt.Errorf("protocol %d has no Xray renderer", p)
	}
	settings := obj{"servers": []obj{server}}
	switch p {
	case domain.VLESS, domain.VMess:
		settings = obj{"vnext": []obj{server}}
	case domain.Hysteria2:
		settings = obj{"version": 2, "address": h.Endpoint.Host, "port": h.Endpoint.Port}
	}
	stream, err := renderStream(h, core)
	if err != nil {
		return nil, err
	}
	return obj{"tag": tag, "protocol": protocol, "settings": settings, "streamSettings": stream}, nil
}

// renderStream renders a hop's transport and TLS. Every field it reads it clears
// from a copy, so a field it does not express refuses the server instead of being
// dropped: a server rendered without one is a different server.
func renderStream(h domain.Hop, core bool) (obj, error) {
	t, left := h.Transport, h.Transport
	left.Kind, left.FinalMask = 0, domain.FinalMask{}
	if !t.FinalMask.Fits(t.Kind) {
		return nil, fmt.Errorf("transport %d cannot carry its finalmask's layers", t.Kind)
	}
	stream, mask := obj{}, obj{}
	for name, masks := range map[string][]domain.Mask{"tcp": t.FinalMask.TCP, "udp": t.FinalMask.UDP} {
		if len(masks) > 0 {
			rendered, err := renderMasks(masks, core)
			if err != nil {
				return nil, err
			}
			mask[name] = rendered
		}
	}
	if q := t.FinalMask.Quic; q != nil {
		mask["quicParams"] = renderQuicParams(*q, core)
	}
	switch t.Kind {
	case domain.TCP:
		stream["network"] = "raw"
	case domain.WebSocket, domain.HTTPUpgrade:
		settings := obj{"path": t.Path}
		if t.Host != "" {
			settings["host"] = t.Host
		}
		if len(t.Headers) > 0 {
			settings["headers"] = t.Headers
		}
		network := "ws"
		if t.Kind == domain.HTTPUpgrade {
			network = "httpupgrade"
		}
		stream["network"], stream[network+"Settings"] = network, settings
		left.Path, left.Host, left.Headers = "", "", nil
	case domain.GRPC:
		g := obj{"serviceName": t.Service}
		if t.Host != "" {
			g["authority"] = t.Host
		}
		if t.Mode == "multi" {
			g["multiMode"] = true
			left.Mode = ""
		}
		stream["network"], stream["grpcSettings"] = "grpc", g
		left.Service, left.Host = "", ""
	case domain.XHTTP:
		x := obj{"path": t.Path}
		if t.Host != "" {
			x["host"] = t.Host
		}
		if t.Mode != "" {
			x["mode"] = t.Mode
		}
		if len(t.Headers) > 0 {
			x["headers"] = t.Headers
		}
		if !t.Extra.IsZero() {
			extra, err := settingsOf(t.Extra)
			if err != nil {
				return nil, err
			}
			if core {
				boundXHTTP(extra)
			}
			maps.Copy(x, extra) // The settings an extra replaces, flat: path, host and mode stay the hop's.
		}
		stream["network"], stream["xhttpSettings"] = "xhttp", x
		left.Path, left.Host, left.Mode, left.Headers, left.Extra = "", "", "", nil, domain.Canonical{}
	case domain.Hysteria:
		_, auth, _, _, _ := h.Protocol.Fields()
		stream["network"], stream["hysteriaSettings"] = "hysteria", obj{"version": 2, "auth": auth.Reveal()}
	default:
		return nil, fmt.Errorf("transport %d has no Xray renderer", t.Kind)
	}
	if len(mask) > 0 {
		stream["finalmask"] = mask
	}
	if names := setFields(left); len(names) > 0 {
		return nil, fmt.Errorf("transport %d cannot express %s", t.Kind, strings.Join(names, ", "))
	}
	tls, leftTLS := h.TLS, h.TLS
	switch {
	case tls.Reality != nil:
		r := obj{"serverName": tls.ServerName, "fingerprint": cmp.Or(tls.Fingerprint, "chrome"),
			"publicKey": tls.Reality.PublicKey, "shortId": tls.Reality.ShortID}
		// The core reads spiderX's query as its spider's padding, count and delays, uncapped, and a padding
		// past the allocator's limit panics it. Only the path is sent; the server keeps what it was
		// given, which its identity hashes.
		if path, _, _ := strings.Cut(tls.Reality.SpiderX, "?"); strings.HasPrefix(path, "/") {
			r["spiderX"] = path
		}
		if tls.Reality.MLDSA65Verify != "" {
			r["mldsa65Verify"] = tls.Reality.MLDSA65Verify
		}
		stream["security"], stream["realitySettings"] = "reality", r
		leftTLS.Enabled, leftTLS.ServerName, leftTLS.Fingerprint, leftTLS.Reality = false, "", "", nil
	case tls.Enabled:
		s := obj{"serverName": tls.ServerName}
		alpn := tls.ALPN
		if t.Kind == domain.Hysteria {
			// With no ALPN Xray's client offers h2 and http/1.1, and a Hysteria
			// server takes only h3 (transport/internet/hysteria/hub.go).
			if len(alpn) > 0 && !slices.Contains(alpn, "h3") {
				return nil, fmt.Errorf("Hysteria speaks only h3, and this server offers %v", alpn)
			}
			alpn = []string{"h3"}
		}
		if len(alpn) > 0 {
			s["alpn"] = alpn
		}
		if tls.Fingerprint != "" {
			s["fingerprint"] = tls.Fingerprint
		}
		if len(tls.PinnedCertSHA256) > 0 {
			s["pinnedPeerCertSha256"] = strings.Join(tls.PinnedCertSHA256, ",")
		}
		if len(tls.VerifyNames) > 0 {
			s["verifyPeerCertByName"] = strings.Join(tls.VerifyNames, ",")
		}
		if tls.ECHConfigList != "" {
			s["echConfigList"] = tls.ECHConfigList
		}
		stream["security"], stream["tlsSettings"] = "tls", s
		leftTLS = domain.TLS{}
	default:
		stream["security"] = "none"
	}
	if names := setFields(leftTLS); len(names) > 0 {
		return nil, fmt.Errorf("this TLS mode cannot express %s", strings.Join(names, ", "))
	}
	return stream, nil
}

// renderMasks is masks as the finalmask lists Xray reads, each mask's settings bounded for the core.
func renderMasks(masks []domain.Mask, core bool) ([]obj, error) {
	out := make([]obj, 0, len(masks))
	for _, m := range masks {
		settings, err := settingsOf(m.Settings)
		if err != nil {
			return nil, fmt.Errorf("the %s mask: %w", m.Type, err)
		}
		if bound := maskBounds[m.Type]; core && bound != nil {
			if err := bound(settings); err != nil {
				return nil, fmt.Errorf("the %s mask: %w", m.Type, err)
			}
		}
		out = append(out, obj{"type": m.Type, "settings": settings})
	}
	return out, nil
}

// settingsOf decodes canonical settings, keeping each number as it was written.
func settingsOf(c domain.Canonical) (obj, error) {
	dec := json.NewDecoder(strings.NewReader(c.Reveal()))
	dec.UseNumber()
	var o obj
	if err := dec.Decode(&o); err != nil || o == nil {
		return nil, errors.New("settings that are no JSON object")
	}
	return o, nil
}

// What a feed's hop may make the core hold, which the catalogue bounds only where the core's own build
// would take anything. A receive window is what a server may make the core buffer for it, and each stream
// it opens one more; a delay holds a write, with its connection, for as long as it says; a random count
// is bytes the core makes for each packet; an XHTTP padding, post or session ID is bytes it makes or holds
// for each request. The server keeps what it was given, which its identity hashes, and only what the core
// is told is bounded.
const (
	maxReceiveWindow   = 64 << 20
	maxIncomingStreams = 1024
	maxMaskDelay       = 5000 // Milliseconds.
	maxNoiseRand       = domain.MaxNoisePacket
	maxXHTTPPadding    = 64 << 10
	maxXHTTPPost       = 4 << 20
	maxXHTTPPosts      = 256
	maxSessionID       = 64
)

// maskBounds bounds the settings of each mask that has something to bound, and refuses what it can't:
// an exp noise packet over maxNoiseRand bytes at its largest, which no one segment's bound would keep
// whole, and a udphop port list the core would hold more ports of than domain.MaxHopPorts.
var maskBounds = map[string]func(obj) error{
	domain.MaskFragment: func(s obj) error {
		boundField(s, "delay", maxMaskDelay)
		if delays, ok := s["delays"].([]any); ok {
			for i, d := range delays {
				delays[i] = boundRange(d, maxMaskDelay)
			}
		}
		return nil
	},
	domain.MaskHeaderCustom: func(s obj) error {
		for _, sequences := range []any{s["clients"], s["servers"], s["errors"]} {
			eachItem(sequences, func(item obj) { boundField(item, "delay", maxMaskDelay) })
		}
		return nil
	},
	domain.MaskNoise: func(s obj) error {
		var err error
		eachItem(s["noise"], func(item obj) {
			boundField(item, "delay", maxMaskDelay)
			boundField(item, "rand", maxNoiseRand)
			if kind, _ := item["type"].(string); strings.EqualFold(kind, "exp") {
				exp, _ := item["packet"].(string)
				if size, ok := domain.NoiseExpSize(exp); !ok || size > maxNoiseRand {
					err = fmt.Errorf("a noise packet over %d bytes", maxNoiseRand)
				}
			}
		})
		return err
	},
	domain.MaskUDPHop: func(s obj) error {
		if ports, ok := s["remotePorts"]; ok {
			if _, ok := domain.HopPorts(ports); !ok {
				return fmt.Errorf("remote ports past 1-65535, or over %d of them", domain.MaxHopPorts)
			}
		}
		return nil
	},
}

// boundXHTTP bounds an XHTTP hop's extra settings.
func boundXHTTP(x obj) {
	boundField(x, "xPaddingBytes", maxXHTTPPadding)
	boundField(x, "scMaxEachPostBytes", maxXHTTPPost)
	if v, ok := x["scMaxEachPostBytes"]; ok {
		if post, dials := postSize(v); dials {
			x["scMaxEachPostBytes"] = post
		} else {
			delete(x, "scMaxEachPostBytes")
		}
	}
	boundField(x, "uplinkChunkSize", maxXHTTPPost)
	boundField(x, "scMaxBufferedPosts", maxXHTTPPosts)
	boundField(x, "sessionIDLength", maxSessionID) // The core also sums the table's powers up to it.
}

// eachItem calls f on every object in v, a list of objects or of lists of them.
func eachItem(v any, f func(obj)) {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			eachItem(item, f)
		}
	case map[string]any:
		f(v)
	}
}

func boundField(o obj, key string, limit int64) {
	if v, ok := o[key]; ok {
		o[key] = boundRange(v, limit)
	}
}

// boundRange is a canonical number or range, "n" or "low-high", with each end at most limit.
func boundRange(v any, limit int64) any {
	end := func(s string) string {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > limit {
			return strconv.FormatInt(limit, 10)
		}
		return s
	}
	switch v := v.(type) {
	case json.Number:
		return json.Number(end(string(v)))
	case string:
		if at := strings.IndexByte(v[min(1, len(v)):], '-') + min(1, len(v)); at > 0 {
			return end(v[:at]) + "-" + end(v[at+1:])
		}
		return end(v)
	}
	return v
}

// postSize is a canonical scMaxEachPostBytes with its low end at least 1, since the core panics on its
// first dial with one under 1 beside a high end set (transport/internet/splithttp/dialer.go). One
// with no high end above 0 it can't raise, and dials reports none: the core's default takes its place.
func postSize(v any) (post any, dials bool) {
	text := fmt.Sprint(v)
	low, high := text, text
	if at := strings.IndexByte(text[min(1, len(text)):], '-') + min(1, len(text)); at > 0 {
		low, high = text[:at], text[at+1:]
	}
	l, err1 := strconv.ParseInt(low, 10, 64)
	h, err2 := strconv.ParseInt(high, 10, 64)
	if err1 != nil || err2 != nil || h <= 0 {
		return nil, false
	}
	if l = max(l, 1); l == h {
		return json.Number(strconv.FormatInt(h, 10)), true
	}
	return strconv.FormatInt(l, 10) + "-" + strconv.FormatInt(h, 10), true
}

// renderQuicParams is q, for the core with each receive window within maxReceiveWindow and its initial
// one within its max, which the core otherwise raises to the initial one, and the peer's streams within
// maxIncomingStreams.
func renderQuicParams(q domain.QuicParams, core bool) obj {
	windows := func(initial, limit *uint64) {
		*initial, *limit = min(*initial, maxReceiveWindow), min(*limit, maxReceiveWindow)
		if *limit != 0 {
			*initial = min(*initial, *limit)
		}
	}
	if core {
		windows(&q.InitStreamReceiveWindow, &q.MaxStreamReceiveWindow)
		windows(&q.InitConnectionReceiveWindow, &q.MaxConnectionReceiveWindow)
		q.MaxIncomingStreams = min(q.MaxIncomingStreams, maxIncomingStreams)
	}
	return nonZero(obj{
		"congestion": q.Congestion, "bbrProfile": q.BBRProfile, "brutalUp": q.BrutalUp, "brutalDown": q.BrutalDown,
		"brutalDisableLossCompensation": q.BrutalDisableLossCompensation,
		"initStreamReceiveWindow":       q.InitStreamReceiveWindow,
		"maxStreamReceiveWindow":        q.MaxStreamReceiveWindow,
		"initConnectionReceiveWindow":   q.InitConnectionReceiveWindow,
		"maxConnectionReceiveWindow":    q.MaxConnectionReceiveWindow,
		"maxIdleTimeout":                q.MaxIdleTimeout,
		"keepAlivePeriod":               q.KeepAlivePeriod,
		"disablePathMTUDiscovery":       q.DisablePathMTUDiscovery,
		"disableChromeParrot":           q.DisableChromeParrot,
		"disableGSO":                    q.DisableGSO,
		"disableStatelessReset":         q.DisableStatelessReset,
		"maxIncomingStreams":            q.MaxIncomingStreams,
	})
}

// nonZero is o without its zero values, which the core reads as its own defaults.
func nonZero(o obj) obj {
	maps.DeleteFunc(o, func(_ string, v any) bool { return reflect.ValueOf(v).IsZero() })
	return o
}

// setFields names the fields of struct v that are not zero. It reads names only, so
// no credential reaches an error.
func setFields(v any) []string {
	var names []string
	rv := reflect.ValueOf(v)
	for i := range rv.NumField() {
		if !rv.Field(i).IsZero() {
			names = append(names, rv.Type().Field(i).Name)
		}
	}
	return names
}

// coreRefusedConfig is the exit status of `xray run` on a config it will not load
// (main/run.go). Any other failure says nothing about the config.
const coreRefusedConfig = 23

// current reads the verdicts of the pinned binary. A readable binary that changed starts over. A
// missing or unreadable one has changed nothing, since the running core still serves what it loaded,
// and it judges nothing new until it comes back. A book kept from a core with no binary to compare it
// with takes the first binary that appears.
func (x *xray) current() verdicts {
	pinned, readable := x.pinned()
	v := x.judged.Load()
	switch {
	case v == nil:
		return verdicts{binary: pinned, of: map[domain.ServerRef]verdict{}}
	case !readable || v.binary == pinned:
		return *v
	case v.binary == "":
		book := *v
		book.binary = pinned
		return book
	}
	return verdicts{binary: pinned, of: map[domain.ServerRef]verdict{}}
}

// loaded is this book with refs accepted. The published book stays as it was.
func (v verdicts) loaded(refs map[domain.ServerRef]domain.Server) verdicts {
	v.of = maps.Clone(v.of)
	for ref := range refs {
		v.of[ref] = verdict{state: verdictAccepted}
	}
	return v
}

// pinned resolves the binary path, and says whether a file can be read there.
func (x *xray) pinned() (string, bool) {
	path, err := filepath.EvalSymlinks(x.binary)
	if err != nil {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	info, err := f.Stat()
	return path, err == nil && info.Mode().IsRegular()
}

// judge decides which of servers the core cannot be given, each with why, and reports whether it
// learned anything. One such server in a config stops the whole core from starting, and one in a
// hot add stops the batch, so each is refused alone before anything is rendered for the core.
// A ServerRef never changes, so the pinned binary judges each one once. Servers it has not
// judged because it could not run stay unjudged, and the published error says so.
func (x *xray) judge(ctx context.Context, servers map[domain.ServerRef]domain.Server) (bool, error) {
	book := x.current()
	of := maps.Clone(book.of)
	want := corePlan{Servers: servers}
	var fresh []domain.ServerRef
	for _, ref := range slices.SortedFunc(maps.Keys(servers), func(a, b domain.ServerRef) int { return cmp.Compare(outboundTag(a), outboundTag(b)) }) {
		if of[ref].state != verdictPending {
			continue
		}
		if _, err := renderOutbounds(want, []domain.ServerRef{ref}); err != nil {
			of[ref] = verdict{state: verdictRefused, reason: err.Error()}
			continue
		}
		fresh = append(fresh, ref)
	}
	err := x.judgeBatch(ctx, want, fresh, of)
	x.judged.Store(&verdicts{binary: book.binary, of: of, err: err})
	return len(of) > len(book.of), err
}

// judgeBatch tests refs together, since nearly every plan loads whole, and splits in half a batch
// the core refuses, fails on or times out on. k refused servers of n cost about 2k log2(n/k) config
// tests, and never over 2n. The core builds a mask's handler with a panic on any error, so one server
// can crash a test where it should refuse it: a crash or timeout splits the batch the same way. A
// server that fails a test alone may only have met a loaded host, so a control config runs then,
// and only once it passes is the server tested again and refused if it fails again: a binary that
// fails on everything fails the job rather than refusing every server.
func (x *xray) judgeBatch(ctx context.Context, want corePlan, refs []domain.ServerRef, of map[domain.ServerRef]verdict) error {
	if len(refs) == 0 {
		return nil
	}
	outcome, reason, err := x.coreLoads(ctx, want, refs)
	if err != nil {
		return err
	}
	if outcome == coreFailed && len(refs) == 1 {
		if err := x.controlLoads(ctx); err != nil {
			return err
		}
		if outcome, reason, err = x.coreLoads(ctx, want, refs); err != nil {
			return err
		}
	}
	switch {
	case outcome == coreLoaded:
		for _, ref := range refs {
			of[ref] = verdict{state: verdictAccepted}
		}
	case len(refs) == 1:
		of[refs[0]] = verdict{state: verdictRefused, reason: redactCredentials(reason, want.Servers[refs[0]])}
	default:
		half := len(refs) / 2
		if err := x.judgeBatch(ctx, want, refs[:half], of); err != nil {
			return err
		}
		return x.judgeBatch(ctx, want, refs[half:], of)
	}
	return nil
}

// coreOutcome is what one config test said.
type coreOutcome uint8

const (
	coreLoaded  coreOutcome = iota + 1
	coreRefused             // It exited coreRefusedConfig.
	coreFailed              // It exited otherwise, by a crash, a signal or the timeout.
)

// coreLoads runs the pinned binary's config test on refs' outbounds. They go over
// stdin, so no credential reaches a file or argv. Only a test that never ran, or one
// the context stopped, is an error.
func (x *xray) coreLoads(ctx context.Context, want corePlan, refs []domain.ServerRef) (coreOutcome, string, error) {
	outbounds, err := renderOutbounds(want, refs)
	if err != nil {
		return 0, "", err
	}
	body, err := json.Marshal(obj{"outbounds": outbounds})
	if err != nil {
		return 0, "", err
	}
	out, err := x.configTest(ctx, body)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return coreLoaded, "", nil
	case ctx.Err() != nil || !errors.As(err, &exit):
		return 0, "", fmt.Errorf("could not test servers against the core: %w", err)
	case exit.ExitCode() != coreRefusedConfig:
		return coreFailed, "the core failed testing it: " + exit.String(), nil
	}
	reason := "the core refused it"
	if l := lines(out); len(l) > 0 {
		reason = l[len(l)-1]
	}
	return coreRefused, reason, nil
}

// controlConfig holds nothing a feed sent, so the pinned binary loads it unless it is broken.
var controlConfig = []byte(`{"outbounds":[{"tag":"control","protocol":"freedom"}]}`)

// controlLoads says the pinned binary passes a config test on controlConfig.
func (x *xray) controlLoads(ctx context.Context) error {
	if _, err := x.configTest(ctx, controlConfig); err != nil {
		return fmt.Errorf("could not test servers against the core, which fails a config with none: %w", err)
	}
	return nil
}

func (x *xray) configTest(ctx context.Context, config []byte) ([]byte, error) {
	return x.run(ctx, config, x.binary, "run", "-test", "-config", "stdin:", "-format", "json")
}

// redactCredentials keeps the core's words about a server while dropping what the
// core may have quoted from it: it prints a bad key back.
func redactCredentials(reason string, server domain.Server) string {
	_, hops := server.Closure()
	for _, h := range hops {
		_, credential, _, _, _ := h.Protocol.Fields()
		secrets := []domain.Secret{credential, h.Protocol.VLESSEncryption()}
		for _, m := range slices.Concat(h.Transport.FinalMask.TCP, h.Transport.FinalMask.UDP) {
			secrets = append(secrets, m.Password())
		}
		for _, secret := range secrets {
			if !secret.IsZero() {
				reason = strings.ReplaceAll(reason, secret.Reveal(), secret.String())
			}
		}
	}
	return reason
}

// unitProps reads the core unit's state, main process and start.
func (x *xray) unitProps(ctx context.Context) (map[string]string, error) {
	out, err := x.run(ctx, nil, "systemctl", "show", CoreUnitName, "-p", "ActiveState", "-p", "MainPID", "-p", "InvocationID")
	if err != nil {
		return nil, err
	}
	props := map[string]string{}
	for _, l := range lines(out) {
		k, v, _ := strings.Cut(l, "=")
		props[k] = v
	}
	pid, _ := strconv.Atoi(props["MainPID"])
	x.heard(startedCore{running(props), pid})
	return props, nil
}

// running is the start a unit's properties name, "" when no core runs.
func running(props map[string]string) domain.CoreEpoch {
	if unitState(props["ActiveState"]) != unitActive || props["MainPID"] == "0" || props["MainPID"] == "" {
		return ""
	}
	return domain.CoreEpoch(props["InvocationID"])
}

// unit reads the core's unit, and what the reads of the pinned and the running core's versions have
// said, starting those not yet read. It never waits for one.
func (x *xray) unit(ctx context.Context) (coreObservation, error) {
	obs := coreObservation{Applied: map[domain.SlotID]slotShown{}, Serving: map[domain.RouteKey][]string{}, checks: map[domain.SlotID]check{}}
	props, err := x.unitProps(ctx)
	if err != nil {
		return obs, err
	}
	obs.state = unitState(props["ActiveState"])
	obs.PID, _ = strconv.Atoi(props["MainPID"])
	pinned, readable := x.pinned()
	if readable {
		obs.Versions.Release = x.version(ctx, pinned, pinned)
	}
	if obs.state != unitActive || obs.PID == 0 {
		return obs, nil
	}
	obs.Running, obs.Epoch = true, domain.CoreEpoch(props["InvocationID"])
	exe := filepath.Join(x.proc, strconv.Itoa(obs.PID), "exe")
	if target, err := os.Readlink(exe); err == nil {
		obs.Outdated = readable && target != pinned
	}
	if x.geoDir != "" && LacksEnv(x.proc, obs.PID, assetEnv(x.geoDir)) {
		obs.Outdated, obs.staleEnv = true, true
	}
	if obs.Epoch != "" {
		obs.Versions.Running = x.version(ctx, "epoch "+string(obs.Epoch), exe)
	}
	return obs, nil
}

// listening says the core holds exactly slot's inbounds, its TCP one sniffing or not. Any other inbound
// on the slot, such as the one an older build gave both networks or the TCP one that listens the other
// way, shares its port through SO_REUSEPORT, and takes connections that should have met the slot's own.
func (o coreObservation) listening(slot domain.SlotID, sniffs bool) bool {
	own := listeners(slot, sniffs)
	for _, t := range o.inbounds {
		if id, ok := inboundSlot(t); ok && id == slot && !slices.Contains(own, t) {
			return false
		}
	}
	for _, t := range own {
		if !slices.Contains(o.inbounds, t) {
			return false
		}
	}
	return true
}

// listens is how the core listens for a slot to be given sniffs: as it should, or the other way as
// before a cutover.
func (o coreObservation) listens(slot domain.SlotID, sniffs bool) (as, ok bool) {
	if o.listening(slot, sniffs) {
		return sniffs, true
	}
	return !sniffs, o.listening(slot, !sniffs)
}

const (
	// routingStep is the step a landed routing rewrite reports.
	routingStep = "core replace routing"
	// coreStartStep is the step a core start reports.
	coreStartStep = "core start"
	// coreRestartStep is the step a restart of a core an older unit started reports.
	coreRestartStep = "core restart"
)

// assetEnv is the environment entry that points the core at the rule assets in geoDir.
func assetEnv(geoDir string) string { return "XRAY_LOCATION_ASSET=" + geoDir }

// CoreAssetEnv is the environment entry CoreUnit gives the core of a run dir.
func CoreAssetEnv(runDir string) string { return assetEnv(filepath.Join(runDir, "geo")) }

// LacksEnv says process pid's environment, as proc shows it, can be read and has no entry exactly
// entry. One that can't be read says nothing.
func LacksEnv(proc string, pid int, entry string) bool {
	raw, err := os.ReadFile(filepath.Join(proc, strconv.Itoa(pid), "environ"))
	return err == nil && !slices.Contains(strings.Split(string(raw), "\x00"), entry)
}

func writeAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".xray-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// telemetry reads cumulative outbound counters without mutating the core. It
// stamps every sample with the epoch and generation of topology(), skips a read
// whose epoch changed underneath it, and maps a counter to a server only when its
// tag belongs to a server in the current topology.
func (x *xray) telemetry(ctx context.Context, interval time.Duration, topology func() Topology, out chan<- Telemetry) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var sequence uint64
	gap := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		t := topology()
		if t.Epoch == "" {
			continue
		}
		stats, err := x.api.queryStats(ctx, "outbound>>>o.")
		if err != nil || topology().Epoch != t.Epoch {
			gap = true
			continue
		}
		sequence++
		sample := Telemetry{Gap: gap}
		at := time.Now()
		for _, ref := range t.servers() {
			up, okUp := stats["outbound>>>"+outboundTag(ref)+">>>traffic>>>uplink"]
			down, okDown := stats["outbound>>>"+outboundTag(ref)+">>>traffic>>>downlink"]
			if !okUp && !okDown {
				continue
			}
			u, d := uint64(up), uint64(down)
			sample.Signals = append(sample.Signals, domain.Signal{
				Stamp:  domain.Stamp{Epoch: t.Epoch, Generation: t.Generation, Sequence: sequence, At: at},
				Server: ref, Kind: domain.OutboundCounters, Up: &u, Down: &d, AttributionCertain: true,
			})
		}
		select {
		case out <- sample:
			gap = false
		default:
			gap = true
		}
	}
}

// CoreUnit returns the systemd unit that runs the core. The runtime owns its text,
// so lifecycle installs exactly what reconcile expects. The unit is installed but
// not enabled: the daemon starts it when the first slot or probe needs it. Its
// stop hook closes our gates whether or not the daemon is running.
func CoreUnit(options Options) []byte {
	current := filepath.Join(options.DataDir, "current")
	return fmt.Appendf(nil, `[Unit]
Description=sidegate proxy core (Xray)

[Service]
Type=simple
Environment=%s
ExecStart=:%s run -c %s
ExecStopPost=:%s close-gates --run-dir %s
Restart=on-failure
RestartSec=2s
MemoryHigh=20%%
MemoryMax=25%%
OOMScoreAdjust=500
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
StandardOutput=append:%s
StandardError=inherit
`, UnitWord(CoreAssetEnv(options.RunDir)),
		UnitWord(filepath.Join(current, "xray")), UnitWord(filepath.Join(options.RunDir, "xray.json")),
		UnitWord(filepath.Join(current, "sidegated")), UnitWord(options.RunDir), UnitText(CoreLogPath(options.RunDir)))
}

// UnitText is a path UnitCarries as all or the end of a unit's value, and UnitWord as one word of a command.
// The command's executable must have the prefix ":", which stops systemd's own $ expansion.
func UnitText(path string) string { return strings.ReplaceAll(path, "%", "%%") }

func UnitWord(path string) string { return `"` + UnitText(path) + `"` }

// UnitCarries says whether a unit can hold path. systemd runs no executable with a quote, a backslash or a
// control character in its path, however the unit spells it, and skips a line that isn't what it calls
// UTF-8, so no release ever ran from such a data dir.
func UnitCarries(path string) error {
	no := func(r rune) bool {
		return r < ' ' || r == 0x7f || strings.ContainsRune(`"'\`, r) || unicode.Is(unicode.Noncharacter_Code_Point, r)
	}
	if utf8.ValidString(path) && strings.IndexFunc(path, no) < 0 {
		return nil
	}
	return fmt.Errorf("%q can't be in a systemd unit: it has a quote, a backslash, a control character or text that isn't UTF-8", path)
}

// CoreLogPath is where the core's warnings land: the run dir, on tmpfs, so they cost
// the flash nothing and the daemon can tail them without a journal reader.
func CoreLogPath(runDir string) string { return filepath.Join(runDir, "core.log") }
