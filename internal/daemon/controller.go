// Package daemon is the application boundary. Only its controller commits durable
// state to state.db. Other actors publish facts or accept immutable desired plans.
// Measurements go to metrics.db through the signal loop, never through here.
package daemon

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"sidegate/internal/catalogue"
	"sidegate/internal/domain"
	"sidegate/internal/fetch"
	"sidegate/internal/metrics"
	"sidegate/internal/netdiag"
	"sidegate/internal/rulelist"
	gateway "sidegate/internal/runtime"
	"sidegate/internal/unifi"
)

// Settings is what the owner sets apart from slots, sources and groups: retention, update checks
// and the local DNS and proxy services. A stored body decodes over DefaultSettings,
// so a field a later release added reads as its default. A source with no interval of its own or its
// provider's refreshes every fetch.DefaultRefresh.
type Settings struct {
	AnalyticsRetentionDays int                       `json:"analyticsRetentionDays"`
	CheckForUpdates        bool                      `json:"checkForUpdates"`
	FakeDNS                domain.DNSSettings        `json:"fakeDNS,omitzero"`
	MixedProxy             domain.MixedProxySettings `json:"mixedProxy,omitzero"`
}

// MinRetentionDays and MaxRetentionDays bound AnalyticsRetentionDays.
const (
	MinRetentionDays = 1
	MaxRetentionDays = 365
)

func DefaultSettings() Settings {
	return Settings{AnalyticsRetentionDays: 30, CheckForUpdates: true}
}

func (s Settings) validate() error {
	if s.AnalyticsRetentionDays < MinRetentionDays || s.AnalyticsRetentionDays > MaxRetentionDays {
		return refuse(KindValidation, RefusedRetentionRange, fmt.Sprintf("analyticsRetentionDays is outside %d..%d.", MinRetentionDays, MaxRetentionDays))
	}
	return nil
}

// budget is what probing may cost. Nothing the owner sets changes it. Eight workers keep a search's
// periods with every swept server silent, each holding its worker the whole 4 s timeout, and take a
// first look at 300 servers in about three minutes.
var budget = probeBudget{Parallel: 8, AttemptsPerMinute: 24, DiscoveryPerMinute: 120, HeartbeatsPerMinute: 60, SuspicionsPerMinute: 16, SuspicionBurst: 16, ImprovementsPerMinute: 6}

const (
	lineageGrace  = 72 * time.Hour
	fetchCapacity = 1
	evaluateEvery = 2 * time.Second
	publishEvery  = 5 * time.Second
	trimEvery     = 24 * time.Hour
	eraseRetry    = time.Minute
	eraseRetryMax = time.Hour
)

// App is the daemon. The page reads through its embedded Queries and Snapshot, and
// writes only through Execute.
type App struct {
	*Queries
	bootstrap Bootstrap
	lock      *os.File
	commands  chan envelope
	view      atomic.Pointer[View]
	published atomic.Pointer[published]
	control   *controller
	loop      *signalLoop
	writer    *metrics.Writer
	worker    *gateway.Worker
	fetcher   *catalogue.Fetcher
	lists     *rulelist.Fetcher
	exits     *fetchExits // Whom the fetchers and the release check fall back through.
	// sourceRead and sourceInspect play the list fetcher, for a test.
	sourceRead    func(context.Context, rulelist.SourceRequest) rulelist.SourceRead
	sourceInspect func(context.Context, domain.Secret) (rulelist.Inspection, fetch.FailureCode)
	manual        chan manualProbe
	feed          eventFeed
	page          fs.FS
	proof         []byte // Nil until the installer writes one, and then nobody is vouched for.
	updates       *updater
	release       *string
	dropIn        hostDropIn    // unifi-core's drop-in for the OS tier, and what reads how it stands.
	hostWrite     sync.Mutex    // Held by a gateway write from its install to its settle, and by watchHost's read.
	hostNudge     chan struct{} // Asks watchHost to read again now.
}

// Open recovers desired state and opens both stores. It performs no gateway mutation:
// Run starts the actors. A second daemon on the same data dir is refused.
func Open(ctx context.Context, b Bootstrap) (*App, error) {
	if b.DataDir == "" || b.RunDir == "" {
		return nil, errors.New("bootstrap needs a data dir and a run dir")
	}
	if len(b.ProbeTargets) == 0 || len(b.BaselineTargets) == 0 {
		return nil, errors.New("bootstrap needs probe and baseline targets")
	}
	if err := os.MkdirAll(b.DataDir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(b.DataDir, "daemon.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("another daemon holds %s: %w", b.DataDir, err)
	}
	fail := func(err error) (*App, error) {
		lock.Close()
		return nil, err
	}
	st, q, err := openStore(ctx, b.DataDir)
	if err != nil {
		return fail(err)
	}
	state, recovered, err := st.recover(ctx, time.Now(), b.Timings.apply())
	if err != nil {
		st.close()
		q.close()
		return fail(fmt.Errorf("state.db: %w", err))
	}
	// Before metrics.db, so a start that fails there still pays the erase.
	if st.owes != nothingOwed {
		if err := st.erase(ctx); err != nil {
			log.Printf("state.db still holds what a delete forgot and owes %s, tried again once the daemon runs: %v", st.owes, err)
		}
	}
	options := metrics.DefaultOptions()
	options.Rollup = time.Duration(state.settings.AnalyticsRetentionDays) * 24 * time.Hour
	writer, err := metrics.OpenWriter(metricsPath(b.DataDir), options)
	if err != nil {
		st.close()
		q.close()
		return fail(err)
	}
	reader, err := metrics.OpenReader(metricsPath(b.DataDir), options)
	if err != nil {
		writer.Close()
		st.close()
		q.close()
		return fail(err)
	}
	worker, err := gateway.Open(gateway.Options{DataDir: b.DataDir, RunDir: b.RunDir, CloseFlows: netdiag.CloseFlows})
	if err != nil {
		writer.Close()
		reader.Close()
		st.close()
		q.close()
		return fail(err)
	}
	syncer := startSyncer(&b, state.acceptedKey)
	var rules []catalogue.CountryRule
	for _, r := range b.CountryRules {
		rules = append(rules, catalogue.CountryRule{Regex: r.Regex, Country: r.Country})
	}
	exits := newFetchExits(b.RunDir)
	fetcher, err := catalogue.NewFetcher(catalogue.DefaultLimits(), catalogue.CountryPolicy{LabelRules: rules}, exits.exits)
	if err != nil {
		writer.Close()
		reader.Close()
		st.close()
		q.close()
		return fail(err)
	}
	a := &App{
		Queries: &Queries{state: q, metrics: reader}, bootstrap: b, lock: lock, commands: make(chan envelope), writer: writer,
		worker: worker, fetcher: fetcher, lists: rulelist.NewFetcher(exits.exits), exits: exits, manual: make(chan manualProbe), proof: loadProof(b.DataDir), release: runningRelease(b.DataDir),
		loop:   newSignalLoop(writer, targetsOf(b.BaselineTargets), gateway.CoreLogPath(b.RunDir)),
		dropIn: gatewayHostDropIn(), hostNudge: make(chan struct{}, 1),
	}
	a.SetBuild(Build{}, nil)
	a.control = newController(st, state, recovered, a, targetsOf(b.ProbeTargets))
	a.control.key.syncer = syncer
	if a.control.diffs, err = q.lastDiffs(ctx); err != nil {
		a.Close()
		return nil, fmt.Errorf("state.db: %w", err)
	}
	// A timed switch that fell due while the daemon was down returns before any view or plan shows it, and
	// what it returned to is decided before that view too, so it never shows the timed Exit's server serving.
	now, revision := a.control.now(), a.control.state.revision
	if err := a.control.expireDue(ctx, now); err != nil {
		a.Close()
		return nil, fmt.Errorf("state.db: %w", err)
	}
	if a.control.state.revision != revision {
		if err := a.control.evaluate(ctx, now); err != nil {
			a.Close()
			return nil, fmt.Errorf("state.db: %w", err)
		}
	}
	a.control.publish(now)
	return a, nil
}

func targetsOf(specs []TargetSpec) []probeTarget {
	out := make([]probeTarget, 0, len(specs))
	for i, t := range specs {
		out = append(out, probeTarget{ID: domain.TargetID(fmt.Sprintf("t%d", i+1)), URL: t.URL, ExpectedStatus: t.Status, ExpectedBody: t.Body})
	}
	return out
}

func metricsPath(dir string) string { return filepath.Join(dir, "metrics.db") }

// Run starts every actor and joins them on exit. A critical failure cancels the group.
// Exit leaves the core unit running and open gates open: a daemon restart or upgrade
// drops no flow, and the next Run adopts them.
func (a *App) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := a.control
	goals := make(chan gateway.Plan, 1)
	reports := make(chan gateway.Report, 8)
	telemetry := make(chan gateway.Telemetry, 8)
	plans := make(chan observationPlan, 1)
	frames := make(chan signalFrame, 64)
	jobs := make(chan catalogue.Request, fetchCapacity)
	results := make(chan catalogue.Refresh, fetchCapacity)
	listJobs := make(chan listJob, fetchCapacity)
	listResults := make(chan listResult, fetchCapacity)
	c.goals, c.plans, c.fetchJobs, c.listJobs = goals, plans, jobs, listJobs

	errs := make(chan error, 8)
	actors := 0
	start := func(name string, run func() error) {
		actors++
		go func() {
			err := run()
			if err != nil {
				err = fmt.Errorf("%s: %w", name, err)
			}
			errs <- err
		}()
	}
	// The writer outlives every actor that records, so the bytes of a download a stop cuts short
	// reach the disk and still count after the restart.
	writing, stopWriting := context.WithCancel(context.Background())
	defer stopWriting()
	wrote := make(chan error, 1)
	go func() { wrote <- a.writer.Run(writing) }()
	start("signals", func() error { return a.loop.run(ctx, plans, a.manual, telemetry, frames) })
	start("runtime", func() error { return a.worker.Run(ctx, goals, reports, telemetry) })
	start("fetch", func() error { return fetching(ctx, jobs, results, a.fetcher.Fetch) })
	start("lists", func() error { return fetching(ctx, listJobs, listResults, a.fetchListJob) })
	start("http", func() error { return a.serveHTTP(ctx) })
	if a.keepsNginx(ctx) {
		start("nginx", func() error { return a.keepNginx(ctx) })
	}
	hostReads := make(chan hostInspection, 1)
	c.hostReads = hostReads
	start("host", func() error { return a.watchHost(ctx, hostReads) })
	c.clientReports = make(chan clientReport, 1)
	syncer := c.key.syncer
	start("unifi", func() error { return runClients(ctx, syncer, c.syncers, c.wants, c.clientReports, time.After) })
	start("controller", func() error { return c.run(ctx, a.commands, results, listResults, frames, reports) })
	first := <-errs
	cancel()
	for range actors - 1 {
		if err := <-errs; first == nil {
			first = err
		}
	}
	stopWriting()
	if err := <-wrote; first == nil {
		first = err
	}
	return first
}

// fetching answers each job in turn until ctx ends.
func fetching[Job, Result any](ctx context.Context, jobs <-chan Job, results chan<- Result, fetch func(context.Context, Job) Result) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case job := <-jobs:
			result := fetch(ctx, job)
			select {
			case results <- result:
			case <-ctx.Done():
				return nil
			}
		}
	}
}

func (a *App) Close() error {
	err := firstError(a.control.store.close(), a.writer.Close(), a.Queries.Close())
	a.lock.Close()
	return err
}

// Execute hands one command to the controller and waits for its durable commit. A
// response means durable acceptance, not applied readiness.
func (a *App) Execute(ctx context.Context, command Command) (Receipt, error) {
	return a.send(ctx, envelope{command: command})
}

func (a *App) send(ctx context.Context, e envelope) (Receipt, error) {
	reply := make(chan commandResult, 1)
	e.reply = reply
	select {
	case a.commands <- e:
	case <-ctx.Done():
		return Receipt{}, ctx.Err()
	}
	select {
	case r := <-reply:
		return r.receipt, r.err
	case <-ctx.Done():
		return Receipt{}, ctx.Err()
	}
}

// SetPage names the built page Handler serves. Run's listener serves it too.
func (a *App) SetPage(page fs.FS) { a.page = page }

// SetBuild says what this build was linked as: its version, which api/session answers, and where a
// release updates from, with the installer its updates and put-backs ask. A nil installer takes no update.
func (a *App) SetBuild(build Build, installer Installer) {
	a.updates = newUpdater(a.bootstrap.DataDir, build, a.release, installer, a.exits.exits)
}

// Snapshot returns the latest published view, which the controller replaced after its
// last commit, so a read after a 2xx shows that write or a later one.
func (a *App) Snapshot() View { return *a.view.Load() }

// Settings returns the stored settings and their revision. It reads what the last
// commit published.
func (a *App) Settings() SettingsView { return *a.control.settingsView.Load() }

// Servers lists one page of servers, marking what only the controller knows: what the running core
// refused, what the UDP checks say, and each server's record.
func (a *App) Servers(ctx context.Context, page PageQuery) (ServerPage, error) {
	out, err := a.Queries.Servers(ctx, page)
	if err != nil {
		return out, err
	}
	p := a.published.Load()
	w := p.world
	now := a.control.now()
	for i, item := range out.Items {
		out.Items[i].Health = healthOf(p.records[item.ID], p.site, now)
		out.Items[i].Supported = w.supported(item.ID)
		out.Items[i].UDP = udpNames[p.udp[item.ID]]
	}
	return out, nil
}

// Probe runs one manual probe of a lineage's current revision through the probe inbound. A server with
// no route gets one for the length of the test.
func (a *App) Probe(ctx context.Context, id domain.LineageID) (ProbeResult, error) {
	ref, ok := a.published.Load().testRef(id)
	if !ok {
		return ProbeResult{}, &CommandError{Kind: KindNotFound, Reason: RefusedUntestable, Message: "The core can't run that server, or it left its source."}
	}
	m := manualProbe{Server: ref, Reply: make(chan domain.Signal, 1)}
	select {
	case a.manual <- m:
	case <-ctx.Done():
		return ProbeResult{}, ctx.Err()
	}
	select {
	case s := <-m.Reply:
		return probeResultOf(s), nil
	case <-ctx.Done():
		return ProbeResult{}, ctx.Err()
	}
}

func probeResultOf(s domain.Signal) ProbeResult {
	return ProbeResult{Lineage: s.Server.Lineage, Verdict: verdictNames[s.Verdict], PingMs: millis(s.Ping), NewConnectionMs: millis(s.NewConn), At: s.Stamp.At}
}

// ClientConfig is what a slot's UniFi VPN Client is created with.
type ClientConfig struct {
	PrivateKey    domain.Secret
	HostPublicKey string
	Address       string
	Endpoint      string
}

// ClientConfigOf reads a slot's client side from the last commit.
func (a *App) ClientConfigOf(id domain.SlotID) (ClientConfig, bool) {
	configs := a.control.clients.Load()
	if configs == nil {
		return ClientConfig{}, false
	}
	c, ok := (*configs)[id]
	return c, ok
}

type Receipt struct {
	Request  domain.RequestID
	Revision domain.IntentRevision // The view revision the write was committed at, or for a refusal the current one.
	Answer   *Answer               // A page write's HTTP answer, committed with the write.
	Replayed bool                  // This answer is an earlier request's.
}

// Answer is what a page write answered. It lands in the write's transaction, so a crash
// can't keep one without the other, and it is what a replay of the key gets.
type Answer struct {
	Status int
	ETag   string
	Body   []byte
}

// pageWrite is one mutation from the page, under its Idempotency-Key, and what its handler decided.
type pageWrite struct {
	Key         domain.RequestID
	Fingerprint []byte
	Decision    pageDecision
}

// pageDecision is what a handler decided of a page write outside the controller: runs, a Command to
// run; an *Answer to store, such as a refusal of what it couldn't parse or a probe's result; or
// replays, the receipt it found under the key.
type pageDecision interface{ decision() }

type runs struct{ Command }

type replays struct{}

func (runs) decision()    {}
func (replays) decision() {}
func (*Answer) decision() {}

// decided is what a parse returned: its refusal, or else its command.
func decided(command Command, refusal *Answer) pageDecision {
	if refusal != nil {
		return refusal
	}
	return runs{command}
}

type envelope struct {
	command Command
	page    *pageWrite
	reply   chan commandResult // Capacity 1; a departed caller cannot block commit.
}

type commandResult struct {
	receipt Receipt
	err     error
}

type durableState struct {
	revision          domain.IntentRevision
	runtimeGeneration uint64 // The last plan's. Only generationCeiling is durable.
	generationCeiling uint64 // The highest generation state.db has reserved, kept under runtime_generation.
	catalogueRevision uint64
	settingsRevision  uint64
	acceptedKey       uint64 // The revision of the last commit that accepted a UniFi key.
	settings          Settings
	sources           map[domain.SourceID]domain.Source
	fetches           map[domain.SourceID]catalogue.FetchState
	slots             map[domain.SlotID]slotRow
	owners            map[domain.Owner]policyMemory     // Exactly the owners some route follows.
	enabling          map[domain.SlotID]bool            // Clients the owner asked to turn back on, until a pass shows them on or gone.
	pending           map[domain.RouteKey]domain.Switch // The move each route's readback hasn't shown yet.
	lists             map[domain.MatchSourceID]listState
	slices            map[domain.SliceRef]domain.Slice
	secrets           map[domain.SecretRef]domain.Secret
	retired           map[string]uint64 // The last revision of each deleted id, so its next one is higher.
	records           map[domain.LineageID]record
	ranking           rankedSite
	lastEvent         uint64 // The largest sequence a stored switch's ID ends in.
}

func retiredSlot(id domain.SlotID) string     { return "slot/" + string(id) }
func retiredSource(id domain.SourceID) string { return "source/" + string(id) }
func retiredGroup(id domain.GroupID) string   { return "group/" + string(id) }

type controller struct {
	store     *store
	state     durableState
	served    usage              // The week of switches, read again after a switch and each minute.
	tests     []domain.ServerRef // Servers a Test holds, which get a route until it answers.
	probing   []domain.ServerRef // Servers a probe was in flight to as of the last frame, which keep theirs.
	exits     *fetchExits        // The servers a fetch falls back through, chosen at each settle.
	window    probeWindow        // The probe routes the core is to hold.
	planned   sentPlan           // Which servers the runtime's newest plan holds, which a report's refusals answer for.
	servedAt  time.Time
	world     world
	app       *App
	targets   []probeTarget
	timings   timings
	queue     *fetch.Queue[domain.SourceID]
	listQueue *fetch.Queue[domain.MatchSourceID] // One read of a feed in flight at most.
	goals     chan gateway.Plan
	plans     chan observationPlan
	fetchJobs chan catalogue.Request
	listJobs  chan listJob
	now       func() time.Time
	newKeys   func() (domain.SlotKeys, map[domain.SecretRef]domain.Secret, error)
	pressed   map[domain.MatchSourceID]bool   // Feeds the owner asked to read, paused or not, until one is handed out.
	fetchGens map[domain.MatchSourceID]uint64 // Each feed's commits since start, so a refresh another commit outran is dropped.
	matcher   *matcher                        // What each rule matches, made once while its parts stand.

	evidence   *evidence
	last       gateway.Report
	planKey    string
	observeKey string
	eventSeq   uint64  // Goes on from the largest state.db holds, so a later move sorts after every stored one of its millisecond.
	life       [6]byte // Random to this process, so no switch takes the ID of one an earlier process made, whatever the clock did.
	lives      uint32  // Owner memories begun, so each life's campaign IDs are its own.
	diffs      map[domain.SourceID]refreshEvent
	lastTrim   time.Time
	eraseAt    time.Time     // When an owed erase is next tried.
	eraseWait  time.Duration // How long the last failed try waited for this one.
	lastPub    time.Time
	behind     bool // A command committed since the view was published: its turn publishes it once evaluated.
	recordsAt  time.Time
	rankingDue bool // The ranking target changed since state.db last had it.

	wants          chan []unifi.Want
	syncers        chan unifi.Syncer // A new key's syncer, for the UniFi actor.
	clientReports  chan clientReport
	wantsKey       string
	clientsKnown   bool // A pass has read UniFi, so foreign and owned mean something.
	foreign        []unifi.ForeignClient
	takenNames     map[string]struct{} // By nameKey, every UniFi network that isn't ours, as of the last pass that read UniFi.
	owned          map[domain.SlotID]unifi.Owned
	clientTroubles map[domain.SlotID]ClientTrouble // From the last pass that read UniFi, by the slot each client serves or served.
	key            unifiKey

	host      hostInspection      // The last read of the Gateway services exit's tiers and of unifi-core.
	hostReads chan hostInspection // watchHost's reads.

	changes      []ChangeEvent // Waiting for the publish that makes them readable.
	seenSlots    map[domain.SlotID]string
	seenSubs     map[domain.SourceID]string
	seenGroups   map[domain.GroupID]string
	seenRoutes   map[domain.RouteID]string
	seenLists    map[domain.MatchSourceID]string
	seenBuiltIns string
	seenGateway  string
	seenServers  string
	seenClients  string
	seenSettings uint64
	seenBatches  uint64
	analyticsAt  time.Time

	settingsView atomic.Pointer[SettingsView]
	clients      atomic.Pointer[map[domain.SlotID]ClientConfig]
}

func newController(st *store, state durableState, recovered world, app *App, targets []probeTarget) *controller {
	if app.exits == nil {
		app.exits = newFetchExits(app.bootstrap.RunDir)
	}
	c := &controller{
		store: st, state: state, world: recovered, app: app, exits: app.exits, targets: targets, timings: app.bootstrap.Timings.apply(), queue: fetch.NewQueue[domain.SourceID](), listQueue: fetch.NewQueue[domain.MatchSourceID](), pressed: map[domain.MatchSourceID]bool{}, fetchGens: map[domain.MatchSourceID]uint64{}, matcher: newMatcher(), now: time.Now,
		newKeys: generateKeys, evidence: newEvidence(targets[0].ID, sitesOf(targets)),
		diffs: map[domain.SourceID]refreshEvent{},
		owned: map[domain.SlotID]unifi.Owned{}, seenSettings: state.settingsRevision, eventSeq: state.lastEvent,
		wants: make(chan []unifi.Want, 1), syncers: make(chan unifi.Syncer, 1),
	}
	rand.Read(c.life[:]) // Never fails since Go 1.24.
	for _, o := range slices.SortedFunc(maps.Keys(state.owners), func(a, b domain.Owner) int { return strings.Compare(a.String(), b.String()) }) {
		c.lives++
		m := state.owners[o]
		m.Campaigns = c.lives << 16
		state.owners[o] = m
	}
	c.evidence.book.load(state.records)
	c.evidence.book.fates = indexFates(recovered.catalogue.All())
	c.evidence.rankAs(state.ranking, targets)
	for id, source := range state.sources {
		if _, remote := source.Origin.Remote(); remote {
			c.queue.Set(id, c.due(source, state.fetches[id]))
		}
	}
	for id, l := range state.lists {
		if _, feed := l.Feed(); feed {
			c.listQueue.Set(id, l.due())
		}
	}
	return c
}

// generateKeys makes both WireGuard key pairs of a new slot, stored under refs named
// for the keys themselves, so nothing about a ref needs a slot to exist yet. Private
// keys are clamped as `wg genkey` clamps them, since the kernel reads a key back clamped
// and the runtime compares what it reads with what it wrote.
func generateKeys() (domain.SlotKeys, map[domain.SecretRef]domain.Secret, error) {
	pair := func() (private, public string, err error) {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return "", "", err
		}
		raw[0] &= 248
		raw[31] = raw[31]&127 | 64
		k, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return "", "", err
		}
		return base64.StdEncoding.EncodeToString(raw), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
	}
	hostPrivate, hostPublic, err := pair()
	if err != nil {
		return domain.SlotKeys{}, nil, err
	}
	clientPrivate, clientPublic, err := pair()
	if err != nil {
		return domain.SlotKeys{}, nil, err
	}
	keys := domain.SlotKeys{HostPrivate: domain.SecretRef("wg/" + hostPublic), ClientPrivate: domain.SecretRef("wg/" + clientPublic), HostPublic: hostPublic, ClientPublic: clientPublic}
	return keys, map[domain.SecretRef]domain.Secret{keys.HostPrivate: domain.NewSecret(hostPrivate), keys.ClientPrivate: domain.NewSecret(clientPrivate)}, nil
}

func (c *controller) due(source domain.Source, fs catalogue.FetchState) time.Time {
	remote, ok := source.Origin.Remote()
	if !ok {
		return fetch.Never
	}
	return fs.Due(source.ID, remote)
}

func (c *controller) run(ctx context.Context, commands <-chan envelope, refreshes <-chan catalogue.Refresh, reads <-chan listResult,
	frames <-chan signalFrame, reports <-chan gateway.Report) error {
	tick := time.NewTicker(evaluateEvery)
	defer tick.Stop()
	if err := c.settle(ctx); err != nil {
		return err
	}
	for {
		var err error
		select {
		case <-ctx.Done():
			return nil
		case e := <-commands:
			if err := c.take(ctx, e); err != nil {
				return err
			}
			continue
		case r := <-refreshes:
			err = c.applyRefresh(ctx, r)
		case r := <-reads:
			err = c.applyListRead(ctx, r)
		case f := <-frames:
			c.ingest(f)
		case r := <-reports:
			err = c.applyReport(ctx, r)
		case seen := <-c.hostReads:
			c.sawHost(seen)
		case r := <-c.clientReports:
			if r.From == c.key.syncer {
				err = c.applyClients(ctx, r)
			}
		case <-tick.C:
		}
		if err == nil {
			err = c.settle(ctx)
		}
		if err != nil {
			return err
		}
	}
}

// take returns what fell due, then runs one command and answers its caller once the turn has published the view at the answer's
// revision, after the evaluate, so a move the command asked for is staged there. A failure before that publication
// answers no success: the receipt stays, and a resend under its key gets it once a restarted daemon has
// evaluated what it committed. The rest of the turn runs after the answer, and an answer that made no
// revision waits on none of it.
// One reading of the clock decides both what fell due and when the command runs, so a command never lands
// at a time its turn's returns didn't reach.
func (c *controller) take(ctx context.Context, e envelope) error {
	now := c.now()
	if err := c.expireDue(ctx, now); err != nil {
		e.reply <- commandResult{err: err}
		return err
	}
	var result commandResult
	if e.page != nil {
		result.receipt, result.err = c.acceptPage(ctx, now, *e.page)
	} else {
		result.receipt, result.err = c.accept(ctx, now, e.command)
	}
	if !c.behind {
		e.reply <- result
		return c.finish(ctx, now)
	}
	if err := c.present(ctx, now); err != nil {
		e.reply <- commandResult{err: err}
		return err
	}
	e.reply <- result
	return c.upkeep(ctx, now)
}

// settle runs after every event: return what fell due, decide, commit, publish. Nothing here waits on
// another actor. A write failure stops the daemon rather than let memory and state.db part.
func (c *controller) settle(ctx context.Context) error {
	now := c.now()
	if err := c.expireDue(ctx, now); err != nil {
		return err
	}
	return c.finish(ctx, now)
}

func (c *controller) finish(ctx context.Context, now time.Time) error {
	if err := c.present(ctx, now); err != nil {
		return err
	}
	return c.upkeep(ctx, now)
}

// present evaluates, and publishes what a command committed if the evaluate didn't, so every view at a
// command's revision holds what the evaluate made of it.
func (c *controller) present(ctx context.Context, now time.Time) error {
	if err := c.evaluate(ctx, now); err != nil {
		return err
	}
	if c.behind {
		c.publish(now)
	}
	return nil
}

// upkeep is the rest of settle, which no view at a command's revision waits for.
func (c *controller) upkeep(ctx context.Context, now time.Time) error {
	c.pickExits(now) // Before the plan, which pins them.
	if err := c.sendPlans(ctx); err != nil {
		return err
	}
	if err := c.writeRecords(ctx, now); err != nil {
		return err
	}
	c.sendWants()
	c.startFetches(now)
	if c.store.owes != nothingOwed && !now.Before(c.eraseAt) {
		c.erase(ctx, now)
	}
	if now.Sub(c.lastTrim) >= trimEvery {
		days := time.Duration(c.state.settings.AnalyticsRetentionDays) * 24 * time.Hour
		if err := c.store.trimEvents(ctx, now.Add(-days)); err != nil {
			return err
		}
		if err := c.collect(ctx, c.world.catalogue.All(), now.Add(-days)); err != nil {
			return err
		}
		c.lastTrim = now
	}
	if now.Sub(c.lastPub) >= publishEvery {
		c.publish(now)
	}
	return nil
}

// maxTombstones is how many deleted servers a source keeps for history, besides those state.db names.
const maxTombstones = 2000

// collect deletes the deleted servers of lineages, with their records, once nothing names them: no
// row of state.db, and no sample metrics.db retains, which analytics still shows. One goes once it
// was deleted before cut with no result since, or at once when it never had a result, since nothing
// measured it. Past maxTombstones a source's longest gone go too, whatever metrics.db samples, so a
// feed that lists new servers on every refresh holds no more. A failed read of metrics.db only
// defers that to the next pass, since metrics.db is measurements.
func (c *controller) collect(ctx context.Context, lineages []domain.Lineage, cut time.Time) error {
	var old []domain.LineageID
	kept := map[domain.SourceID][]domain.Lineage{}
	for _, l := range lineages {
		if l.Presence != domain.Tombstone {
			continue
		}
		if last := c.evidence.book.records[l.ID].Last; last.IsZero() || !l.MissingSince.After(cut) && !last.After(cut) {
			old = append(old, l.ID)
		} else {
			kept[l.Source] = append(kept[l.Source], l)
		}
	}
	over := map[domain.LineageID]bool{}
	for _, ls := range kept {
		slices.SortFunc(ls, func(a, b domain.Lineage) int {
			return cmp.Or(b.MissingSince.Compare(a.MissingSince), cmp.Compare(a.ID, b.ID))
		})
		for _, l := range ls[min(len(ls), maxTombstones):] {
			old, over[l.ID] = append(old, l.ID), true
		}
	}
	if len(old) == 0 {
		return nil
	}
	named, err := c.store.named(ctx, old)
	if err != nil {
		return err
	}
	sampled, err := c.app.Queries.metrics.Named(ctx, old)
	if err != nil {
		log.Printf("deleted servers are collected at the next trim, since metrics.db couldn't say which it names: %v", err)
		return nil
	}
	gone := slices.DeleteFunc(old, func(id domain.LineageID) bool { return named[id] || sampled[id] && !over[id] })
	if len(gone) == 0 {
		return nil
	}
	if err := c.store.commit(ctx, transaction{Collected: gone}); err != nil {
		return err
	}
	c.setWorld(c.world.with(worldChange{gone: gone}))
	c.evidence.book.forget(gone)
	c.change("catalogue", "", "")
	return nil
}

func (c *controller) ingest(f signalFrame) {
	if f.Ranking != "" && f.Ranking != c.evidence.ranking {
		log.Printf("ranking target moved from %s to %s", c.evidence.ranking, f.Ranking)
	}
	if c.evidence.rankBy(f.Ranking, c.now()) {
		c.rankingDue = true
	}
	c.tests, c.probing = f.Tests, f.Probing
	c.evidence.ingest(f)
}

// routedSwitch is a switch with every route it moves.
type routedSwitch struct {
	domain.Switch
	routes []domain.RouteKey
}

// evaluate asks each owner's policy what it holds and moves the routes that follow it, and commits
// both before any effect, whether that is a switch or only durable memory, since leave can set LeaveBy
// with no switch. The records a crash mustn't lose go in the same commit, so a move keeps its incident. One switch moves every route that was on the owner's selection. A route that came to
// the owner on another selection takes the owner's in a switch of its own.
func (c *controller) evaluate(ctx context.Context, now time.Time) error {
	c.believe(now)
	var tx transaction
	var events []routedSwitch
	for _, f := range followings(c.state.slots, c.world.routes) {
		before := c.state.owners[f.owner]
		d := decide(now, f.owner, c.world.Pool(f.exit), before, c.evidence, c.timings)
		m := d.Memory
		if next := m.Campaign; next != nil && next.Round == 1 && (before.Campaign == nil || before.Campaign.ID != next.ID) {
			log.Printf("confirm %s owner=%s path=%d cause=%s incumbent=%s rivals=%d evidence=%s", next.ID, f.owner, next.Path, causeNames[next.Cause], next.Incumbent.Lineage, len(next.Rivals), describeEvidence(next.Evidence))
		}
		if d.Switch != nil {
			if before.Unshown != nil {
				m = supersede(now, m, *before.Unshown, before.Selection)
			}
			m.Selection, m.Unshown = d.Switch.Selection, &ownerMove{From: before.Selection, Reason: d.Switch.Reason}
			c.chargeMove(before.Selection, *d.Switch, now)
		}
		var moved []domain.RouteKey
		for _, route := range f.routes {
			switch from := c.state.routeOf(route).Selection; {
			case from == m.Selection:
			case d.Switch != nil && from == before.Selection:
				moved = append(moved, route)
			default:
				events = append(events, c.newSwitch(now, f.owner, []domain.RouteKey{route}, from, m.Selection, joinReason(from), nil, time.Time{}))
			}
		}
		if len(moved) > 0 {
			events = append(events, c.newSwitch(now, f.owner, moved, before.Selection, m.Selection, d.Switch.Reason, d.Switch.Evidence, before.LeaveBy))
		}
		if !sameDurable(before, m) {
			if tx.Owners == nil {
				tx.Owners = map[domain.Owner]policyMemory{}
			}
			tx.Owners[f.owner] = m
		}
		c.state.owners[f.owner] = m
	}
	moved := map[domain.SlotID]bool{}
	for _, e := range events {
		tx.Switches = append(tx.Switches, e.Switch)
		for _, route := range e.routes {
			row := c.state.slots[route.Slot]
			next := row.route(route.Rule).switched(c.state.pendingOf(route), e.Switch)
			next.Selection = e.To
			c.state.slots[route.Slot] = row.withRoute(route.Rule, next)
			moved[route.Slot] = true
			if tx.Pending == nil {
				tx.Pending = map[domain.RouteKey]domain.EventID{}
			}
			tx.Pending[route] = e.ID
		}
	}
	for _, id := range slices.Sorted(maps.Keys(moved)) {
		tx.Slots = append(tx.Slots, c.state.slots[id])
	}
	if len(tx.Owners) == 0 && len(tx.Slots) == 0 {
		return nil
	}
	tx.Records = c.evidence.book.due(false)
	if err := c.store.commit(ctx, tx); err != nil {
		return err
	}
	c.evidence.book.written(tx.Records)
	for _, e := range events {
		for _, route := range e.routes {
			c.state.pending[route] = e.Switch
		}
		for _, id := range e.Slots {
			c.change("switch", id, "")
		}
		log.Printf("switch %s owner=%s slots=%v reason=%s from=%s to=%s evidence=%s", e.ID, e.Owner, e.Slots, reasonNames[e.Reason], describe(e.From), describe(e.To), describeEvidence(e.Evidence))
	}
	c.publish(now)
	return nil
}

// chargeMove charges the server a failure or slowness move leaves with the incident the move confirmed.
// A closure confirms nothing against the server, since nobody passed.
func (c *controller) chargeMove(from domain.Selection, p proposal, now time.Time) {
	left, wasServing := from.Server()
	to, serving := p.Selection.Server()
	if !wasServing || !serving || to.Lineage == left.Lineage {
		return
	}
	switch p.Reason {
	case domain.FailureMove:
		c.evidence.book.charge(left.Lineage, firstFailed(p.Evidence, left.Lineage, now), now)
	case domain.SlownessMove:
		c.evidence.book.slow(left.Lineage, now)
	}
}

// writeRecords commits what of the records a crash mustn't lose, and once an hour everything else.
func (c *controller) writeRecords(ctx context.Context, now time.Time) error {
	if c.recordsAt.IsZero() {
		c.recordsAt = now
	}
	flush := now.Sub(c.recordsAt) >= recordFlushEvery
	if flush {
		c.recordsAt = now
	}
	due := c.evidence.book.due(flush)
	if len(due) == 0 && !c.rankingDue {
		return nil
	}
	tx := transaction{Records: due}
	if c.rankingDue {
		ranking := c.evidence.rankedSite()
		tx.Ranking = &ranking
	}
	if err := c.store.commit(ctx, tx); err != nil {
		return err
	}
	c.evidence.book.written(due)
	c.rankingDue = false
	return nil
}

func (c *controller) newSwitch(now time.Time, o domain.Owner, routes []domain.RouteKey, from, to domain.Selection, reason domain.Reason, evidence []domain.EvidenceSummary, leaveBy time.Time) routedSwitch {
	return routedSwitch{routes: routes, Switch: domain.Switch{ID: c.eventID(o.String(), now), Owner: o, Slots: slotsOf(routes), Intent: c.revisionOf(o), From: from, To: to, Reason: reason, Evidence: evidence,
		RequestedAt: now, AllowUntil: c.allowUntil(now, routes, from, leaveBy, to)}}
}

func (c *controller) eventID(of string, now time.Time) domain.EventID {
	c.eventSeq++
	return domain.EventID(fmt.Sprintf("%s-%d-%x-%d", of, now.UnixMilli(), c.life, c.eventSeq))
}

func (c *controller) revisionOf(o domain.Owner) domain.IntentRevision {
	if id, ok := o.Group(); ok {
		return domain.IntentRevision(c.world.groups[id].Revision)
	}
	if id, ok := o.Source(); ok {
		return domain.IntentRevision(c.state.sources[id].Revision)
	}
	if o.All() {
		return domain.IntentRevision(c.world.catalogue.Revision())
	}
	if route, ok := o.Rule(); ok {
		return c.state.slots[route.Slot].Slot.Version
	}
	id, _ := o.Slot()
	return c.state.slots[id].Slot.Version
}

// routingOp is a new change of what slot's rules match.
func (c *controller) routingOp(slot domain.SlotID, now time.Time) domain.EventID {
	return c.eventID("routing/"+string(slot), now)
}

// sameDurable compares what state.db holds of an owner's memory, so evaluate commits only a change.
func sameDurable(a, b policyMemory) bool {
	return a.Selection == b.Selection && a.LastServed == b.LastServed && a.LeaveBy.Equal(b.LeaveBy) && a.Backoff.same(b.Backoff) && a.RefilledAt.Equal(b.RefilledAt) &&
		maps.EqualFunc(a.KeepOut, b.KeepOut, time.Time.Equal) && (a.Unshown == nil) == (b.Unshown == nil) && (a.Unshown == nil || *a.Unshown == *b.Unshown)
}

// allowUntil fixes how long a move from a server may take, or one that takes a route of a slot with
// rules down, as the earliest of the handover limit, any running LeaveBy, and the deadline of a pending
// move this one supersedes on any of its routes. So neither a landing move nor a chain of moves that
// never lands can extend what the core may stay on.
func (c *controller) allowUntil(now time.Time, routes []domain.RouteKey, from domain.Selection, leaveBy time.Time, to domain.Selection) time.Time {
	_, fromServer := from.Server()
	_, toServer := to.Server()
	_, down := to.Down()
	blocks := down && (fromServer || from.OffVPN()) && slices.ContainsFunc(routes, func(r domain.RouteKey) bool { return c.state.slots[r.Slot].ruled(c.world.routes) })
	if !blocks && !(fromServer && toServer) {
		return time.Time{}
	}
	until := now.Add(c.timings.Handover)
	if !leaveBy.IsZero() && leaveBy.Before(until) {
		until = leaveBy
	}
	for _, route := range routes {
		if p, ok := c.state.pending[route]; ok && !p.AllowUntil.IsZero() && p.AllowUntil.Before(until) {
			until = p.AllowUntil
		}
	}
	return until
}

func describe(s domain.Selection) string {
	switch {
	case s.IsDirect():
		return "direct"
	case s.IsBlocked():
		return "block"
	}
	if reason, down := s.Down(); down {
		return "down:" + downNames[reason]
	}
	server, _ := s.Server()
	return string(server.Lineage)
}

func describeEvidence(evidence []domain.EvidenceSummary) string {
	var parts []string
	for _, e := range evidence {
		ping := "-"
		if e.Ping != nil {
			ping = e.Ping.Round(time.Millisecond).String()
		}
		parts = append(parts, fmt.Sprintf("%s/%s/%s/r%d/%s", e.Server.Lineage, kindNames[e.Kind], verdictNames[e.Verdict], e.Round, ping))
	}
	return strings.Join(parts, " ")
}

// sendPlans publishes a new runtime plan and observation plan when either changed. Both
// channels hold the newest only, since a plan replaces the last one whole. The newest
// plan's generation is within the reserved ceiling state.db holds before the runtime sees it.
func (c *controller) sendPlans(ctx context.Context) error {
	plan, key, err := c.nextPlan()
	if err != nil {
		return err
	}
	if key != c.planKey {
		if err := c.nextGeneration(ctx); err != nil {
			return err
		}
		plan, _, err = c.desired()
		if err != nil {
			return err
		}
		c.planKey = key
		c.planned = sentPlan{generation: c.state.runtimeGeneration, servers: plan.Servers()}
		replace(c.goals, plan)
	}
	if observation, key := c.observation(); key != c.observeKey {
		c.observeKey = key
		replace(c.plans, observation)
	}
	return nil
}

// generationBlock is how many generations state.db reserves at once. A window's turn changes the plan
// often and nothing durable, so it takes a generation from the block in memory, and only the turn that
// runs past the ceiling commits the next one.
const generationBlock = 1024

// nextGeneration takes the next runtime generation. Every generation handed out is at or below the
// ceiling state.db holds, and a restart starts above it, so each plan's generation is new across
// crashes and restarts.
func (c *controller) nextGeneration(ctx context.Context) error {
	next := c.state.runtimeGeneration + 1
	if next > c.state.generationCeiling {
		ceiling := next + generationBlock - 1
		if err := c.store.commit(ctx, transaction{Meta: map[string]uint64{"runtime_generation": ceiling}}); err != nil {
			return err
		}
		c.state.generationCeiling = ceiling
	}
	c.state.runtimeGeneration = next
	return nil
}

func replace[T any](ch chan T, value T) {
	select {
	case <-ch:
	default:
	}
	ch <- value
}

// nextPlan brings the window to now and plans from it.
func (c *controller) nextPlan() (gateway.Plan, string, error) {
	c.believe(c.now())
	c.turnWindow()
	return c.desired()
}

// desired turns the window's probe routes and each route's selection into the runtime plan. Each route's
// current server, its exact prior and each server a Test holds join the routes, so a serving server is
// never dropped and a Test has a route for its length. The plan names the servers of a pasted source,
// which may dial the LAN; a feed's reach public addresses alone.
func (c *controller) desired() (gateway.Plan, string, error) {
	routes := c.probeRoutes()
	servers := make(map[domain.ServerRef]domain.Server, len(routes))
	pasted := map[domain.ServerRef]bool{}
	add := func(ref domain.ServerRef, l domain.Lineage) {
		servers[ref] = l.Server
		if _, manual := c.state.sources[l.Source].Origin.Manual(); manual {
			pasted[ref] = true
		}
	}
	for ref, l := range routes {
		add(ref, l)
	}
	include := func(ref domain.ServerRef) bool {
		if _, have := servers[ref]; have {
			return true
		}
		l, ok := c.world.catalogue.Lookup(ref.Lineage)
		if !ok || l.Ref != ref || l.Presence == domain.Tombstone {
			return false
		}
		add(ref, l)
		return true
	}
	for _, ref := range c.tests {
		include(ref)
	}
	mixed := c.state.settings.MixedProxy
	var mixedServer domain.ServerRef
	if mixed.Enabled {
		if lineage, ok := c.world.catalogue.Lookup(mixed.Server); ok && lineage.Presence == domain.Present && include(lineage.Ref) {
			mixedServer = lineage.Ref
		}
	}
	var targets []gateway.SlotTarget
	var removals []domain.Slot
	var key strings.Builder
	host, _ := c.gateway()
	for _, id := range slices.Sorted(mapKeys(c.state.slots)) {
		row := c.state.slots[id]
		if row.Deleting {
			removals = append(removals, row.Slot)
			fmt.Fprintf(&key, "remove %s\n", id)
			continue
		}
		operation := c.state.operationOf(row, c.world.routes)
		fmt.Fprintf(&key, "slot %s v%d op=%s routing=%s\n", id, row.Slot.Version, operation, row.RoutingOp)
		target := gateway.SlotTarget{
			Slot: row.Slot, Operation: operation, CloseOps: row.routingOwed(),
			Keys: gateway.KeyMaterial{
				Host:   c.state.secrets[row.Slot.Allocation.Keys.HostPrivate],
				Client: c.state.secrets[row.Slot.Allocation.Keys.ClientPrivate],
			},
		}
		for _, use := range row.uses(c.world.routes) {
			route, pending := row.route(use.Rule), c.state.pendingOf(use.route())
			selection := route.Selection
			if server, ok := selection.Server(); ok && !include(server) {
				selection = domain.Closed(domain.NoUsableServer)
			}
			if use.Rule == "" && c.unplumbed(row) {
				selection = domain.Closed(domain.PlumbingUnavailable)
			}
			selection = planHost(row, selection)
			passage := passageOf(selection, pending, route.LastServed, c.state.owners[use.owner()].LeaveBy, row.ruled(c.world.routes))
			prior, until, allowed := passage.Allows(selection)
			if allowed {
				include(prior)
			}
			fmt.Fprintf(&key, "route %s %s", use.Rule, describe(selection))
			if !until.IsZero() {
				fmt.Fprintf(&key, " prior=%s.%x until=%d", prior.Lineage, prior.Digest[:6], until.UnixMilli())
			}
			closes := closeOwed(route, pending)
			if use.Rule == "" {
				target.Selection, target.Passage, target.CloseFlows = selection, passage, closes
			} else {
				list := c.matches(c.world.rule(use.Route, use.Rule))
				fmt.Fprintf(&key, " list=%s", list.Digest)
				target.Rules = append(target.Rules, gateway.RuleTarget{ID: use.Rule, ListDigest: list.Digest, Domains: list.Domains, IPs: list.IPs,
					Selection: selection, Passage: passage, CloseFlows: closes})
			}
			key.WriteByte('\n')
		}
		targets = append(targets, target)
	}
	for _, ref := range slices.SortedFunc(mapKeys(servers), compareRefs) {
		fmt.Fprintf(&key, "server %s.%x pasted=%t\n", ref.Lineage, ref.Digest[:6], pasted[ref])
	}
	fmt.Fprintf(&key, "host %+v\n", host.Scope)
	dns := c.state.settings.FakeDNS
	dnsRoute := c.dnsRoute(dns)
	if dns.Enabled {
		fmt.Fprintf(&key, "dns %+v %s\n", dns, dnsRoute.Key())
	}
	if mixed.Enabled {
		fmt.Fprintf(&key, "mixed %+v %v\n", mixed, mixedServer)
	}
	c.matcher.forget()
	plan, err := gateway.NewPlan(c.state.runtimeGeneration, targets, servers, removals)
	return plan.WithPasted(pasted).WithHost(host.Scope).WithDNS(dns, dnsRoute).
		WithMixedProxy(mixed, mixedServer), key.String(), err
}

// unplumbed says a gate can't open for the slot yet: it opens only once its client's _id is durable.
// The host slot has no client, so it never waits on one.
func (c *controller) unplumbed(row slotRow) bool {
	return !row.isHost() && c.key.syncer != nil && row.Slot.Allocation.NetworkID == ""
}

// closes says the plan closes the slot whole: it is unplumbed, or every one of its routes is down. The
// plan never closes the host slot, whose down routes go out the WAN.
func (c *controller) closes(row slotRow) bool {
	if row.isHost() {
		return false
	}
	return c.unplumbed(row) || !slices.ContainsFunc(row.keys(c.world.routes), func(key domain.RouteKey) bool {
		_, down := row.route(key.Rule).Selection.Down()
		return !down
	})
}

// operationOf names every move the slot's routes owe, which a report of the plan names back. A report
// that names another is of a plan one of those moves has superseded.
func (s *durableState) operationOf(row slotRow, routes map[domain.RouteID]domain.Route) domain.EventID {
	var owed []string
	for _, key := range row.keys(routes) {
		if p, ok := s.pending[key]; ok {
			owed = append(owed, string(p.ID))
		}
	}
	return domain.EventID(strings.Join(owed, ","))
}

// passageOf is how the plan lets the core reach selection: from the server readback last showed
// while a move onto another server is pending, or on a server the Exit no longer allows until leaveBy.
// It is the server readback last showed, not the pending move's From, because a second move can
// supersede one that hasn't landed. A route of a slot with rules goes down the same way, so its slot
// stays up for the others until the core drops it, and from no server when it left Direct or Block.
func passageOf(selection domain.Selection, pending *domain.Switch, lastServed domain.ServerRef, leaveBy time.Time, ruled bool) gateway.Passage {
	to, serving := selection.Server()
	_, down := selection.Down()
	moving := pending != nil && !pending.AllowUntil.IsZero()
	switch {
	case down && ruled && moving && pending.From.OffVPN():
		return gateway.MoveFrom(domain.ServerRef{}, pending.AllowUntil)
	case down && ruled && moving:
		return gateway.MoveFrom(lastServed, pending.AllowUntil)
	case !serving:
		return gateway.Passage{}
	case moving && lastServed != (domain.ServerRef{}) && lastServed != to:
		return gateway.MoveFrom(lastServed, pending.AllowUntil)
	case !leaveBy.IsZero():
		return gateway.BridgeUntil(leaveBy)
	}
	return gateway.Passage{}
}

// observation is what signals may measure now: what the runtime verified, attributed to
// providers by the catalogue. Every probe route of the window is on it, and so is each route's current
// server. A probe of a server with no route waits for the window to come to it.
func (c *controller) observation() (observationPlan, string) {
	now := c.now()
	p := observationPlan{
		Generation: c.state.runtimeGeneration, Topology: c.last.Topology, Sources: map[domain.ServerRef]domain.SourceID{},
		Serving: map[domain.ServerRef]bool{}, Discovery: map[domain.ServerRef]bool{}, Endpoints: map[string][]domain.ServerRef{}, Targets: c.targets, Ranking: c.evidence.ranking, Budget: budget, UDPEvery: c.timings.UDPCheckEvery,
	}
	var key strings.Builder
	fmt.Fprintf(&key, "epoch=%s pid=%d budget=%+v\n", c.last.Topology.Epoch, c.last.Topology.CorePID, p.Budget)
	attribute := func(ref domain.ServerRef, l domain.Lineage) {
		p.Sources[ref] = l.Source
		root, hops := l.Server.Closure()
		for _, h := range hops {
			if h.ID == root {
				endpoint := fmt.Sprintf("%s:%d", h.Endpoint.Host, h.Endpoint.Port)
				if !slices.Contains(p.Endpoints[endpoint], ref) {
					p.Endpoints[endpoint] = append(p.Endpoints[endpoint], ref)
				}
			}
		}
	}
	for ref, l := range c.probeRoutes() {
		attribute(ref, l)
	}
	for _, ref := range c.tests {
		if l, ok := c.world.catalogue.Lookup(ref.Lineage); ok && l.Ref == ref {
			attribute(ref, l)
		}
	}
	for _, row := range c.state.slots {
		for _, route := range row.keys(c.world.routes) {
			server, serving := row.route(route.Rule).Selection.Server()
			if !serving {
				continue
			}
			p.Serving[server] = true
			if l, ok := c.world.catalogue.Lookup(server.Lineage); ok {
				attribute(server, l)
			}
		}
	}
	probes := planProbes(c.evaluations(now))
	exitBeats(&probes, c.exits.refs, slices.SortedFunc(mapKeys(c.exits.doubted), compareRefs), p.Serving)
	p.Beats, p.Checks, p.Rounds, p.UDPRivals = probes.Beats, probes.Checks, probes.Rounds, probes.UDPRivals
	if len(c.world.probes) > maxProbeRoutes {
		unmounted := func(ref domain.ServerRef) bool {
			_, mounted := p.Sources[ref]
			return !mounted && !p.Serving[ref]
		}
		maps.DeleteFunc(p.Beats, func(ref domain.ServerRef, _ time.Duration) bool { return unmounted(ref) })
		maps.DeleteFunc(p.Checks, func(ref domain.ServerRef, _ time.Time) bool { return unmounted(ref) })
	}
	for ref := range p.Checks {
		if c.evidence.book.records[ref.Lineage].Checked.IsZero() {
			p.Discovery[ref] = true
		}
	}
	for _, ref := range slices.SortedFunc(mapKeys(p.UDPRivals), compareRefs) {
		fmt.Fprintf(&key, "udp %s.%x", ref.Lineage, ref.Digest[:6])
		for _, rival := range p.UDPRivals[ref] {
			fmt.Fprintf(&key, " %s.%x", rival.Lineage, rival.Digest[:6])
		}
		key.WriteByte('\n')
	}
	for _, ref := range slices.SortedFunc(mapKeys(p.Checks), compareRefs) {
		fmt.Fprintf(&key, "check %s.%x due=%d discovery=%t\n", ref.Lineage, ref.Digest[:6], p.Checks[ref].UnixMilli(), p.Discovery[ref])
	}
	for _, r := range p.Rounds {
		fmt.Fprintf(&key, "round %s/%d path=%d due=%d passive=%t target=%s %s.%x", r.Campaign, r.Round, r.Path, r.Due.UnixMilli(), r.Passive, r.Target, r.Incumbent.Lineage, r.Incumbent.Digest[:6])
		for _, rival := range r.Rivals {
			fmt.Fprintf(&key, " %s.%x", rival.Lineage, rival.Digest[:6])
		}
		key.WriteByte('\n')
	}
	for ref := range p.Endpoints {
		slices.SortFunc(p.Endpoints[ref], compareRefs)
	}
	for _, ref := range slices.SortedFunc(mapKeys(p.Sources), compareRefs) {
		fmt.Fprintf(&key, "src %s.%x=%s\n", ref.Lineage, ref.Digest[:6], p.Sources[ref])
	}
	for _, ref := range slices.SortedFunc(mapKeys(p.Beats), compareRefs) {
		fmt.Fprintf(&key, "beat %s.%x=%s serving=%t\n", ref.Lineage, ref.Digest[:6], p.Beats[ref], p.Serving[ref])
	}
	for _, r := range c.last.Topology.Probes {
		fmt.Fprintf(&key, "route %s.%x\n", r.Server.Lineage, r.Server.Digest[:6])
	}
	for _, mark := range slices.Sorted(maps.Keys(c.last.Topology.Marks)) {
		ref := c.last.Topology.Marks[mark]
		fmt.Fprintf(&key, "mark %#x=%s.%x\n", mark, ref.Lineage, ref.Digest[:6])
	}
	return p, key.String()
}

// applyReport takes the runtime's readback: what is applied, which closes each slot's Worker has
// attempted, what the core refused, which core is running. A route shows the move it owes only in a report for that move's own operation, so a
// report about a superseded move updates what is observed and nothing else. The clocks start on the
// owner the route follows now, which need not be the one that proposed the move. Every route of one
// report reads the memory from before it, so however many show the move, its clocks start once.
func (c *controller) applyReport(ctx context.Context, r gateway.Report) error {
	if r.Error != "" {
		log.Printf("runtime: %s", r.Error)
	}
	for _, step := range r.Steps {
		log.Printf("runtime step: %s", step)
	}
	if r.Topology.Epoch != c.evidence.epoch {
		c.evidence.coreRestarted(r.Topology.Epoch)
	}
	coreChanged := r.Core != c.last.Core
	refused := c.refusedAsOf(r)
	c.last = r
	refusedChanged := !equalSets(refused, c.world.refused)
	if refusedChanged {
		c.setWorld(c.world.with(worldChange{refused: refused}))
	}
	now := c.now()
	var tx transaction
	for _, s := range r.Slots {
		row, ok := c.state.slots[s.Slot]
		if !ok {
			continue
		}
		next := row.routingAcknowledged(s.FlowsClosed)
		dirty := next.RoutingClosed != row.RoutingClosed
		answers, closed := s.Operation == c.state.operationOf(row, c.world.routes), c.closes(row)
		owners := map[domain.RouteKey]domain.Owner{}
		for _, use := range row.uses(c.world.routes) {
			owners[use.route()] = use.owner()
		}
		for _, key := range row.keys(c.world.routes) {
			was, applied := row.route(key.Rule), appliedOf(s, key.Rule)
			route := was
			if server, serving := applied.Server(); serving {
				route.LastServed = server
			}
			route = route.acknowledged(c.state.pendingOf(key), s.FlowsClosed)
			if p, ok := c.state.pending[key]; ok && answers && reportsApplied(p, s.Phase, applied, closed, row.isHost()) {
				route = route.landed(p)
				tx.Landings = append(tx.Landings, landing{Slot: key.Slot, Rule: key.Rule, Move: &p, At: now})
				if p.AppliedAt == nil {
					at := now
					p.AppliedAt = &at
					tx.Switches = append(tx.Switches, p)
					for id, other := range c.state.pending {
						if other.ID == p.ID {
							c.state.pending[id] = p
						}
					}
					log.Printf("applied %s owner=%s after %s", p.ID, p.Owner, now.Sub(p.RequestedAt).Round(time.Millisecond))
				}
				o := owners[key]
				if m, held := c.state.owners[o]; held && m.Unshown != nil && m.Selection == p.To {
					m = appliedMemory(now, m, domain.Switch{From: m.Unshown.From, To: m.Selection, Reason: m.Unshown.Reason}, c.timings)
					m.Unshown, m.ReadThrough = nil, c.evidence.heard
					if tx.Owners == nil {
						tx.Owners = map[domain.Owner]policyMemory{}
					}
					tx.Owners[o] = m
				}
				c.change("switch", s.Slot, "")
			}
			if route != was {
				next, dirty = next.withRoute(key.Rule, route), true
			}
		}
		if dirty {
			c.state.slots[s.Slot] = next
			tx.Slots = append(tx.Slots, next)
		}
	}
	for _, id := range r.Deleted {
		row, ok := c.state.slots[id]
		if !ok {
			continue
		}
		if !row.Deleting {
			// Made again before its removal was reported: the old one's traffic stopped before anything
			// the new one has landed in this report.
			for _, key := range row.keys(c.world.routes) {
				tx.Landings = append([]landing{endOf(key, now)}, tx.Landings...)
			}
			continue
		}
		tx.DeletedSlots = append(tx.DeletedSlots, id)
		if tx.Retired == nil {
			tx.Retired = map[string]uint64{}
		}
		tx.Retired[retiredSlot(id)] = uint64(row.Slot.Version)
		for _, key := range row.keys(c.world.routes) {
			tx.Landings = append(tx.Landings, endOf(key, now))
		}
		tx.DeletedSecrets = append(tx.DeletedSecrets, row.Slot.Allocation.Keys.HostPrivate, row.Slot.Allocation.Keys.ClientPrivate)
	}
	if len(tx.Slots) == 0 && len(tx.Landings) == 0 && len(tx.Switches) == 0 {
		if refusedChanged || coreChanged {
			c.publish(now)
		}
		return nil
	}
	if err := c.store.commit(ctx, tx); err != nil {
		return err
	}
	maps.Copy(c.state.owners, tx.Owners)
	for _, l := range tx.Landings {
		if l.Move != nil {
			delete(c.state.pending, l.route())
		}
	}
	for _, id := range tx.DeletedSlots {
		c.state.retired[retiredSlot(id)] = tx.Retired[retiredSlot(id)]
		for _, key := range c.state.slots[id].keys(c.world.routes) {
			delete(c.state.pending, key)
		}
		delete(c.state.slots, id)
	}
	c.publish(now)
	return nil
}

func equalSets[K comparable](a, b map[K]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// appliedOf is what a report shows one of a slot's routes on.
func appliedOf(s gateway.SlotReport, rule domain.RuleID) domain.Selection {
	if rule == "" {
		return s.Applied
	}
	return s.Rules[rule]
}

// reportsApplied says readback shows p's target. A closure's is a closed gate where the plan closes the
// slot whole, or else an open one whose core drops the route; on the host slot, which fails open, it is
// an open gate sending the route out the WAN. Any other's is an open gate on exactly its server, the WAN
// or the drop.
func reportsApplied(p domain.Switch, phase gateway.Phase, applied domain.Selection, closed, host bool) bool {
	_, down := p.To.Down()
	switch {
	case down && host:
		return phase == gateway.Ready && applied.IsDirect()
	case down:
		return closed && phase == gateway.Closed || phase == gateway.Ready && applied.IsDownBlocked()
	}
	return phase == gateway.Ready && applied == p.To
}

// startFetches hands out what is due. Nothing is fetched until the WAN is known up, since a
// failure before then says nothing about the provider, unless no probe route exists: then only a
// baseline can prove the WAN, and baselines a network blocks would hold the first fetch forever.
func (c *controller) startFetches(now time.Time) {
	if !c.evidence.wan.up() && len(c.world.probes) > 0 {
		return
	}
	c.startListFetches(now)
	free := cap(c.fetchJobs) - len(c.fetchJobs)
	if free <= 0 {
		return
	}
	due, _ := c.queue.Next(now, free)
	for _, id := range due {
		source, ok := c.state.sources[id]
		remote, isRemote := source.Origin.Remote()
		if !ok || !isRemote {
			c.queue.Finished(id)
			continue
		}
		basis := catalogue.Basis{Source: id, Revision: source.Revision}
		c.fetchJobs <- catalogue.NewRequest(basis, remote.UserAgent, c.state.secrets[remote.Location], c.state.secrets[remote.HWID], c.state.fetches[id])
	}
}

// applyRefresh commits a fetch's lineage changes, the source's feed, next fetch state and
// event in one transaction, so a crash never keeps a validator whose body was not
// applied. A document an ended subscription sent in place of the servers is declined: the
// refresh counts as unchanged, with the provider's word and no validators. A refresh of a
// deleted source or an older revision is dropped, and the deadline its save set meanwhile stands. A failure the WAN explains, because the WAN wasn't known up
// at some moment since the fetch began, leaves the fetch state alone, so no provider is
// backed off for it, and tries again soon.
func (c *controller) applyRefresh(ctx context.Context, r catalogue.Refresh) error {
	id := r.Basis.Source
	defer c.queue.Finished(id)
	source, ok := c.state.sources[id]
	if !ok || source.Revision != r.Basis.Revision {
		return nil
	}
	now := c.now()
	st := &stage{next: c.world, tx: transaction{Fetches: map[domain.SourceID]catalogue.FetchState{id: r.Next}, Meta: map[string]uint64{}}}
	event := refreshEvent{Source: id, At: now, Outcome: r.Outcome}
	switch r.Outcome {
	case fetch.Updated:
		rec := c.reconcile(source, r.Document, now)
		if c.endedSubscription(id, r.Next.Provider(), rec, now) {
			r.Next = r.Next.Unapplied(c.state.fetches[id])
			st.tx.Fetches[id], event.Outcome = r.Next, fetch.Unchanged
			break
		}
		parsed := source
		c.applyDocument(st, &parsed, r.Document, rec, now, &event)
		st.tx.Sources = []domain.Source{parsed}
		source = parsed
	case fetch.FetchFailed:
		event.FailureCode = r.Next.Status().FailureCode
		event.WANExcluded = !c.evidence.wan.upThroughout(c.queue.Since(id))
	}
	st.tx.RefreshEvents = []refreshEvent{event}
	if event.WANExcluded {
		st.tx.Fetches = nil
	}
	if err := c.store.commit(ctx, st.tx); err != nil {
		return err
	}
	if event.WANExcluded {
		c.queue.Set(id, now.Add(time.Minute))
		return nil
	}
	renewed := renewedQuota(c.state.fetches[id].Provider().Quota, r.Next.Provider().Quota)
	c.state.fetches[id] = r.Next
	if event.Outcome == fetch.Updated {
		renewed = renewed || !sameRefs(c.world.catalogue.Source(id), st.next.catalogue.Source(id))
		c.state.sources[id] = source
		c.setWorld(st.next)
		st.finish()
		// The servers this refresh buried go now if never probed, as do any past maxTombstones.
		if err := c.collect(ctx, c.world.catalogue.Source(id), time.Time{}); err != nil {
			return err
		}
	}
	if renewed {
		if c.evidence.refreshed == nil {
			c.evidence.refreshed = map[domain.SourceID]time.Time{}
		}
		c.evidence.refreshed[id] = now
	}
	c.queue.Set(id, c.due(source, r.Next))
	c.publish(now)
	return nil
}

// renewedQuota says a refresh brought a provider's account more to run on: an expiry moved later, a
// larger limit, a refill that changed, or bytes that were spent and no longer are. The bytes an account
// spends from one refresh to the next are no renewal, so ordinary use never asks a down source's
// canaries at once.
func renewedQuota(old, next domain.Quota) bool {
	later := func(x, y *time.Time) bool { return y != nil && (x == nil || y.After(*x)) }
	larger := func(x, y *uint64) bool { return y != nil && (x == nil || *y > *x) }
	sameTime := func(x, y *time.Time) bool { return x == nil && y == nil || x != nil && y != nil && x.Equal(*y) }
	return later(old.Expires, next.Expires) || larger(old.Limit, next.Limit) || !sameTime(old.Refills, next.Refills) ||
		spentBytes(old) && !spentBytes(next)
}

// sameRefs says a source's servers are the ones it had, credentials and ports included.
func sameRefs(a, b []domain.Lineage) bool {
	refs := func(ls []domain.Lineage) []domain.ServerRef {
		out := refsOf(ls)
		slices.SortFunc(out, compareRefs)
		return out
	}
	return slices.Equal(refs(a), refs(b))
}

func stale(revision uint64) error {
	return &CommandError{Kind: KindStale, Reason: RefusedStale, Message: "Changed by another editor.", Revision: revision}
}

// accept handles one command. The request ID deduplicates a retry after a caller gave
// up, and the same ID with different content is refused. Every write lands in one
// transaction with its receipt, and its turn republishes the view before the caller hears.
func (c *controller) accept(ctx context.Context, now time.Time, command Command) (Receipt, error) {
	sum := sha256.Sum256([]byte(command.digest()))
	digest := sum[:]
	request := command.request()
	if request != "" {
		earlier, stored, found, err := c.store.receipt(ctx, request)
		if err != nil {
			return Receipt{}, err
		}
		if found {
			if !slices.Equal(stored, digest) {
				return Receipt{}, refuse(KindValidation, RefusedKeyReused, keyReused)
			}
			return earlier, nil
		}
	}
	return c.perform(ctx, now, command, request, digest, false)
}

const keyReused = "That key was used for a different action."

// acceptPage is accept for the page: a key's first answer, refusals included, is stored
// with what it did and is all a replay gets. The refusal of a key reused for another
// request isn't remembered, since the key still belongs to its first.
func (c *controller) acceptPage(ctx context.Context, now time.Time, w pageWrite) (Receipt, error) {
	earlier, stored, found, err := c.store.receipt(ctx, w.Key)
	if err != nil {
		return Receipt{}, err
	}
	if found {
		if !slices.Equal(stored, w.Fingerprint) || earlier.Answer == nil {
			return Receipt{Revision: c.state.revision}, refuse(KindValidation, RefusedKeyReused, keyReused)
		}
		earlier.Replayed = true
		return earlier, nil
	}
	switch d := w.Decision.(type) {
	case *Answer:
		return c.remember(ctx, w.Key, w.Fingerprint, d)
	case runs:
		return c.perform(ctx, now, d.Command, w.Key, w.Fingerprint, true)
	}
	// The 48 h trim removed the receipt since its handler read it. Nothing is stored, so a resend
	// decides afresh.
	return Receipt{}, errors.New("the receipt to replay was trimmed")
}

func (c *controller) remember(ctx context.Context, key domain.RequestID, fingerprint []byte, answer *Answer) (Receipt, error) {
	receipt := Receipt{Request: key, Revision: c.state.revision, Answer: answer}
	if err := c.store.commit(ctx, transaction{Request: &receipt, RequestDigest: fingerprint}); err != nil {
		return Receipt{}, err
	}
	return receipt, nil
}

// perform runs one command: it stages what the command would make true, renders the answer from
// that, commits both, and only then makes them current. An uncommitted world is a discarded value.
// The view waits for the turn's settle, so none shows this revision without what its evaluate makes
// of the command.
func (c *controller) perform(ctx context.Context, now time.Time, command Command, request domain.RequestID, digest []byte, page bool) (Receipt, error) {
	// Every command that runs moves the view's revision, whatever it changed, so a view at the revision its
	// answer names shows it: the page settles a write on that number alone.
	revision := c.state.revision + 1
	s := &stage{now: now, next: c.world, tx: transaction{RequestDigest: digest, Meta: map[string]uint64{"revision": uint64(revision)}},
		receipt: Receipt{Request: request, Revision: revision}}
	if request != "" {
		s.tx.Request = &s.receipt
	}
	if err := command.perform(c, s); err != nil {
		var refusal *CommandError
		if page && errors.As(err, &refusal) {
			return c.remember(ctx, request, digest, refusal.answer())
		}
		return Receipt{}, err
	}
	if page {
		status, body := command.answer(c, s)
		encoded, err := json.Marshal(body)
		if err != nil {
			s.abandon()
			return Receipt{}, err
		}
		s.receipt.Answer = &Answer{Status: status, Body: encoded}
	}
	if err := c.store.commit(ctx, s.tx); err != nil {
		s.abandon()
		return Receipt{}, err
	}
	c.state.revision = revision
	c.setWorld(s.next)
	s.finish()
	c.behind = true
	if s.tx.OwesErase {
		c.erase(ctx, now)
	}
	return s.receipt, nil
}

// erase pays what a commit that forgot credentials owes. That commit has landed, so a failure is
// only logged. Each failed try waits twice as long as the last for the next, up to eraseRetryMax,
// since a reader can hold the checkpoint up for as long as it likes.
func (c *controller) erase(ctx context.Context, now time.Time) {
	if err := c.store.erase(ctx); err != nil {
		c.eraseWait = min(max(2*c.eraseWait, eraseRetry), eraseRetryMax)
		c.eraseAt = now.Add(c.eraseWait)
		log.Printf("state.db still holds what a delete forgot and owes %s, tried again in %s: %v", c.store.owes, c.eraseWait, err)
		return
	}
	c.eraseWait = 0
}

// publish replaces the immutable view the page reads. Its derived fields are computed
// here from current observations, never stored.
func (c *controller) publish(now time.Time) {
	c.lastPub, c.behind = now, false
	view := View{Revision: c.state.revision, GeneratedAt: now, Sources: []SourceView{}, Groups: []GroupView{}, Routes: []RouteView{}, Lists: []MatchSourceView{},
		WAN: wanNames[c.evidence.wan.State], VPNClients: c.vpnClients(), Core: coreView(c.last.Core)}
	if !c.key.answered.IsZero() {
		at := c.key.answered
		view.UniFi.AcceptedAt = &at
	}
	view.UniFiTrouble = c.key.shown()
	clients := map[domain.SlotID]ClientConfig{}
	for id, row := range c.state.slots {
		if row.isHost() {
			continue
		}
		a := row.Slot.Allocation
		clients[id] = ClientConfig{PrivateKey: c.state.secrets[a.Keys.ClientPrivate], HostPublicKey: a.Keys.HostPublic,
			Address: a.Tunnel.Addr().Next().Next().String(), Endpoint: fmt.Sprintf("127.0.0.1:%d", a.PeerListenPort)}
	}
	view.Slots = c.slotViews(now, c.world)
	view.Gateway = c.publishedGateway(now)
	names := sourceNames(c.state.sources, c.state.fetches)
	for _, id := range slices.Sorted(mapKeys(c.state.sources)) {
		source := c.state.sources[id]
		var diff *refreshEvent
		if d, ok := c.diffs[id]; ok {
			diff = &d
		}
		view.Sources = append(view.Sources, sourceView(source, names[id], c.state.fetches[id], c.world, c.due(source, c.state.fetches[id]), diff, c.facts(domain.SourceOwner(id), domain.SourceExit(id), c.world, now)))
	}
	for _, id := range slices.Sorted(mapKeys(c.world.groups)) {
		view.Groups = append(view.Groups, groupView(c.world.groups[id], c.world, c.facts(domain.GroupOwner(id), domain.GroupExit(id), c.world, now)))
	}
	for _, id := range slices.Sorted(mapKeys(c.world.routes)) {
		view.Routes = append(view.Routes, viewOfRoute(c.world.routes[id], c.state.slices, c.matcher, c.world))
	}
	hosts := subscriptionHosts(c.state.sources)
	for _, id := range slices.Sorted(mapKeys(c.state.lists)) {
		l := c.state.lists[id]
		f, _ := l.Feed()
		view.Lists = append(view.Lists, listView(l, c.state.secrets[f.Location], hosts, c.state.slices, c.world))
	}
	view.BuiltIns = []BuiltInExitView{allView(c.world, c.facts(domain.AllOwner(), domain.AllExit(), c.world, now))}
	c.app.view.Store(&view)
	c.app.published.Store(&published{world: c.world, sources: maps.Clone(c.state.sources), lists: maps.Clone(c.state.lists), slices: maps.Clone(c.state.slices), fetchGens: maps.Clone(c.fetchGens), slots: maps.Clone(c.state.slots), udp: c.evidence.udpStates(),
		records: c.evidence.book.snapshot(), site: c.evidence.book.sites[c.evidence.ranking]})
	settings := SettingsView{Settings: c.state.settings, Revision: c.state.settingsRevision}
	c.settingsView.Store(&settings)
	c.clients.Store(&clients)
	c.noteChanges(view, now)
}

// slotViews is every VPN Client's slot but one being deleted, as the runtime last reported it, in ID
// order. The host slot is the view's gateway.
func (c *controller) slotViews(now time.Time, w world) []SlotView {
	reports := map[domain.SlotID]gateway.SlotReport{}
	for _, s := range c.last.Slots {
		reports[s.Slot] = s
	}
	views := []SlotView{}
	for _, id := range slices.Sorted(mapKeys(c.state.slots)) {
		if row := c.state.slots[id]; !row.Deleting && !row.isHost() {
			views = append(views, c.slotView(row, c.state.owners, reports[id], now, w))
		}
	}
	return views
}

// routeView is what one of a slot's routes shows, as its part of the view is drawn.
type routeView struct {
	status  string
	down    *string
	leaving *time.Time
	ranked  []domain.Lineage // Its Exit's servers in its owner's order.
}

func (c *controller) routeView(use exitUse, selection domain.Selection, memory policyMemory, now time.Time, w world) routeView {
	allowed := w.Pool(use.Exit)
	e := evaluation{now: now, pool: allowed, memory: memory, ev: c.evidence, t: c.timings}
	v := routeView{ranked: e.ranked(allowed.members)}
	v.status, v.down = e.routeState(use.Exit, selection)
	if !memory.LeaveBy.IsZero() {
		v.leaving = ptrTo(memory.LeaveBy)
	}
	return v
}

// slotView reads through w and the owners' memories, so a command can render from what it is about to
// commit.
func (c *controller) slotView(row slotRow, owners map[domain.Owner]policyMemory, report gateway.SlotReport, now time.Time, w world) SlotView {
	intent := row.Slot.Intent
	view := SlotView{
		CreatedAt: row.CreatedAt, ID: row.Slot.ID, Version: row.Slot.Version, Name: intent.Name(), Exit: exitDTO(intent.Exit()),
		Server: lineageOf(row.Selection), AppliedServer: lineageOf(report.Applied), Backups: []domain.LineageID{}, Rules: []SlotRuleView{},
		Runtime: SlotReportDTO{Phase: phaseNames[report.Phase], Applied: selectionDTO(report.Applied), NetworkEstablished: report.NetworkEstablished},
		Unifi:   c.slotUnifi(row),
	}
	if r, armed := intent.Revert(); armed {
		view.Revert = &RevertDTO{Exit: exitDTO(r.Exit), At: r.At}
	}
	if id := row.Slot.Allocation.NetworkID; id != "" {
		s := string(id)
		view.Runtime.NetworkID = &s
	}
	if report.ErrorCode != "" {
		code := report.ErrorCode
		view.Runtime.ErrorCode = &code
	}
	for _, use := range row.uses(w.routes) {
		selection := row.route(use.Rule).Selection
		route := c.routeView(use, selection, owners[use.owner()], now, w)
		_, pending := c.state.pending[use.route()]
		if use.Rule != "" {
			applied, digest := appliedOf(report, use.Rule), report.AppliedDigests[use.Rule]
			view.Rules = append(view.Rules, SlotRuleView{ID: use.Rule, Exit: exitDTO(use.Exit), Status: route.status, DownReason: route.down,
				Server: lineageOf(selection), AppliedServer: lineageOf(applied), Applied: selectionDTO(applied), LeavingBy: route.leaving, Pending: pending,
				EntriesPending: digest != "" && digest != c.matches(w.rule(use.Route, use.Rule)).Digest})
			continue
		}
		view.Status, view.DownReason, view.LeavingBy, view.Pending = route.status, route.down, route.leaving, pending
		current, _ := selection.Server()
		for _, l := range route.ranked {
			if l.ID != current.Lineage {
				view.Backups = append(view.Backups, l.ID)
			}
		}
	}
	return view
}
