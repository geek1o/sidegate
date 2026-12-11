import { DAY, noSize, size, spanOf, spanSpoken, spanUnder, spanWords, type Span } from "./format.ts"
import { rate, RATING_WORDS, serverStanding, type Rating } from "./health.ts"
import { t, tp } from "./i18n.ts"
import { deeplinkWords } from "./rule-text.ts"
import { MAX_NAME_LENGTH, type ClientTrouble, type Failure, type GroupView, type LineageId, type MatchSourceView, type Quota, type RefreshEvent, type ServerView, type SourceBucket, type SourceQuery, type SourceView, type UnifiTrouble } from "./schema.ts"
import { listsAttention } from "./lists.ts"

/** Amber or red. */
export type Tone = "warn" | "bad"

/** Hostile-network thresholds:
 * - Failovers are normalized by active hours (`drops/h`) so active sources aren't penalized for raw totals while genuinely
 *   flaky sources (>= 1.0/h across >= 3 drops and >= 1h active) stand out.
 * - Transient refresh errors (timeout, network, 429, 5xx) wait for persistence (`>= 3` failures, or `>= 2` when >24h stale)
 *   before warning; auth/format errors warn immediately.
 * - Groups without active-hour windows warn at >= 14 moves/7d (2/day) or when <50% of checked servers are up. */
export const FAILOVERS_WARN = 14
export const DROP_RATE_WARN = 1.0
export const REFRESH_PERSIST_FAILURES = 3
const HOUR_MS = 3_600_000
const EXPIRY_WARN_DAYS = 7
const TRAFFIC_LOW = 0.1
const READING_OLD_MS = DAY

/** Forced switch-aways per active hour (null when active time is under 1 hour). */
export const dropRate = (failovers: number, inUseMs: number): number | null => (inUseMs >= HOUR_MS ? failovers / (inUseMs / HOUR_MS) : null)

/** Concise rate string for headings and cards: "<0.1/h", "0.9/h", "12/h". */
export const formatDropRate = (rate: number): string =>
  (rate < 0.1 ? t("trouble.dropRateLess") : t("trouble.dropRate", { value: rate < 10 ? rate.toFixed(1) : String(Math.round(rate)) }))

/** Whether a refresh failure code is transient (likely self-healing in a hostile network) vs permanent (auth/format/404). */
export const isTransientRefresh = (code: Failure | null): boolean =>
  code === null || code === "timeout" || code === "network" || code === "http_429" || /^http_5\d\d$/.test(code)

/** When the subscription ends, as the provider said. One a year or more away is `far`, and the heading doesn't show it. */
export type Expiry =
  | { kind: "unreported" }
  | { kind: "far"; at: string }
  | { kind: "expires"; at: string; in: Span; soon: boolean }
  | { kind: "expired"; at: string; ago: Span }

/** What is left of the traffic, as the provider last said. With no limit, or none reported, the heading has no traffic fact. A
 * reading taken before a refill date that has since passed is `unknown`: it no longer says what is left. Otherwise `refill` is how
 * long until it refills, when that comes before the expiry, and `old` the reading's age once it is over a day old. */
export type Traffic =
  | { kind: "unreported" }
  | { kind: "unlimited" }
  | { kind: "unknown"; limit: number; due: string; read: Span }
  | { kind: "left"; left: number; limit: number; share: number; upload: number | null; download: number | null; refills: string | null; refill: Span | null; old: Span | null }

/** A subscription's refreshes: the last worked, or the last ones failed, since one first worked or before. */
export type Refresh = { failing: false; at: string | null } | { failing: true; code: Failure | null }

/** What a source's or a group's troubles are read from. A group has servers and failovers alone. `failovers` is null until the
 * week is read. `missing` counts the servers it keeps that its list no longer has. `initial`: a subscription whose first refresh
 * failed, which has no servers and no refresh that worked, and says so once. */
type Readings = {
  initial: boolean
  servers: { listed: number; up: number; down: number; missing: number } | null
  expiry: Expiry | null
  traffic: Traffic | null
  failovers: number | null
  week?: { failovers: number; inUse: number } | null
  refresh: Refresh | null
}

export const expiryWords = (e: Extract<Expiry, { kind: "expires" | "expired" }>) =>
  e.kind === "expired" ? t("trouble.expiredAgo", { span: spanWords(e.ago) }) : t("trouble.expiresIn", { span: spanWords(e.in) })

type Left = Pick<Extract<Traffic, { kind: "left" }>, "left" | "limit">

/** What is left: "100 GB", and "0 GB", in the limit's unit, with nothing left. The heading draws it after its bar, which says "left". */
export const leftAmount = ({ left, limit }: Left) => (left > 0 ? size(left) : noSize(limit))

/** "100 GB left", the list's trouble words. */
export const leftWords = (tLeft: Left) => t("trouble.left", { amount: leftAmount(tLeft) })

export const failoverTone = (n: number): Tone | null => (n >= FAILOVERS_WARN ? "warn" : null)
export const weekFailoverTrouble = (week: { failovers: number; inUse: number } | null): { tone: Tone; words: string; rate: number } | null => {
  if (week === null || week.failovers < 3) return null
  const r = dropRate(week.failovers, week.inUse)
  if (r === null || r < DROP_RATE_WARN) return null
  return { tone: "warn", words: t("trouble.drops", { rate: formatDropRate(r) }), rate: r }
}
export const trafficTone = (tLeft: Extract<Traffic, { kind: "left" }>): Tone | null => (tLeft.left <= 0 ? "bad" : tLeft.share < TRAFFIC_LOW ? "warn" : null)

/** One thing wrong with a source or a group: its words in its tone's colour, the same in the list and the heading. `lists` is
 * Rulesets' own, a list's trouble in the sidebar, and `clients` the Dashboard's, its clients that are down. */
export type Trouble = { kind: (typeof TROUBLES)[number]["kind"] | "lists" | "clients"; tone: Tone; words: string }

/** What a field says of a name another one already has, whether the page or the daemon finds it. */
export const nameInUse = () => t("common.nameInUse")

/** What a field says of a route or ruleset name past MAX_NAME_LENGTH characters. */
export const nameTooLongWords = () => t("trouble.nameTooLong", { max: MAX_NAME_LENGTH })

/** What a field says while it is empty and must not be, whether the page or the daemon finds it. */
export const requiredWords = () => t("common.required")
export const refreshFailingWords = () => t("trouble.refreshFailing")

/** No server present: "No servers", or the missing ones it still shows, which the table right under it draws. */
const emptyWords = (missing: number) => (missing === 0 ? t("common.noServers") : missing === 1 ? t("trouble.oneServerMissing") : t("trouble.allMissing", { n: missing }))

/** Every trouble there is, in the one order the list and the heading both give them. A server not rated lately is neither up nor
 * down, since the daemon probes only when it needs the answer, so only every server down is "No server up", and a pool warning
 * fires only when confirmed-down servers exceed half of all listed servers (never from a small lazy-probed subset). */
const TROUBLES = [
  { kind: "initial", of: ({ initial }: Readings): [Tone, string] | null => (initial ? ["bad", t("trouble.initialFailed")] : null) },
  { kind: "empty", of: ({ servers: s }: Readings): [Tone, string] | null => (s?.listed === 0 ? ["bad", emptyWords(s.missing)] : null) },
  { kind: "servers", of: ({ servers: s }: Readings): [Tone, string] | null => (s && s.listed > 0 && s.down === s.listed ? ["bad", t("trouble.noServerUp")] : null) },
  { kind: "pool", of: ({ servers: s }: Readings): [Tone, string] | null => {
    if (!s || s.listed < 2 || s.down === 0 || s.down === s.listed) return null
    return s.down / s.listed > 0.5 ? ["warn", t("trouble.downRatio", { down: s.down, total: s.listed })] : null
  } },
  { kind: "expiry", of: ({ expiry: e }: Readings): [Tone, string] | null =>
    e?.kind === "expired" ? ["bad", expiryWords(e)] : e?.kind === "expires" && e.soon ? ["warn", expiryWords(e)] : null },
  { kind: "traffic", of: ({ traffic: tr }: Readings): [Tone, string] | null => {
    const tone = tr?.kind === "left" ? trafficTone(tr) : null
    return tr?.kind === "left" && tone ? [tone, leftWords(tr)] : null
  } },
  { kind: "failovers", of: ({ failovers, week }: Readings): [Tone, string] | null => {
    if (week !== undefined) {
      const w = weekFailoverTrouble(week)
      return w ? [w.tone, w.words] : null
    }
    if (failovers === null) return null
    const tone = failoverTone(failovers)
    return tone && [tone, t("trouble.failoversIn7d", { failovers: tp("count.failover", failovers) })]
  } },
  { kind: "refresh", of: ({ refresh }: Readings): [Tone, string] | null => (refresh?.failing ? ["warn", refreshFailingWords()] : null) },
] as const

/** Which troubles earn a second line under a sidebar entry: live outages (`bad`) and persistent refresh failures (`refresh`).
 * Softer amber warnings tint the entity icon without cluttering the sidebar on every page. */
export const sidebarTroubles = (troubles: readonly Trouble[]): Trouble[] =>
  troubles.filter((t) => t.tone === "bad" || t.kind === "refresh")

/** Whether its troubles already say it has no server, so its count would say nothing more. */
export const saysEmpty = (troubles: readonly Trouble[]) => troubles.some((t) => t.kind === "empty" || t.kind === "initial")

/** A remote source's provider announcement state: absent, unread (new or changed since the owner last marked read), or read. */
export type AnnouncementState =
  | { kind: "none" }
  | { kind: "unread"; text: string }
  | { kind: "read"; text: string }

export function announcementOf(source: Pick<SourceView, "origin">): AnnouncementState {
  if (source.origin.kind !== "remote") return { kind: "none" }
  const text = source.origin.provider.announcement.trim()
  if (text === "") return { kind: "none" }
  return source.origin.seenAnnouncement.trim() === text ? { kind: "read", text } : { kind: "unread", text }
}

function troublesOf(readings: Readings): Trouble[] {
  return TROUBLES.flatMap(({ kind, of }) => { const t = of(readings); return t ? [{ kind, tone: t[0], words: t[1] }] : [] })
}

/** UniFi's troubles, each of which keeps it from making any VPN Client: red where only the owner can end it, amber where UniFi
 * may come back by itself. */
export const UNIFI_TROUBLES: Record<UnifiTrouble, { readonly tone: Tone; readonly words: string }> = {
  noKey: { tone: "bad", get words() { return t("unifiTrouble.noKey") } },
  keyRefused: { tone: "bad", get words() { return t("unifiTrouble.keyRefused") } },
  notAnswering: { tone: "warn", get words() { return t("unifiTrouble.notAnswering") } },
}

/** UniFi as the daemon last found it: in trouble, with when it last answered the key since the daemon started; or able to make
 * VPN Clients, the key answered at `at`, or not yet answered since the daemon started. */
export type UnifiStanding =
  | { kind: "trouble"; trouble: UnifiTrouble; lastWorked: string | null }
  | { kind: "answered"; at: string }
  | { kind: "unanswered" }

export const unifiStanding = ({ unifiTrouble, unifi }: { unifiTrouble: UnifiTrouble | null; unifi: { acceptedAt: string | null } }): UnifiStanding =>
  unifiTrouble ? { kind: "trouble", trouble: unifiTrouble, lastWorked: unifi.acceptedAt }
  : unifi.acceptedAt ? { kind: "answered", at: unifi.acceptedAt } : { kind: "unanswered" }

/** What UniFi couldn't do for one VPN Client of ours, in its box: each waits on the owner, in the page or in UniFi, while the slot
 * keeps serving. */
export const CLIENT_TROUBLES: Record<ClientTrouble, { readonly tone: Tone; readonly words: string }> = {
  nameTaken: { tone: "warn", get words() { return nameInUse() } },
  limitReached: { tone: "warn", get words() { return t("clientTrouble.limitReached") } },
  refused: { tone: "warn", get words() { return t("clientTrouble.refused") } },
  routed: { tone: "warn", get words() { return t("clientTrouble.routed") } },
}

/** Why the daemon refused, in the page's words, one entry per reason Go gives (`Reason` in internal/daemon/refusals.go;
 * wire.test.ts holds the two lists equal). A reason that is a state the page already names takes that state's words. */
export const REFUSAL_WORDS = {
  get noRoute() { return t("refusal.noRoute") },
  get badQuery() { return t("refusal.badQuery") },
  get keyMissing() { return t("refusal.keyMissing") },
  get keyReused() { return t("refusal.keyReused") },
  get tokenExpired() { return t("refusal.tokenExpired") },
  get tooLarge() { return t("refusal.tooLarge") },
  get notJSON() { return t("refusal.notJSON") },
  get malformed() { return t("refusal.malformed") },
  get preconditionMissing() { return t("refusal.preconditionMissing") },
  get stale() { return t("refusal.stale") },
  get unavailable() { return t("refusal.unavailable") },
  get busy() { return t("refusal.busy") },
  get notSaved() { return t("refusal.notSaved") },
  get probeUnfinished() { return t("refusal.probeUnfinished") },
  get badId() { return t("refusal.badId") },
  get badUserAgent() { return t("refusal.badUserAgent") },
  get badRefresh() { return t("refusal.badRefresh") },
  get notHttps() { return t("refusal.notHttps") },
  get slotGone() { return t("refusal.slotGone") },
  get groupGone() { return t("refusal.groupGone") },
  get sourceGone() { return t("refusal.sourceGone") },
  get serverGone() { return t("refusal.serverGone") },
  get notTestable() { return t("refusal.notTestable") },
  get groupEmpty() { return t("common.noServers") },
  get sourceEmpty() { return t("common.noServers") },
  get builtInEmpty() { return t("common.noServers") },
  get routeGone() { return t("refusal.routeGone") },
  get listGone() { return t("refusal.listGone") },
  get sliceEmpty() { return t("refusal.sliceEmpty") },
  get repeatedRef() { return t("refusal.repeatedRef") },
  get ruleEmpty() { return t("refusal.ruleEmpty") },
  get tooManyRules() { return t("refusal.tooManyRules") },
  get tooManyEntries() { return t("refusal.tooManyEntries") },
  get noUsableEntries() { return t("refusal.noUsableEntries") },
  get badRuleEntry() { return t("refusal.badRuleEntry") },
  get unsupportedFormat() { return t("refusal.unsupportedFormat") },
  get fetchFailed() { return t("refusal.fetchFailed") },
  get badSelection() { return t("refusal.badSelection") },
  get missingTag() { return t("refusal.missingTag") },
  get duplicateUrl() { return t("refusal.duplicateUrl") },
  get formatChanged() { return t("refusal.formatChanged") },
  get bucketRemoved() { return t("refusal.bucketRemoved") },
  get badDestination() { return t("refusal.badDestination") },
  get ipv6Destination() { return t("refusal.ipv6Destination") },
  get privateDestination() { return t("refusal.privateDestination") },
  get budgetExceeded() { return t("refusal.budgetExceeded") },
  get deeplinkNotSupported() { return deeplinkWords() },
  get inUse() { return t("refusal.inUse") },
  get routed() { return CLIENT_TROUBLES.routed.words },
  get sourcesGone() { return t("refusal.sourcesGone") },
  get clientsFull() { return CLIENT_TROUBLES.limitReached.words },
  get slotsFull() { return t("refusal.slotsFull") },
  get clientNotDisabled() { return t("refusal.clientNotDisabled") },
  get clientPresent() { return t("refusal.clientPresent") },
  get noReleases() { return t("refusal.noReleases") },
  get nothingNewer() { return t("refusal.nothingNewer") },
  get offerChanged() { return t("refusal.offerChanged") },
  get lifecycleRunning() { return t("refusal.busy") },
  get nameMissing() { return requiredWords() },
  get nameTooLong() { return nameTooLongWords() },
  get nameTaken() { return nameInUse() },
  get urlMissing() { return requiredWords() },
  get textMissing() { return requiredWords() },
  get ruleMissing() { return t("refusal.ruleMissing") },
  get notRemote() { return t("refusal.notRemote") },
  get notManual() { return t("refusal.notManual") },
  get tooManyServers() { return t("refusal.tooManyServers") },
  get alreadyListed() { return t("refusal.alreadyListed") },
  get mixedFormats() { return t("refusal.mixedFormats") },
  get originFixed() { return t("refusal.originFixed") },
  get retentionRange() { return t("refusal.retentionRange") },
  get dnsSettings() { return t("refusal.dnsSettings") },
  get mixedProxySettings() { return t("refusal.mixedProxySettings") },
  get noUsableServers() { return t("refusal.noUsableServers") },
  get unreadableText() { return t("refusal.unreadableText") },
  get badPattern() { return t("refusal.badPattern") },
  get keyRefused() { return UNIFI_TROUBLES.keyRefused.words },
  get notAnswering() { return UNIFI_TROUBLES.notAnswering.words },
  get reservedId() { return t("refusal.reservedId") },
  get gatewayOff() { return t("refusal.gatewayOff") },
  get gatewayBlock() { return t("refusal.gatewayBlock") },
  get osUnavailable() { return t("refusal.osUnavailable") },
  get osTierOff() { return t("refusal.osTierOff") },
  get dropInMissing() { return t("refusal.dropInMissing") },
}

/** What a refusal says: its reason's words, a refused pattern's cause, a refused rule entry's line as Go gives it, the picked tags a
 * bundle lacks, or the daemon's own message for a reason the page doesn't know. */
export function refusalWords(refusal: { readonly reason: string; readonly detail: string | null; readonly message: string; readonly existing?: { readonly name: string } | null }): string {
  if (refusal.reason === "duplicateUrl" && refusal.existing) return t("refusal.alreadyAddedAs", { name: refusal.existing.name })
  if (refusal.reason === "badPattern" && refusal.detail) return refusal.detail.charAt(0).toUpperCase() + refusal.detail.slice(1)
  if ((refusal.reason === "badRuleEntry" || refusal.reason === "fetchFailed") && refusal.detail) return refusal.detail
  if (refusal.reason === "missingTag" && refusal.detail) return t("refusal.notInBundle", { detail: refusal.detail })
  return Object.hasOwn(REFUSAL_WORDS, refusal.reason) ? REFUSAL_WORDS[refusal.reason as keyof typeof REFUSAL_WORDS] : refusal.message
}

/** What a route's refusal says: a route has no filter or servers, so a missing rule asks for a rule. */
export const routeRefusalWords = (refusal: Parameters<typeof refusalWords>[0]): string =>
  (refusal.reason === "ruleMissing" ? t("refusal.routeRuleMissing") : refusalWords(refusal))

/** A toast's why starts small, as each of its endings does ("timed out", "was deleted"), a name such as UniFi kept. */
export const toastWhy = (words: string) => (/^[A-ZА-ЯЁ][a-zа-яё]/.test(words) ? words.charAt(0).toLowerCase() + words.slice(1) : words)

/** Rulesets' trouble, as its entry in the sidebar says it: how many lists need attention, at the worst tone among them. */
export function listsTrouble(lists: readonly MatchSourceView[]): Trouble[] {
  const attention = listsAttention(lists)
  return attention === null ? [] : [{ kind: "lists", tone: attention.tone, words: tp("count.listNeedsAttention", attention.count) }]
}

/** The worst of some troubles, red before amber, each tone's first: what one mark stands for. */
export const worstTrouble = (troubles: readonly Trouble[]): Trouble | null => troubles.find((t) => t.tone === "bad") ?? troubles[0] ?? null

/** The trouble of a kind, for the heading to draw where that fact stands. */
export const troubleOf = (troubles: readonly Trouble[], kind: Trouble["kind"]) => troubles.find((t) => t.kind === kind) ?? null

/** The dot: `rated`, the worst trouble, grey while no server is up, and the reasons its card names; or `first`, a source whose
 * first refresh is running, which has no trouble yet and draws the faint Pending dot. */
export type Dot = { kind: "rated"; rating: Rating; why: string[] } | { kind: "first"; rating: "none"; why: [] }

/** A dot with nothing to say yet, as an entry the page hasn't rated draws. */
export const UNRATED: Dot = { kind: "rated", rating: "none", why: [] }

/** What a dot says: its reasons, which are a source's or group's own and never a server's Unstable or Offline; with none, its
 * rating's word; and Refreshing… while the first refresh runs. */
export const dotWords = (dot: Dot) => (dot.kind === "first" ? t("common.refreshingEllipsis") : dot.why.length > 0 ? dot.why.join(" · ") : RATING_WORDS[dot.rating])

function dotOf(troubles: readonly Trouble[], up: boolean): Dot {
  const why = troubles.map((t) => t.words)
  if (troubles.some((t) => t.tone === "bad")) return { kind: "rated", rating: "bad", why }
  if (troubles.length > 0) return { kind: "rated", rating: "unstable", why }
  return { kind: "rated", rating: up ? "good" : "none", why: [] }
}

/** Whether a slot could take over on this server now. A missing or unsupported one can't, whatever its dot says. */
const isUp = (s: ServerView) => serverStanding(s) === "usable" && rate(s).rating === "good"
const isDown = (s: ServerView) => rate(s).rating === "bad"

/** How far a source's or a rule list's refreshes have come: its first still running, none worked yet and the last failed, or one
 * worked; a pasted one has worked. Of a source's three states with no servers, `first` is the only one that is waiting. */
export type Fetched = "first" | "never" | "worked"

export const fetchedOf = (origin: SourceView["origin"]): Fetched =>
  origin.kind !== "remote" || origin.fetch.updatedAt !== null ? "worked" : origin.fetch.failures === 0 ? "first" : "never"

/** Everything a source's heading says, and the troubles its list entry repeats. `facts` is null for a subscription no refresh has
 * worked for yet and none has read the quota of, whose heading is its name, Refresh and actions. `expiry` and `traffic` are a
 * subscription's, and `traffic` is null once it has expired. `autoOff`: a paused subscription with servers to use, whose failing
 * refreshes are no trouble, since none runs until the owner asks. */
export type Standing = {
  fetched: Fetched
  autoOff: boolean
  facts: { expiry: Expiry | null; traffic: Traffic | null } | null
  refresh: Refresh | null
  troubles: Trouble[]
  dot: Dot
}

type Remote = Extract<SourceView["origin"], { kind: "remote" }>

export function expiryOf(expires: string | null, now: number): Expiry {
  if (expires === null) return { kind: "unreported" }
  const ms = Date.parse(expires) - now
  if (ms <= 0) return { kind: "expired", at: expires, ago: spanOf(-ms) }
  const left = spanOf(ms)
  if (left.unit === "y") return { kind: "far", at: expires }
  return { kind: "expires", at: expires, in: left, soon: left.unit === "m" || left.unit === "h" || (left.unit === "d" && left.n <= EXPIRY_WARN_DAYS) }
}

export function trafficOf({ upload, download, limit, expires, refills, observedAt }: Quota, now: number): Traffic {
  if (upload === null && download === null) return { kind: "unreported" }
  if (!limit) return { kind: "unlimited" }
  const read = observedAt === null ? null : Date.parse(observedAt)
  if (refills !== null && read !== null && Date.parse(refills) <= now && read < Date.parse(refills)) return { kind: "unknown", limit, due: refills, read: spanOf(now - read) }
  const left = Math.max(0, limit - (upload ?? 0) - (download ?? 0))
  const refillMs = refills === null ? 0 : Date.parse(refills) - now
  const beforeExpiry = refills !== null && (expires === null || Date.parse(refills) < Date.parse(expires))
  return {
    kind: "left", left, limit, share: left / limit, upload, download, refills,
    refill: refillMs > 0 && beforeExpiry ? spanOf(refillMs) : null,
    old: read !== null && now - read > READING_OLD_MS ? spanOf(now - read) : null,
  }
}

/** Whether a subscription has expired, as its heading says it: only once a refresh worked or read its quota. */
export function isExpired(source: SourceView, now: number): boolean {
  if (source.origin.kind !== "remote") return false
  const { quota } = source.origin.provider
  return (fetchedOf(source.origin) === "worked" || quota.observedAt !== null) && expiryOf(quota.expires, now).kind === "expired"
}

const refreshOf = ({ fetch }: Remote, now: number): Refresh => {
  if (fetch.failures === 0) return { failing: false, at: fetch.checkedAt }
  const permanent = !isTransientRefresh(fetch.failureCode)
  const stale = fetch.updatedAt !== null && now - Date.parse(fetch.updatedAt) > DAY
  const persistent = permanent || fetch.updatedAt === null || fetch.failures >= REFRESH_PERSIST_FAILURES || (fetch.failures >= 2 && stale)
  return persistent ? { failing: true, code: fetch.failureCode } : { failing: false, at: fetch.checkedAt }
}

/** A source as its heading, its list entry and its Exit option say it, from its servers and its week's analytics. Its dot is its
 * own troubles alone: no first choice, since the heading speaks of none. `servers` is null until the server list is read, and
 * `week` until the week is; until then neither counts them. While its first refresh runs it has no trouble and its dot is Pending.
 * A refresh that failed before any worked says so once, as Initial refresh failed. An expired subscription says so once: its servers
 * going down or away and its refreshes failing follow from it, so neither is a trouble. A paused one with servers to use has no
 * refresh trouble: its last refresh's failure stays in `refresh`, for Refresh's card. */
export function standingOf(
  source: SourceView,
  servers: readonly ServerView[] | null,
  week: Pick<Week, "failovers" | "inUse"> | number | null,
  now = Date.now(),
): Standing {
  const present = (servers ?? []).filter((s) => s.presence === "present")
  const remote = source.origin.kind === "remote" ? source.origin : null
  const fetched = fetchedOf(source.origin)
  const expiry = remote && expiryOf(remote.provider.quota.expires, now)
  const read = remote !== null && remote.provider.quota.observedAt !== null
  const facts: Standing["facts"] = fetched !== "worked" && !read ? null : {
    expiry,
    traffic: remote && expiry?.kind !== "expired" ? trafficOf(remote.provider.quota, now) : null,
  }
  const expired = facts?.expiry?.kind === "expired"
  const initial = fetched === "never" && !expired
  const autoOff = remote !== null && remote.paused && fetched === "worked" && (present.length > 0 || source.resolved.length > 0)
  const refresh = remote && refreshOf(remote, now)
  const missing = (servers ?? []).filter((s) => s.presence === "missing").length
  const weekSummary = typeof week === "number" ? null : week
  const troubles = troublesOf({
    initial,
    servers: expired || initial || fetched === "first" || servers === null ? null : { listed: present.length, up: present.filter(isUp).length, down: present.filter(isDown).length, missing },
    expiry: facts?.expiry ?? null, traffic: facts?.traffic ?? null,
    failovers: typeof week === "number" ? week : null,
    ...(typeof week !== "number" ? { week: weekSummary } : {}),
    refresh: expired || initial || autoOff ? null : refresh,
  })
  return { fetched, autoOff, facts, refresh, troubles, dot: fetched === "first" ? { kind: "first", rating: "none", why: [] } : dotOf(troubles, present.some(isUp)) }
}

/** How a set of ratings adds up: the highest of them. */
export const WORSE: Record<Rating, number> = { none: 0, good: 1, unstable: 2, bad: 3 }

export type GroupState = { first: ServerView | undefined; up: number; total: number; troubles: Trouble[] } & Extract<Dot, { kind: "rated" }>

/** A group as a slot on it would find it: how many servers could take over now, whether all are down, failovers, and the server
 * a slot gets, which is its first row. The dot is that row's rating, Unchecked included, unless the group's own trouble is worse;
 * one it takes of that row says so, "First choice: Offline · Not responding", so the group never reads as Offline itself. `troubles`
 * are its own, for its list entry. `servers` is null until the server list is read, and until then the group has no servers trouble. */
export function groupState(group: Pick<GroupView, "resolved" | "firstChoice" | "moves7d">, servers: Map<LineageId, ServerView> | null): GroupState {
  const members = group.resolved.flatMap((id) => { const s = servers?.get(id); return s ? [s] : [] })
  const up = members.filter(isUp).length
  const total = group.resolved.length
  const first = group.firstChoice ? servers?.get(group.firstChoice) : undefined
  const troubles = troublesOf({
    initial: false,
    servers: servers && { listed: total, up, down: members.filter(isDown).length, missing: 0 },
    expiry: null, traffic: null, failovers: group.moves7d, refresh: null,
  })
  const own: Extract<Dot, { kind: "rated" }> = { kind: "rated", rating: troubles.some((t) => t.tone === "bad") ? "bad" : troubles.length > 0 ? "unstable" : "none", why: troubles.map((t) => t.words) }
  const row = first ? rate(first) : null
  const ownWins = row && WORSE[own.rating] > WORSE.good && WORSE[own.rating] >= WORSE[row.rating]
  const firstWhy = row && (row.rating === "good" && row.why.length === 0 ? [] : [t("trouble.firstChoice", { state: [RATING_WORDS[row.rating], ...row.why].join(" · ") })])
  const judged = !row || ownWins ? own : { kind: "rated" as const, rating: row.rating, why: [...own.why, ...(firstWhy ?? [])] }
  return { first, up, total, ...judged, troubles }
}

/** Six hours of one local day, from 00, 06, 12 or 18 by its clock to the next, an hour short or long where the clocks change in
 * it: its failovers and how long the source was in use in it, in ms. A place that ended before the source was added, or that
 * starts after the read, holds nothing. */
export type Place = { start: number; end: number; failovers: number; inUse: number }

/** A stretch of quarter hours in use, from the first one's start to the last one's end, or to the read in the quarter hour in
 * progress. */
export type UseRun = { from: number; to: number }

/** The source's seven local days, today last, from the analytics of its servers, as the read answered at `at` has them: nothing
 * after `at` is drawn or counted. A quarter hour is in use when any of the source's servers served in it, so `inUse` is wall time,
 * a quarter hour two servers served counted once. `used` is how many days it was in use, `counted` how many have come since it
 * was added, and `failovers` how many its places hold. */
export type Week = {
  at: number
  days: { start: number; end: number }[]
  places: Place[]
  runs: UseRun[]
  inUse: number
  used: number
  counted: number
  failovers: number
}

const midnight = (t: number) => { const d = new Date(t); d.setHours(0, 0, 0, 0); return d.getTime() }
const daysBefore = (t: number, n: number) => { const d = new Date(t); d.setDate(d.getDate() - n); return d.getTime() }
const daysAfter = (t: number, n: number) => daysBefore(t, -n)

/** The seven days' local midnights, oldest first. */
export function weekStarts(now = Date.now()): number[] {
  const today = midnight(now)
  return [6, 5, 4, 3, 2, 1, 0].map((n) => daysBefore(today, n))
}

/** The local hours a day's places start at. */
const PLACE_HOURS = [0, 6, 12, 18]

/** Where a day's places start and its last ends: its 00, 06, 12 and 18 by the local clock, then the next day's midnight. */
const edgesOf = (day: number) => [...PLACE_HOURS.map((h) => new Date(day).setHours(h, 0, 0, 0)), daysAfter(day, 1)]

/** The analytics' step. The daemon starts each step at a multiple of it since 1970, and every zone's clock hours fall on one, so
 * a step lies inside one place. */
const STEP = 900
const STEP_MS = STEP * 1000

/** The read behind every source's week, all sources at once and each summed over its servers by the daemon, so the list and each
 * heading count the same failovers: steps from the first of its days to the end of the place now is in, so its key stays the same
 * within a place. */
export function weekRead(now = Date.now()): SourceQuery {
  const to = edgesOf(midnight(now)).find((e) => e > now) ?? now
  return { from: new Date(weekStarts(now)[0]).toISOString(), to: new Date(to).toISOString(), bucketSeconds: STEP }
}

/** One source's week from the read of every source's, answered at `at`. A source whose added time isn't known counts the whole
 * week. */
export function weekOf(buckets: readonly SourceBucket[], { id, addedAt }: Pick<SourceView, "id" | "addedAt">, at: number): Week {
  const days = weekStarts(at).map((start) => ({ start, end: daysAfter(start, 1) }))
  const added = addedAt === null ? null : Date.parse(addedAt)
  const places: Place[] = days.flatMap(({ start }) => {
    const edges = edgesOf(start)
    return PLACE_HOURS.map((_, i) => ({ start: edges[i], end: edges[i + 1], failovers: 0, inUse: 0 }))
  })
  const counts = (p: Place) => p.start < at && (added === null || p.end > added)
  const used = new Set<number>()
  for (const b of buckets) {
    const step = Date.parse(b.start)
    const place = b.source === id && step < at && places.find((p) => p.start <= step && step < p.end)
    if (!place || !counts(place)) continue
    place.failovers += b.forcedSwitchAways
    if (b.servedSeconds > 0) used.add(step)
  }
  const runs: UseRun[] = []
  for (const step of [...used].toSorted((a, b) => a - b)) {
    const to = Math.min(step + STEP_MS, at)
    const place = places.find((p) => p.start <= step && step < p.end)
    if (place) place.inUse += to - step
    const last = runs.at(-1)
    if (last?.to === step) last.to = to
    else runs.push({ from: step, to })
  }
  const inDay = (day: Week["days"][number]) => places.filter((p) => p.start >= day.start && p.start < day.end)
  const come = days.filter((day) => inDay(day).some(counts))
  return {
    at, days, places, runs,
    inUse: places.reduce((n, p) => n + p.inUse, 0),
    used: come.filter((day) => inDay(day).some((p) => p.inUse > 0)).length,
    counted: come.length,
    failovers: places.reduce((n, p) => n + p.failovers, 0),
  }
}

/** A mark's left and right edge in px. */
export type Edges = { x0: number; x1: number }

/** Where a week's marks stand across `width` px, its seven days `gap` px apart, each edge on a whole pixel: each day's line, ending
 * at the read today; each run's piece in each day it touches, at least a pixel wide; each failover at the middle of the part of
 * its place that has come; each place that has started, for its hover; and the middle of each whole day, for its letter. */
export function weekLayout(week: Week, width: number, gap: number) {
  const span = (width - 6 * gap) / 7
  const x = (d: number, t: number) => { const { start, end } = week.days[d]; return Math.round(d * (span + gap) + ((t - start) / (end - start)) * span) }
  const dayOf = (t: number) => week.days.findIndex((day) => day.start <= t && t < day.end)
  const days: Edges[] = week.days.map((day, d) => ({ x0: x(d, day.start), x1: x(d, Math.min(day.end, week.at)) }))
  const runs: Edges[] = week.runs.flatMap((run) => week.days.flatMap((day, d) => {
    if (run.to <= day.start || run.from >= day.end) return []
    const x0 = x(d, Math.max(run.from, day.start))
    return [{ x0, x1: Math.max(x0 + 1, x(d, Math.min(run.to, day.end))) }]
  }))
  const started = week.places.filter((p) => p.start < week.at)
  const shown = (p: Place) => ({ start: p.start, end: Math.min(p.end, week.at) })
  return {
    days,
    runs,
    failovers: started.filter((p) => p.failovers > 0).map((p) => { const { start, end } = shown(p); return x(dayOf(start), (start + end) / 2) }),
    places: started.map((place) => ({ place, x0: x(dayOf(place.start), place.start), x1: x(dayOf(place.start), shown(place).end) })),
    letters: week.days.map((_, d) => d * (span + gap) + span / 2),
  }
}

/** The week as a screen reader hears it: "2 failovers in the last 7 days, in use on 6 of them". */
export function weekSpoken({ used, counted: days, failovers }: Pick<Week, "used" | "counted" | "failovers">): string {
  const when = days === 1 ? t("trouble.weekToday") : t("trouble.weekLastDays", { days })
  const use = used === 0 ? t("trouble.weekNotInUse") : days === 1 ? t("trouble.weekInUse") : t("trouble.weekInUseOn", { used })
  return `${failovers === 0 ? t("trouble.noFailovers") : tp("count.failover", failovers)} ${when}, ${use}`
}

/** When a failing source's refresh last worked, as far as the daemon's reads prove it: at a time, before one, or never. */
export type LastWorked = { kind: "at" | "before"; at: number } | { kind: "never" } | null

/** When a refresh last worked, from the refreshes the daemon sent and its fetch state. The refreshes are its newest 50 of those it
 * keeps, and it deletes them past its retention, so only a refresh that worked among them gives the time. Otherwise one last
 * worked before both the oldest sent and `checkedAt`, its last try. */
export function lastWorked(refreshes: readonly RefreshEvent[], { checkedAt, updatedAt }: Remote["fetch"]): LastWorked {
  const worked = refreshes.find((r) => r.outcome !== "failed")
  if (worked) return { kind: "at", at: Date.parse(worked.at) }
  const tries = [refreshes.at(-1)?.at, checkedAt].flatMap((t) => (t ? [Date.parse(t)] : []))
  return updatedAt === null ? { kind: "never" } : tries.length > 0 ? { kind: "before", at: Math.min(...tries) } : null
}

/** When a failing refresh last worked, as its Last worked row draws it and as a screen reader hears it after the row's name. */
export type WorkedMark = { shown: string; heard: string }

/** When a failing refresh last worked: a dash if never or not known, each heard as what it is. A bound under a minute says
 * nothing the reason doesn't, so it waits for the minute. */
export function workedMark(lastWorked: LastWorked, now = Date.now()): WorkedMark {
  const over = lastWorked?.kind === "before" ? spanUnder(now - lastWorked.at) : null
  const exact = lastWorked?.kind === "at" ? spanOf(Math.max(0, now - lastWorked.at)) : null
  return exact ? { shown: t("trouble.workedAgo", { span: spanWords(exact) }), heard: t("trouble.workedAgo", { span: spanSpoken(exact) }) }
    : over ? { shown: t("trouble.workedOverShown", { span: spanWords(over) }), heard: t("trouble.workedOverHeard", { span: spanSpoken(over) }) }
    : lastWorked?.kind === "never" ? { shown: "—", heard: t("trouble.workedNever") }
    : { shown: "—", heard: t("trouble.workedUnknown") }
}
