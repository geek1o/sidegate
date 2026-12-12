/* A route's page: its rules and Everything else, one draft saved by one Save under one If-Match, and its name, which a stored route
 * renames at once apart from that draft. Its search finds words in the rules, and tests a domain or an IPv4 address against the
 * draft, drawing where it goes on the rows themselves. */
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { useLocation, useNavigate, useParams, useSearchParams } from "react-router"
import { closestCenter, DndContext, KeyboardSensor, PointerSensor, TouchSensor, useSensor, useSensors, type Announcements, type CollisionDetection, type DragEndEvent, type Modifier, type UniqueIdentifier } from "@dnd-kit/core"
import { SortableContext, sortableKeyboardCoordinates, verticalListSortingStrategy } from "@dnd-kit/sortable"
import { CornerDownRightIcon, InfoIcon, PlusIcon } from "lucide-react"
import { FieldError } from "@/components/ui/field"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Fact, TextLink } from "@/components/card"
import { DraftActions, DraftBar, NoAnswerRetry } from "@/components/commit"
import { DeleteButton, DeleteDialog } from "@/components/delete-dialog"
import { LeaveDialog, useLeaveBlocker } from "@/components/discard-dialog"
import { ExitMenu } from "@/components/exit-menu"
import { DialogDrafts } from "@/components/form-dialog"
import { EntityMark, UsedBy } from "@/components/entity"
import { NAME_REFUSALS, NameEdit } from "@/components/name-edit"
import { HEADING_STACK, Loaded, useRead, type Read } from "@/components/page"
import { bodyOf, drawnOf, matchless, missingOf, ruleHas, type DraftRule, type Drawn, type RouteDraft } from "@/components/route-draft"
import { RouteSegment, useRouteFacts } from "@/components/route-line"
import { CARD, CONTROLS, DIM, DOWN, EXIT_WIDTH, ExitLead, HEADER, LATENCY, LEAD, MATCHES, NarrowExitLead, RIGHT, RuleCard, WON, WON_DOWN, type RuleSearch } from "@/components/rule-card"
import type { Pin } from "@/components/rule-input"
import { SearchField } from "@/components/search-field"
import { NotFound } from "@/components/slot-board"
import { Quiet, TONE_TEXT, ToneNote } from "@/components/status"
import { actions, newId, testFailedWords, type ItemWay } from "@/lib/api"
import { counted, listed } from "@/lib/format"
import { focusQuietly } from "@/lib/focus"
import { rate } from "@/lib/health"
import { t } from "@/lib/i18n"
import { FAULT_WORDS, freeName, looksLikeDestination, nameTooLong, profileDefault, profileRules, refKey } from "@/lib/lists"
import { serversRead, stateRead, useMatch, useServerIndex, useSettled } from "@/lib/queries"
import { MAX_NAME_LENGTH, MAX_RULES, type Exit, type LeafExit, type RouteInput, type RouteView, type RuleId, type ServerView, type SliceRef, type View } from "@/lib/schema"
import { defaultRoute, exitSegment, exitWords, FROM_PROFILE, ownerOf, routeAt, routeLine, routeTroubles, routeUses, RULE_PARAM, ruleRoute, sameExit, toRuleInput, type ExitSegment, type Route, type RouteLine } from "@/lib/slots"
import { nameInUse, nameTooLongWords, refusalWords, routeRefusalWords } from "@/lib/troubles"
import { isPending, useControl, useForm } from "@/lib/use-write"
import type { Form, Refusal } from "@/lib/write"
import { cn } from "@/lib/utils"

type Servers = Map<ServerView["id"], ServerView>
type FormOf = ReturnType<typeof useForm<RouteDraft, RouteInput, RouteView, ItemWay>>

/** Whether another route already holds `name`, in any casing. */
const nameTaken = (name: string, routes: readonly RouteView[], except?: RouteView["id"]) => {
  const key = name.trim().toLowerCase()
  return key !== "" && routes.some((r) => r.id !== except && r.name.trim().toLowerCase() === key)
}

const blankRule = (): DraftRule => ({ key: newId(), id: null, inline: [], refs: [], exit: null })

/** What a refusal pinned to a rule says by the item it names: an entry of the rule's own by why it is none. */
const pinWords = (refusal: Refusal) => (refusal.pinned?.fault ? FAULT_WORDS[refusal.pinned.fault] : refusalWords(refusal))

/** What first focuses after a leave is called off: Save or Create, else the name's pencil or field. */
const firstEnabled = (...at: (HTMLElement | null | undefined)[]) => at.find((el) => el != null && !el.matches(":disabled, [aria-disabled=true]")) ?? null

/** What an Exit would do with no slot carrying the route as the page shows it: a pool's first choice, its flag and ping, as a live
 * one's segment draws it; one server's ping; No servers or Offline; nothing for Direct and Block, or a server not read yet. */
function previewSegment(exit: Exit, view: View, servers: Servers): ExitSegment | null {
  const on = (server: ServerView | undefined) => (server === undefined ? null : { kind: "on" as const, server, lastKnown: false })
  if (exit.kind === "server") {
    const server = servers.get(exit.server)
    if (server === undefined) return null
    return rate(server).rating === "bad" ? { kind: "offline" } : { kind: "server", line: on(server) as Extract<RouteLine, { kind: "on" }> }
  }
  const owner = ownerOf(exit, view)
  if (owner === null) return null
  if (owner.view.resolved.length === 0) return { kind: "noServers", exit: owner.exit }
  const up = owner.view.resolved.some((id) => { const s = servers.get(id); return s !== undefined && rate(s).rating !== "bad" })
  if (!up && servers.size > 0) return { kind: "offline" }
  const first = "firstChoice" in owner.view ? (owner.view as { firstChoice: ServerView["id"] | null }).firstChoice : null
  const line = on(first === null ? undefined : servers.get(first))
  return line === null ? null : { kind: "pool", line }
}

/** A segment that says its Exit can carry nothing now. */
const isDown = (segment: ExitSegment | null) => segment !== null && (segment.kind === "offline" || segment.kind === "noServers"
  || ((segment.kind === "pool" || segment.kind === "server") && segment.line.kind === "failed"))

/** The stored route's rename: a single control of its own, as a group's is, over the route as stored, carrying none of the draft. */
type Rename = { shown: string; start: string; pending: boolean; waits: boolean; refusal: Refusal | null; onCommit: (name: string, canDraw: () => boolean) => void }

/** The route's editor, a stored one's and a new one's alike: the heading with its name, the search, the rules and Everything else,
 * and the bar that saves or discards the draft. A stored route's name renames at once (`rename`); a new one's joins Create. */
/** A dragged rule moves only up and down, and never past the first rule or the last: not into the search above, nor Add rule below. */
const inRules: Modifier = ({ transform, draggingNodeRect, containerNodeRect }) => {
  if (!draggingNodeRect || !containerNodeRect) return { ...transform, x: 0 }
  const y = Math.min(Math.max(transform.y, containerNodeRect.top - draggingNodeRect.top), containerNodeRect.bottom - draggingNodeRect.bottom)
  return { ...transform, x: 0, y }
}
const RULE_MODIFIERS = [inRules]

/** Vertical list collision: on pointer/touch drags pick the rule at `pointerCoordinates.y` (clamped to the first rule above the
 * list and the last rule below it), so dragging a tall card onto a short last rule never snaps back to the rule above it when
 * `inRules` clamps the card's rect. Keyboard drags have no pointer and keep `closestCenter`. */
const ruleCollision: CollisionDetection = (args) => {
  const { pointerCoordinates, droppableContainers, droppableRects } = args
  if (!pointerCoordinates) return closestCenter(args)
  const y = pointerCoordinates.y
  const measured = droppableContainers.flatMap((container) => {
    const r = droppableRects.get(container.id)
    return r ? [{ id: container.id, container, top: r.top, bottom: r.bottom, mid: r.top + r.height / 2 }] : []
  })
  if (measured.length === 0) return closestCenter(args)
  measured.sort((a, b) => a.top - b.top)
  const hit = measured.reduce((best, cur) => {
    if (y >= cur.top && y <= cur.bottom) return cur
    if (y >= best.top && y <= best.bottom) return best
    return Math.abs(y - cur.mid) < Math.abs(y - best.mid) ? cur : best
  }, measured[0]!)
  return [{ id: hit.id, data: { droppableContainer: hit.container, value: Math.abs(y - hit.mid) } }]
}

function RouteEditor({ view, servers, list, stored, form, out, saving, rename, onCancel, onDelete }: {
  view: View; servers: Servers; list: Read<unknown>; stored: RouteView | null; form: FormOf; out: boolean; saving: boolean
  rename: Rename | null; onCancel: () => void; onDelete: (() => void) | null
}) {
  const isNew = stored === null
  const { name, rules, default: defaultExit } = form.shown
  const edit = (patch: Partial<RouteDraft>) => form.edit(patch)
  const setRules = (next: readonly DraftRule[]) => edit({ rules: next })
  const changeRule = (key: string, patch: Partial<DraftRule>) => setRules(rules.map((r) => (r.key === key ? { ...r, ...patch } : r)))
  /* A rule the address names (`?rule=<id>`, from a list's Used by) is scrolled to and focused as the page opens. */
  const named = useSearchParams()[0].get(RULE_PARAM)
  const [linked] = useState(() => (named === null ? null : rules.find((r) => r.id === named) ?? null))
  /* The rule whose match popover is open, by key: one added opens on its own, as does one Save is missing a match of. */
  const [editing, setEditing] = useState<string | null>(null)
  const box = useRef<HTMLDivElement>(null)
  const saveButton = useRef<HTMLButtonElement>(null)
  const heading = useRef<HTMLDivElement>(null)
  const fallback = useRef<HTMLElement>(null)
  /* A new route's name as typed in its open field, null while it is closed: what Create and leaving go by, as a new group's Create
   * does. A Cancel draws the name afresh. */
  const [typing, setTyping] = useState<string | null>(null)
  const typedName = isNew ? typing ?? name : name

  /* The search: words found in the rules at once, and a domain or an address tested against the draft once typing settles or on Enter. */
  const [search, setSearch] = useState("")
  const q = search.trim()
  const settled = useSettled(q, 350)
  const [entered, setEntered] = useState<string | null>(null)
  const destination = entered === q ? q : settled === q ? q : ""
  const testing = destination !== "" && looksLikeDestination(destination)
  const match = useMatch(testing ? { query: destination, draft: { rules: rules.map((r) => ({ ...(r.id && { id: r.id }), inline: [...r.inline], refs: [...r.refs] })) } } : null)
  const drawn: Drawn | null = testing && match.data ? drawnOf(match.data, rules) : null
  const matchError = testing && match.isError ? match.error : null
  /* A destination still settling or on its way draws nothing: no rule dims and Everything else wins nothing until its answer lands. */
  const pending = looksLikeDestination(q) && matchError === null && (!testing || match.data === undefined)

  const users = stored ? routeUses(stored, view, servers) : []
  /* A ruleset's trouble is told on its own chip, tinted with a warning sign; the heading keeps only what the Exit does wrong. The list
   * beside the page still tells them all, so a route with one shows before it is opened. */
  const troubles = stored ? routeTroubles(stored, view).filter((t) => t.kind !== "lists") : []
  const troubleTone = troubles.some((t) => t.tone === "bad") ? "bad" : "warn"
  const present = stored ? view.slots.filter((s) => s.exit.kind === "route" && s.exit.route === stored.id && s.unifi.client === "present") : []
  /* A rule's live state is the first client UniFi has on the route, while the draft holds the rule as stored. */
  const live = present[0] ?? null
  const factsOf = useRouteFacts(view, servers, list)
  /* An owner is empty by its members, whatever its troubles say: a full pool whose servers all failed is Offline, not empty. */
  const emptyOwner = (exit: Exit) => ownerOf(exit, view)?.view.resolved.length === 0
  /* What an Exit does now: the live route's segment while a slot carries it as the page shows it, After save for one the draft
   * changed, else what it would do. */
  const segmentOf = (exit: Exit | null, route: Route | null, edited: boolean): { node: ReactNode; down: boolean } => {
    if (exit === null) return { node: null, down: false }
    if (edited && exit.kind !== "direct" && exit.kind !== "block") return { node: <Quiet>{t("route.afterSave")}</Quiet>, down: false }
    const now = route && exitSegment(exit, { empty: emptyOwner(exit), line: routeLine(route, factsOf(route)) })
    const segment = now && now.kind !== "none" ? now : previewSegment(exit, view, servers)
    return segment === null ? { node: null, down: false } : { node: <RouteSegment segment={segment} exit={exit} view={view} servers={servers} className={SEGMENT} />, down: isDown(segment) }
  }
  const segments = rules.map((rule) => {
    const storedRule = stored?.rules.find((r) => r.id === rule.id)
    const sameExitAsStored = storedRule !== undefined && rule.exit !== null && sameExit(storedRule.exit, rule.exit)
    const slotRule = sameExitAsStored && live ? live.rules.find((r) => r.id === rule.id) : undefined
    return segmentOf(rule.exit, live && slotRule ? ruleRoute(live, slotRule) : null, !isNew && !sameExitAsStored)
  })
  const defSame = stored !== null && defaultExit !== null && sameExit(stored.default, defaultExit)
  const defSegment = segmentOf(defaultExit, live && defSame ? defaultRoute(live, view.routes) : null, !isNew && !defSame)

  /* What the daemon refused of the last Save: a new route's name field says a name's refusal, a rule a refusal it pinned there, the
   * bar the rest. */
  const refusal = form.refusal
  const pinnedAt = refusal?.pinned?.ruleIndex ?? null
  const nameRefused = isNew && refusal !== null && NAME_REFUSALS.has(refusal.reason) ? refusalWords(refusal) : null
  /* The name's field draws why it can't be saved; Create only waits for it. */
  const nameBlocked = isNew && (typedName.trim() === "" || nameTooLong(typedName) || nameTaken(typedName, view.routes) || nameRefused !== null)
  const barRefusal = refusal !== null && pinnedAt === null && nameRefused === null ? routeRefusalWords(refusal) : null
  const pinOf = (i: number): Pin | null => {
    if (refusal === null || pinnedAt !== i) return null
    const { entryIndex, ref } = refusal.pinned ?? {}
    return { ...(entryIndex !== undefined && { entryIndex }), ...(ref !== undefined && { ref: ref as Pin["ref"] & object }), words: pinWords(refusal) }
  }
  /* A refusal pinned to a rule opens its matches, where it names the item. */
  const [heard, setHeard] = useState(refusal)
  if (heard !== refusal) {
    setHeard(refusal)
    const at = pinnedAt === null ? undefined : rules[pinnedAt]
    if (at) setEditing(at.key)
  }

  const searchOf = (rule: DraftRule, i: number): RuleSearch | null => {
    if (q === "" || pending) return null
    const verdict = drawn?.rules[i] ?? null
    const found = ruleHas(rule, view.lists, q)
    return { words: q, verdict, dim: verdict ? verdict.state === "missed" : !testing && !found, down: segments[i]?.down ?? false }
  }
  /* An address tested may meet a domain rule above its winner first on TCP, which a quiet note beside the search says. */
  const winner = drawn?.winner ?? null
  const earlier = drawn?.kind === "ipv4" && winner !== null ? drawn.earlierOtherKind.find((x) => x < winner) : undefined
  useEffect(() => {
    if (linked === null) return
    const card = box.current?.querySelector<HTMLElement>(`[data-rule="${CSS.escape(linked.key)}"]`)
    if (!card) return
    card.scrollIntoView({ block: "center" })
    focusQuietly(card)
  }, [linked])

  const full = rules.length >= MAX_RULES
  const addRule = (direct = false) => {
    if (out || full) return
    const rule = blankRule()
    setEditing(rule.key)
    setRules(direct ? [{ ...rule, exit: { kind: "direct" } }, ...rules] : [...rules, rule])
  }
  const moveRule = (from: number, to: number) => {
    if (out || to === from || to < 0 || to >= rules.length) return
    setRules(rules.toSpliced(from, 1).toSpliced(to, 0, rules[from] as DraftRule))
  }
  const moveRef = (fromIndex: number, toKey: string, ref: SliceRef) => {
    if (out) return
    const donor = rules[fromIndex]
    if (!donor || donor.key === toKey) return
    const key = refKey(ref)
    const fromKey = donor.key
    setRules(rules.map((r) => {
      if (r.key === fromKey) return { ...r, refs: r.refs.filter((x) => refKey(x) !== key) }
      if (r.key === toKey) return { ...r, refs: r.refs.some((x) => refKey(x) === key) ? r.refs : [...r.refs, ref] }
      return r
    }))
  }
  const removeRule = (i: number) => {
    if (out) return
    setRules(rules.toSpliced(i, 1))
  }
  /* A removed rule's control had the keys: Add rule takes them, so they never drop to the page. Only a removal: the page opening
   * leaves the keys where the shell puts them. */
  const ruleCount = useRef(rules.length)
  useLayoutEffect(() => {
    const removed = rules.length < ruleCount.current
    ruleCount.current = rules.length
    if (removed && document.activeElement === document.body) box.current?.querySelector<HTMLElement>("[data-add-rule]")?.focus({ preventScroll: true })
  }, [rules.length])

  const sensors = useSensors(
    useSensor(PointerSensor),
    useSensor(TouchSensor, { activationConstraint: { delay: 150, tolerance: 5 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  )
  const ruleKeys = useMemo(() => rules.map((r) => r.key), [rules])
  const at = (id: UniqueIdentifier) => ruleKeys.indexOf(String(id))
  /* Reordering moves a rule from above the scroll anchor to below it, which makes Chromium's scroll anchoring and WebKit's
   * layout shift jump `[data-scroller].scrollTop` upward by the moved rule's height. Lock the scroll offset across a pointer drop. */
  const dropScroll = useRef<number | null>(null)
  const dropped = ({ active, over, activatorEvent }: DragEndEvent) => {
    if (!over || active.id === over.id) return
    const scroller = box.current?.closest<HTMLElement>("[data-scroller]")
    if (scroller && !(activatorEvent instanceof KeyboardEvent)) dropScroll.current = scroller.scrollTop
    moveRule(at(active.id), at(over.id))
  }
  useLayoutEffect(() => {
    const saved = dropScroll.current
    if (saved === null) return
    dropScroll.current = null
    const scroller = box.current?.closest<HTMLElement>("[data-scroller]")
    if (scroller) scroller.scrollTop = saved
  }, [rules])
  const accessibility = useMemo<{ announcements: Announcements }>(() => {
    const place = (id: UniqueIdentifier) => ruleKeys.indexOf(String(id)) + 1
    return {
      announcements: {
        onDragStart: ({ active }) => t("route.dnd.pickedUp", { n: place(active.id) }),
        onDragOver: ({ active, over }) => (over ? t("route.dnd.over", { n: place(active.id), over: place(over.id), total: ruleKeys.length }) : t("route.dnd.overNone", { n: place(active.id) })),
        onDragEnd: ({ active, over }) => (over ? t("route.dnd.droppedAt", { n: place(active.id), over: place(over.id) }) : t("route.dnd.dropped", { n: place(active.id) })),
        onDragCancel: ({ active }) => t("route.dnd.cancelled", { n: place(active.id) }),
      },
    }
  }, [ruleKeys])

  const missing = missingOf(form.shown)
  /* A Save or Create pressed while a rule is incomplete, until none is: it cues every incomplete rule. */
  const [tried, setTried] = useState(false)
  if (tried && missing === null) setTried(false)
  /* Every incomplete control says so at once, on a new route as on a stored one: a rule's empty match box and unset Exit, and
   * Everything else's unset Exit (`key` null). Only a rule whose matches are open waits, until a Save is pressed; each clears once filled. */
  const cued = (key: string | null) => missing !== null && (tried || key === null || editing !== key)
  const nameTyped = typedName !== name
  const canSave = (isNew || form.dirty) && !out && !nameBlocked && rules.length > 0
  /* Create takes the name as typed in its open field, as Enter would. An incomplete rule takes the press instead: it opens. */
  const save = () => {
    if (!canSave) return
    if (missing !== null) {
      setTried(true)
      toMissing()
      return
    }
    if (nameTyped) edit({ name: typedName.trim() })
    if (form.retries) form.retry()
    else form.press()
  }
  const toMissing = () => {
    if (missing === null) return
    const rule = missing.at === "default" ? null : rules[missing.at] as DraftRule
    const card = rule ? box.current?.querySelector<HTMLElement>(`[data-rule="${CSS.escape(rule.key)}"]`) : fallback.current
    card?.scrollIntoView({ block: "nearest" })
    if (rule && missing.what === "matches") setEditing(rule.key)
    else {
      const exit = card?.querySelector<HTMLElement>("[role=combobox]")
      exit?.focus({ preventScroll: true })
      exit?.click()
    }
  }
  const discard = () => {
    setTried(false)
    if (isNew) onCancel()
    else form.discard()
  }

  const page = useLeaveBlocker({
    leaves: (current, next) => (isNew ? (form.dirty || nameTyped) && !out : form.dirty || saving) && current.pathname !== next.pathname,
    exempt: (next) => isNew && form.made !== null && next.pathname === routeAt(form.made),
  })
  const asks = page.asks && !saving
  useLayoutEffect(() => { if (page.asks && saving) page.blocker.reset?.() }, [page.asks, page.blocker, saving])

  /* A card whose segment says its Exit is down has its fault there, beside the Exit, so the Exit's trigger doesn't again. */
  const exitMenu = (value: LeafExit | null, label: string, down: boolean, onChange: (exit: LeafExit) => void, needs = false) => (
    <ExitMenu value={value} groups={view.groups} servers={servers} sources={view.sources} builtIns={view.builtIns} list={list} label={label} busy={out} align="end" quietTrouble={down}
      className={cn("w-full", needs && "border-warning/60 dark:border-warning/60")} onChange={onChange} />
  )
  const shownName = rename?.shown ?? (name.trim() || t("shell.title.newRoute"))
  const defState = drawn === null ? null : drawn.winner === null ? "won" : "missed"
  const showBar = isNew || form.dirty || saving || form.unheard
  const dimmed = q !== "" && !pending

  return (
    <DialogDrafts.Provider value={page.drafts}>
      <div ref={box} className="flex flex-1 flex-col gap-4" data-control={stored ? actions.route(stored.id).control : undefined}>
        <div className={HEADING_STACK}>
          {/* While the name is typed its trouble makes way for it, and on a narrow page Delete too; matches GroupHeader. */}
          <div ref={heading} data-slot="route-heading" className="group/heading flex min-h-7 min-w-0 items-start gap-2">
            <span aria-hidden className="flex h-7 shrink-0 items-center"><EntityMark kind="route" className="size-4" /></span>
            <span className="flex min-w-0 flex-1 flex-wrap items-start gap-x-3 gap-y-0.5">
              <span className="min-w-0 max-w-[min(100%,24rem)]">
                {rename !== null ? (
                  /* A rename saves at once, and carries none of the rules' edits along. */
                  <NameEdit lines={2} maxLength={MAX_NAME_LENGTH} shown={rename.shown} start={rename.start} pending={rename.pending} waits={rename.waits} refusal={rename.refusal}
                    refuse={(text) => (nameTooLong(text) ? nameTooLongWords() : nameTaken(text, view.routes, stored?.id) ? nameInUse() : null)} onCommit={rename.onCommit} />
                ) : (
                  <NameEdit lines={2} maxLength={MAX_NAME_LENGTH} commit="form" autoOpen shown={name} waits={out} refusal={form.refusal}
                    refuse={(text) => (nameTooLong(text) ? nameTooLongWords() : nameTaken(text, view.routes) ? nameInUse() : null)}
                    onDraft={setTyping} onCommit={(next) => edit({ name: next })} />
                )}
              </span>
              {troubles.length > 0 && (
                <span className={cn("leading-7 group-has-[[data-editing]]/heading:hidden", TONE_TEXT[troubleTone])}>{troubles.map((t) => t.words).join(", ")}</span>
              )}
            </span>
            <span className="flex shrink-0 items-center gap-1.5 @max-row/main:group-has-[[data-editing]]/heading:hidden">
              {onDelete && <DeleteButton name={shownName} disabled={out || (rename?.waits ?? false)} onDelete={onDelete} />}
            </span>
          </div>
          <UsedBy labelled uses={users} />
        </div>

        <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
          <div className="w-full max-w-xl min-w-0 flex-1 basis-64" onKeyDown={(e) => { if (e.key === "Enter") setEntered(q) }}>
            <SearchField value={search} onValueChange={setSearch} label={t("route.searchLabel")} placeholder={t("route.searchPlaceholder")}
              icon={pending ? <Spinner aria-label={t("server.testing")} className="size-3.5" /> : undefined} />
          </div>
          {matchError !== null ? (
            <ToneNote tone="warn" role="status" data-slot="test-status">{testFailedWords(matchError)}</ToneNote>
          ) : earlier !== undefined && <Quiet>{t("route.earlierDomain", { n: earlier + 1 })}</Quiet>}
          {!full && <TextLink aria-disabled={out || undefined} onClick={() => addRule(true)}>
            <PlusIcon className="mr-1 size-4" aria-hidden />{t("route.addDirectException")}
          </TextLink>}
        </div>

        <div className="flex flex-col gap-2">
          {rules.length > 0 && (
            <DndContext sensors={sensors} collisionDetection={ruleCollision} modifiers={RULE_MODIFIERS} onDragEnd={dropped} accessibility={accessibility}>
              <SortableContext items={ruleKeys} strategy={verticalListSortingStrategy}>
                <ol aria-label={t("route.rulesLabel")} className="flex flex-col gap-2 [overflow-anchor:none]">
                  {rules.map((rule, i) => (
                    <RuleCard key={rule.key} rule={rule} n={i + 1} total={rules.length} rules={rules} lists={view.lists} still={out || rules.length < 2} locked={out} needsMatch={cued(rule.key) && matchless(rule)}
                      search={searchOf(rule, i)} pin={pinOf(i)} editing={editing === rule.key} onEditing={(open) => setEditing(open ? rule.key : null)}
                      exit={exitMenu(rule.exit, t("route.exitOfRule", { n: i + 1 }), segments[i]?.down ?? false, (exit) => changeRule(rule.key, { exit }), cued(rule.key) && rule.exit === null)}
                      segment={segments[i]?.node} down={segments[i]?.down ?? false}
                      onChange={(patch) => changeRule(rule.key, patch)} onMoveRef={(ref, fromIndex) => moveRef(fromIndex, rule.key, ref)} onRemove={() => removeRule(i)} onMove={(by) => moveRule(i, i + by)} />
                  ))}
                </ol>
              </SortableContext>
            </DndContext>
          )}

          {full ? (
            <p data-slot="rule-limit" className={cn("bg-muted/50 text-muted-foreground flex min-h-11 w-full items-center justify-center rounded-lg border border-dashed transition-opacity", dimmed && DIM)}>
              {t("route.limitReached", { max: MAX_RULES })}
            </p>
          ) : (
            <button type="button" data-add-rule aria-disabled={out || undefined} onClick={() => addRule()}
              className={cn(ADD_RULE, dimmed && DIM)}>
              <PlusIcon aria-hidden />{t("route.addRule")}
            </button>
          )}

          <section ref={fallback} aria-label={t("delete.everythingElse")} data-match={defState ?? undefined}
            className={cn(CARD, defState === "won" ? (defSegment.down ? WON_DOWN : WON) : [FALLBACK, defSegment.down && DOWN], defState === "missed" && DIM)}>
            <div className={HEADER}>
              <span aria-hidden className={cn(LEAD, "justify-center")}><CornerDownRightIcon className="text-muted-foreground hidden size-3.5 @min-[52rem]/main:block" /></span>
              <div className={cn(MATCHES, "flex min-h-6 min-w-0 items-center px-2 @min-[52rem]/main:min-h-10")}>
                <Fact label={t("delete.everythingElse")} lines={[{ words: t("route.everythingElseAbout") }]} side="top" className="w-fit flex-row items-center gap-1.5 font-medium whitespace-nowrap">
                  <span>{t("delete.everythingElse")}</span>
                  <InfoIcon aria-hidden className="text-muted-foreground/70 size-3.5 shrink-0" />
                </Fact>
              </div>
              <NarrowExitLead />
              <div className={RIGHT}>
                <ExitLead />
                <div className={EXIT_WIDTH}>{exitMenu(defaultExit, stored ? t("route.everythingElseExitOf", { name: stored.name }) : t("route.everythingElseExit"), defSegment.down, (exit) => edit({ default: exit }), cued(null) && defaultExit === null)}</div>
                <span className={LATENCY}>{defSegment.node}</span>
              </div>
              <span aria-hidden className={CONTROLS} />
            </div>
          </section>
        </div>

        {showBar && (
          <DraftBar
            status={(
              <>
                {barRefusal !== null && <FieldError>{barRefusal}</FieldError>}
                {form.unheard && <NoAnswerRetry status={form.failedWith} onRetry={form.retry} />}
                {isNew && rules.length === 0 ? <ToneNote tone="warn">{t("route.addOneToCreate")}</ToneNote>
                  : present.length > 0 && !isNew && missing === null ? <Quiet>{t("route.savingReconnects", { clients: listed(present.map((s) => s.name)) })}</Quiet>
                  : !isNew ? <Quiet>{t("group.unsavedChanges")}</Quiet> : null}
              </>
            )}
            actions={(
              <DraftActions saveRef={saveButton} busy={out} spinning={out} slow={form.slow} canSave={canSave} onDiscard={discard} onSave={save}
                label={isNew ? t("shell.title.newRoute") : t("group.unsavedChanges")}
                {...(isNew ? { discardLabel: t("commit.cancel"), saveLabel: t("commit.create") } : {})} control={stored ? actions.route(stored.id).control : undefined} />
            )} />
        )}

        <LeaveDialog open={asks} name={shownName} blocker={page.blocker} back={() => firstEnabled(saveButton.current, heading.current?.querySelector<HTMLElement>("[data-slot=name-edit] input, [data-slot=name-edit] button"))}
          onDiscard={() => { setTyping(null); form.discard() }} />
      </div>
    </DialogDrafts.Provider>
  )
}

/** What the Exit does now, in its column: a press of its own, as tall as the Exit beside it. */
const SEGMENT = "tap rounded-md px-1.5"

/** Everything else: recessed under the raised rule cards, a grey ground in a light theme; its won tint replaces it whole. */
const FALLBACK = "bg-muted/75 border-border/80 shadow-none dark:bg-muted/40 dark:border-border"

/** Add rule: the full width of the rules, a dashed box as the Dashboard's Add box is. */
const ADD_RULE = "bg-transparent text-foreground/70 border-border hover:bg-muted/60 dark:bg-muted/50 dark:border-muted-foreground/35 dark:hover:bg-muted/80 focus-visible:ring-ring/60 dark:focus-visible:ring-ring/80 inline-flex min-h-11 w-full items-center justify-center gap-1.5 rounded-lg border border-dashed font-medium transition-[color,background-color,opacity] outline-none select-none focus-visible:ring-2 aria-disabled:pointer-events-none aria-disabled:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0"

/** Stored rules keep the page's keys the draft gave them, so a rule added and saved keeps its card, and its open popover, as it lands. */
function useRuleKeys(route: RouteView, drafted: { readonly current: readonly DraftRule[] }) {
  const [keys, setKeys] = useState<ReadonlyMap<RuleId, string>>(new Map())
  const fresh = route.rules.filter((r) => !keys.has(r.id))
  const unsaved = drafted.current.filter((d) => d.id === null)
  if (fresh.length > 0 && unsaved.length > 0) {
    const added = fresh.map((r, i) => [r.id, unsaved[i]?.key ?? r.id] as const)
    setKeys(new Map([...keys, ...added]))
  }
  return (id: RuleId) => keys.get(id) ?? id
}

function draftOf(route: RouteView, keyOf: (id: RuleId) => string): RouteDraft {
  return { name: route.name, default: route.default, rules: route.rules.map((r) => ({ key: keyOf(r.id), id: r.id, inline: r.inline, refs: r.refs, exit: r.exit })) }
}

const print = (view: View, servers: Servers) => (field: keyof RouteDraft, value: RouteDraft[keyof RouteDraft]) => {
  switch (field) {
    case "name": return value as string
    case "default": return t("route.printDefault", { exit: exitWords(value as Exit, view.groups, view.sources, servers, view.routes) })
    case "rules": return counted((value as readonly DraftRule[]).length, "rule")
  }
}

/** A stored route at /routes/:id. */
function StoredRoute({ route, view, servers, list }: { route: RouteView; view: View; servers: Servers; list: Read<unknown> }) {
  const drafted = useRef<readonly DraftRule[]>([])
  const keyOf = useRuleKeys(route, drafted)
  const def: Form<RouteDraft, RouteInput, RouteView, ItemWay> = {
    action: actions.route(route.id),
    way: "save",
    what: route.name,
    blank: draftOf(route, keyOf),
    stored: (data) => {
      const now = (data as View | undefined)?.routes.find((r) => r.id === route.id)
      return now ? { value: draftOf(now, keyOf), revision: now.revision } : null
    },
    body: bodyOf,
    print: print(view, servers),
    pinRevision: route.revision,
    shows: () => true,
    resentWhy: t("source.changedSinceSave"),
    ownsNoAnswer: true,
  }
  const form = useForm(def)
  /* What the draft held as it was last drawn, which names the keys of the rules a Save adds. */
  // oxlint-disable-next-line react-hooks/refs
  drafted.current = form.shown.rules
  const out = form.phase === "out"
  /* The rename is a single control, as a group's is: the name over the route as stored, apart from the draft of its rules, so it
   * changes no rule and reconnects no client. On a conflict the name goes back to what is stored, and Keep mine renames over the
   * route as it is then. A landing moves the draft of the rules on to the route as stored then. */
  const rename = useControl(actions.route(route.id), "rename")
  const bodyOver = (r: RouteView, name: string): RouteInput => ({ name, default: r.default, rules: r.rules.map(toRuleInput) })
  const pressRename = (name: string, canDraw: () => boolean) => rename.press(bodyOver(route, name), {
    what: route.name, precondition: { kind: "replace", revision: route.revision },
    /* A refused name is its field's to draw while the field can, and otherwise its toast's. */
    shows: (refusal) => NAME_REFUSALS.has(refusal.reason) && canDraw(),
    conflict: (data) => {
      const then = (data as View).routes.find((r) => r.id === route.id)
      if (!then) return null
      return { kind: "control", theirs: then.name, mine: name, again: { pressed: bodyOver(then, name), precondition: { kind: "replace", revision: then.revision } } }
    },
  })
  const renaming = isPending(rename.phase)
  const [deleting, setDeleting] = useState(false)
  return (
    <>
      <RouteEditor view={view} servers={servers} list={list} stored={route} form={form} out={out} saving={out && form.way === "save"}
        rename={{ shown: rename.sent?.name || route.name, start: route.name, pending: renaming && rename.way === "rename", waits: renaming || out, refusal: rename.refusal, onCommit: pressRename }}
        onCancel={() => form.discard()} onDelete={() => setDeleting(true)} />
      {deleting && <DeleteDialog doomed={{ kind: "route", route }} view={view} servers={servers} list={list} onClose={() => setDeleting(false)} />}
    </>
  )
}

/** A new route at /route/new, of a routing profile at `?fromProfile=<list id>`: one blank rule to fill, or a rule of each of the
 * profile's actions in its order and Everything else its default, Block and Direct taken and a proxy's Exit the owner's to pick. */
function NewRoute({ view, servers, list, from }: { view: View; servers: Servers; list: Read<unknown>; from: string | null }) {
  const navigate = useNavigate()
  const location = useLocation()
  const [opening] = useState(() => newId())
  const [blank] = useState<RouteDraft>(() => {
    const profile = from === null ? undefined : view.lists.find((l) => l.id === from)
    const seeded = profile ? profileRules(profile).slice(0, MAX_RULES).map((r): DraftRule => ({ ...blankRule(), refs: r.refs, exit: r.exit })) : []
    return {
      name: freeName(profile?.name ?? t("shell.title.newRoute"), view.routes.map((r) => r.name)),
      default: profile ? profileDefault(profile) : { kind: "direct" },
      rules: seeded.length > 0 ? seeded : [blankRule()],
    }
  })
  const def: Form<RouteDraft, RouteInput, RouteView> = {
    action: actions.createRoute(opening),
    what: blank.name,
    blank,
    stored: (data, made) => {
      const r = (data as View | undefined)?.routes.find((x) => x.id === made)
      return r ? { value: draftOf(r, (id) => id), revision: r.revision } : null
    },
    body: bodyOf,
    print: () => null,
    shows: () => true,
    ownsNoAnswer: true,
  }
  const form = useForm(def) as unknown as FormOf
  const out = form.phase === "out"
  const made = !isPending(form.phase) && form.made !== null && view.routes.some((r) => r.id === form.made) ? form.made : undefined
  useEffect(() => { if (made !== undefined) void navigate(routeAt(made), { replace: true }) }, [made, navigate])
  const cancel = () => {
    if (out) return
    if ((location.state as { inApp?: boolean } | null)?.inApp) void navigate(-1)
    else void navigate("/")
  }
  return <RouteEditor view={view} servers={servers} list={list} stored={null} form={form} out={out} saving={out} rename={null} onCancel={cancel} onDelete={null} />
}

const RouteWaiting = () => (
  <div className="flex flex-col gap-4">
    <Skeleton className="h-8 w-48 rounded-md" />
    <Skeleton className="h-7 w-full rounded-md" />
    {[0, 1, 2].map((i) => <Skeleton key={i} className="h-11 w-full rounded-lg" />)}
  </div>
)

function RouteBody({ view }: { view: View }): ReactNode {
  const { id } = useParams()
  const navigate = useNavigate()
  const servers = useServerIndex()
  const list = useRead(serversRead)
  const route = view.routes.find((r) => r.id === id)
  /* A route that leaves the view, deleted from here or elsewhere, leaves for the Dashboard; an address that never had one is Not found. */
  const [showed, setShowed] = useState<string | null>(null)
  if (route && showed !== route.id) setShowed(route.id)
  const gone = !route && showed === id
  useEffect(() => { if (gone) void navigate("/") }, [gone, navigate])
  if (!route) return gone ? null : <NotFound />
  return <StoredRoute key={route.id} route={route} view={view} servers={servers} list={list} />
}

/* Each profile it opens of is a draft of its own, so a new one of another profile starts over. */
function NewRouteBody({ view }: { view: View }) {
  const servers = useServerIndex()
  const list = useRead(serversRead)
  const from = useSearchParams()[0].get(FROM_PROFILE)
  return <NewRoute key={from ?? ""} view={view} servers={servers} list={list} from={from} />
}

/** A stored route's page, at /routes/:id. */
export function RoutePage() {
  return <Loaded query={stateRead} skeleton={<RouteWaiting />}>{(view) => <RouteBody view={view} />}</Loaded>
}

/** A new route's page, at /route/new. */
export function NewRoutePage() {
  return <Loaded query={stateRead} skeleton={<RouteWaiting />}>{(view) => <NewRouteBody view={view} />}</Loaded>
}
