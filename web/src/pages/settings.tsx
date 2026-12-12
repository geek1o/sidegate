import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react"
import { EyeIcon, EyeOffIcon, RouterIcon } from "lucide-react"
import { Link } from "react-router"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { ExternalLink, Fact, TextLink, Tip } from "@/components/card"
import { DraftActions, LiveSwitch, NoAnswerRetry, StillSaving } from "@/components/commit"
import { LeaveDialog, useLeaveBlocker } from "@/components/discard-dialog"
import { ReadFailed, Unread, firstControl, useRead, useRecovered, type Read } from "@/components/page"
import { UNIFI_PART } from "@/components/app-shell"
import { NumberChoices } from "@/components/pickers"
import { Quiet, TONE_TEXT, ToneNote, Toned } from "@/components/status"
import { SidegateVersion, UpdatesCard, VersionLine, VersionWaiting } from "@/components/update"
import { UNIFI_SETTINGS, actions } from "@/lib/api"
import { useNow } from "@/lib/clock"
import { fingerPointer, focusLost, usable, useKeysBack } from "@/lib/focus"
import { ago, every } from "@/lib/format"
import { t } from "@/lib/i18n"
import { settingsRead, stateRead } from "@/lib/queries"
import type { FakeDNS, Settings, SettingsView, View } from "@/lib/schema"
import { UNIFI_TROUBLES, unifiStanding, type UnifiStanding } from "@/lib/troubles"
import { isPending, noAnswer, useControl, useControlOwningNoAnswer, useForm, useUnsaved } from "@/lib/use-write"
import type { Form } from "@/lib/write"
import { cn } from "@/lib/utils"

/** A Save on its control's line, 8px after it, as every card that saves has it. Still saving… comes after Save, wrapping before it
 * would move Save or narrow the control. */
const SAVE_ROW = "flex items-center gap-2 flex-wrap"

/** Reports whether an editor holds a draft a leave would drop, and how to drop it. */
type OnDraft = (discard: (() => void) | null) => void

// ───── UniFi ─────

/** What the heading's router says: UniFi's trouble in its colour, green once UniFi answered the key, faint before anything is known. */
function routerTone(standing: UnifiStanding | null): string {
  if (standing?.kind === "trouble") return TONE_TEXT[UNIFI_TROUBLES[standing.trouble].tone]
  return standing?.kind === "answered" ? "text-success" : "text-muted-foreground/40"
}

/** The card's top line, as a slot box's: the router where the box has its dot, the name, UniFi's trouble in its colour, and Open in
 * UniFi at the end. While the key has worked since the daemon started, the trouble's words open a card with when it last did. */
function UnifiHeading({ state }: { state: Read<View> }) {
  const now = useNow()
  const view = state.state === "read" ? state.data : undefined
  const standing = view ? unifiStanding(view) : null
  const trouble = standing?.kind === "trouble" ? UNIFI_TROUBLES[standing.trouble] : null
  const lastWorked = standing?.kind === "trouble" ? standing.lastWorked : null
  return (
    <div className="flex min-h-6 items-center gap-2">
      <RouterIcon aria-hidden className={cn("size-4 shrink-0", routerTone(standing))} />
      <CardTitle>UniFi</CardTitle>
      {state.state === "failed" && <Unread words={t("settings.unavailable")} />}
      {trouble && (lastWorked
        ? <Fact lines={[{ name: t("refresh.lastWorked"), words: ago(lastWorked, now) }]} side="right" level className="-my-0.5 justify-center"><Toned tone={trouble.tone}>{trouble.words}</Toned></Fact>
        : <Toned tone={trouble.tone}>{trouble.words}</Toned>)}
      {/* The green router says it in words too, so the state never rests on colour alone. */}
      {standing?.kind === "answered" && <span className="text-success">{t("settings.connected")}</span>}
      <Tip lines={[{ words: t("slots.openUnifiSettings") }]}>
        <Button asChild size="icon" variant="ghost" className="text-muted-foreground hover:text-foreground -my-1 -mr-1.5 ml-auto">
          <ExternalLink href={UNIFI_SETTINGS} label={t("slots.openUnifiSettings")} />
        </Button>
      </Tip>
    </div>
  )
}

const KEY_FIELD = "unifi-key"
/** Where a recovered state read's Retry hands its keys: the key field, but not under a finger, whose keyboard it would bring up. */
const keyFieldBack = () => (fingerPointer() ? null : document.getElementById(KEY_FIELD))
/** The refusals the key's field draws itself: UniFi refused the key it was sent, or didn't answer its try. */
const KEY_REFUSALS = new Set(["keyRefused", "notAnswering"])

/** The field that replaces the key. It is write-only: a stored key is the placeholder's dots, since no route returns it, and a typed
 * or pasted key stays masked by default with an inline reveal toggle while text is present. It stops at 320px, with Discard and Save
 * beside it on wide layouts and cleanly underneath on narrow ones (`EDITOR_ROW`); Still saving… goes after Save. The daemon tries it
 * on UniFi before storing it: a refusal keeps the text, in the invalid field, until it changes or is discarded; UniFi's silence is
 * this press's amber line, and Save tries again. */
/** The key field's text: as typed, or as the last press sent it while the field still holds it, with the control's landings before
 * that press, so a landing since empties the field. */
type KeyDraft = { readonly kind: "typed"; readonly text: string } | { readonly kind: "sent"; readonly text: string; readonly landings: number }

function KeyField({ view, onDraft }: { view: View | undefined; onDraft: OnDraft }) {
  /* Its no answer is the line under the field, with its Retry, while Settings is open; left first, the toast says it. */
  const write = useControlOwningNoAnswer(actions.unifiKey)
  const [draft, setDraft] = useState<KeyDraft>({ kind: "typed", text: "" })
  const [shownAt, setShownAt] = useState<number | null>(null)
  const pending = isPending(write.phase)
  const reason = pending ? null : write.refusal?.reason ?? null
  /* A save that landed empties the field back to the dots. Any other ending keeps the text, a refusal only a toast says included. */
  const landed = draft.kind === "sent" && write.landings > draft.landings
  const text = landed ? "" : draft.text
  const revealed = shownAt === write.landings && text !== ""
  useUnsaved(text.trim() !== "")
  /* The field holds the key its last press sent until it is typed over or a landing empties it: only then are that key's refusal
   * and UniFi's silence over it lines under the field. */
  const holds = draft.kind === "sent" && !landed
  /* A leave asks first over a key typed and not out; while it is out, or after its no answer, the toast takes it on. */
  const leaves = text.trim() !== "" && !pending && !(holds && write.phase === "lost")
  useEffect(() => {
    onDraft(leaves ? () => { setDraft({ kind: "typed", text: "" }); setShownAt(null) } : null)
    return () => onDraft(null)
  }, [leaves, onDraft])
  const refused = reason === "keyRefused" && holds
  const silent = reason === "notAnswering" && holds
  const line = refused || silent ? `${KEY_FIELD}-line` : write.phase === "lost" ? `${KEY_FIELD}-no-answer` : undefined
  const stored = view !== undefined && view.unifiTrouble !== "noKey"
  /* A refusal is the field's to draw only while the field that pressed is mounted and holds the key sent, when it comes and when
   * the view has caught up with it: a toast's Retry may send it after another was typed, or Settings may be left while the view
   * catches up, and then it is the toast's. */
  const now = useRef<KeyDraft | null>(draft)
  useLayoutEffect(() => {
    now.current = draft
    return () => { now.current = null }
  })
  /* Save keeps the keys while its write is out. A landed key empties the field and takes Save away, and a refused one disables it
   * until the field changes, so either way the keys that pressed it go to the field. */
  const field = useRef<HTMLInputElement>(null)
  const save = useRef<HTMLButtonElement>(null)
  const pressed = useKeysBack(pending, save)
  useEffect(() => {
    if ((landed || refused) && (focusLost() || document.activeElement === save.current)) field.current?.focus({ preventScroll: true })
  }, [landed, refused])
  const discard = () => {
    setDraft({ kind: "typed", text: "" })
    setShownAt(null)
    field.current?.focus({ preventScroll: true })
  }
  const press = () => {
    const sent = text
    setDraft({ kind: "sent", text: sent, landings: write.landings })
    write.press(sent.trim(), {
      what: t("settings.apiKey"),
      shows: (refusal) => KEY_REFUSALS.has(refusal.reason) && field.current?.isConnected === true && now.current?.kind === "sent" && now.current.text === sent,
    })
  }
  const toggleKeyLabel = revealed ? t("settings.hideApiKey") : t("settings.showApiKey")
  return (
    <Field>
      <FieldLabel htmlFor={KEY_FIELD}>{t("settings.apiKey")}</FieldLabel>
      <div className={EDITOR_ROW}>
        <InputGroup className={cn("w-full max-w-80 min-w-0", pending && "text-muted-foreground")}>
          <InputGroupInput ref={field} id={KEY_FIELD} type={revealed ? "text" : "password"} autoComplete="new-password" autoCapitalize="off" spellCheck={false} className="font-mono"
            placeholder={stored ? "••••••••••••••••" : undefined} value={text} readOnly={pending}
            aria-invalid={refused || undefined} aria-describedby={line ? `${KEY_FIELD}-help ${line}` : `${KEY_FIELD}-help`}
            onChange={(e) => { if (e.target.value === "") setShownAt(null); setDraft({ kind: "typed", text: e.target.value }) }}
            onKeyDown={(e) => {
              /* Enter saves while Save would: a key to send, none out, and not the one refused. The keys stay in the field. */
              if (e.key !== "Enter" || e.repeat || e.nativeEvent.isComposing || pending || refused || text.trim() === "") return
              e.preventDefault()
              press()
            }} />
          {text !== "" && (
            <InputGroupAddon align="inline-end">
              <InputGroupButton size="icon-xs" aria-label={toggleKeyLabel} title={toggleKeyLabel}
                aria-pressed={revealed} disabled={pending} className="text-muted-foreground hover:text-foreground"
                onMouseDown={(e) => e.preventDefault()} onClick={() => setShownAt((v) => (v === write.landings ? null : write.landings))}>
                {revealed ? <EyeOffIcon /> : <EyeIcon />}
              </InputGroupButton>
            </InputGroupAddon>
          )}
        </InputGroup>
        {/* Discard and Save stand while there is a key to save, as every editor's do while it holds an edit. */}
        {(pending || text.trim() !== "") && (
          <div className={SAVE_ROW}>
            <DraftActions label={t("settings.apiKeyChanges")} saveRef={save} busy={pending} canSave={!refused} control={actions.unifiKey.control} onSave={press}
              onDiscard={text.trim() !== "" ? discard : undefined} />
            <StillSaving slow={pending && write.slow} />
          </div>
        )}
      </div>
      <FieldDescription id={`${KEY_FIELD}-help`}>{t("settings.apiKeyHelp")}</FieldDescription>
      {refused && <FieldError id={line}>{UNIFI_TROUBLES.keyRefused.words}</FieldError>}
      {silent && <FieldError id={line} className="text-warning">{UNIFI_TROUBLES.notAnswering.words}</FieldError>}
      {/* Save keeps the keys while the write is out, falling back to the field when Save is hidden (field cleared). */}
      {line === `${KEY_FIELD}-no-answer` && <NoAnswerRetry id={line} status={write.failedWith} onRetry={() => { (save.current ?? field.current)?.focus({ preventScroll: true }); pressed(); write.retry() }} />}
    </Field>
  )
}

function UnifiPart({ state, onDraft }: { state: Read<View>; onDraft: OnDraft }) {
  return (
    <Card id={UNIFI_PART} className="scroll-mt-4">
      <CardHeader><UnifiHeading state={state} /></CardHeader>
      <CardContent><KeyField view={state.state === "read" ? state.data : undefined} onDraft={onDraft} /></CardContent>
    </Card>
  )
}

// ───── Analytics ─────

/** How long analytics are kept, in days, as a source's Refresh offers its intervals. */
const RETENTION_CHOICES = [7, 30, 90, 365]
const retentionWord = (days: number) => (days === 365 ? `1${t("format.unitShort.y")}` : every(days * 86_400))

type Retention = { days: number }

/** The settings as one form of the write path: Retention's pick over what is stored. A pick doesn't save by itself, since a slip
 * from 1y to 7d would prune what is kept. */
const SETTINGS: Form<Retention, Settings, SettingsView> = {
  action: actions.settings,
  /* Named for what it saves, as the API key's and Check for updates' toasts are. */
  get what() { return t("settings.retention") },
  blank: { days: 30 },
  stored: (data) => {
    const settings = data as SettingsView | undefined
    return settings === undefined ? null : { value: { days: settings.analyticsRetentionDays }, revision: settings.revision }
  },
  body: (shown) => ({ analyticsRetentionDays: shown.days }),
  print: (_, value) => retentionWord(value),
  shows: () => false,
  /* Its no answer is the line under Retention, with its Retry, while Settings is open; left first, the toast says it. */
  ownsNoAnswer: true,
}

/** A control, then Discard while it holds a draft, then Save, as every editor orders them: on a row's width on one line,
 * narrower Discard and Save on a line of their own under the control, 16px under it so under a finger their 44px hit areas never meet. */
const EDITOR_ROW = "flex flex-col items-start gap-4 @row/main:flex-row @row/main:items-center @row/main:gap-2"

/** The card around Retention, its heading and label kept whatever the settings' read shows. */
function AnalyticsCard({ under, choices, children }: { under?: ReactNode; choices: ReactNode; children?: ReactNode }) {
  return (
    <Card>
      <CardHeader><CardTitle>{t("settings.analytics")}</CardTitle></CardHeader>
      <CardContent>
        <Field>
          <FieldLabel>{t("settings.retention")}</FieldLabel>
          <div className={EDITOR_ROW}>{choices}{children && <div className={SAVE_ROW}>{children}</div>}</div>
          {under}
        </Field>
      </CardContent>
    </Card>
  )
}

/** Retention's choices over what is stored, which stays a choice whatever is picked. While the pick differs from it, Discard and Save
 * stand: Discard takes the pick back to it, and gives the keys to the choice it took the pick back to. */
function AnalyticsForm({ onDraft }: { onDraft: OnDraft }) {
  const form = useForm(SETTINGS)
  const settings = useRead(settingsRead)
  const saved = settings.state === "read" ? settings.data.analyticsRetentionDays : null
  const out = form.phase === "out"
  /* A leave asks first over a pick not out; while it is out, or after its no answer, the toast takes it on. */
  const leaves = form.dirty && !out && !noAnswer(form.phase)
  const { discard } = form
  useEffect(() => {
    onDraft(leaves ? discard : null)
    return () => onDraft(null)
  })
  const choices = useRef<HTMLDivElement>(null)
  const save = useRef<HTMLButtonElement>(null)
  const pressed = useKeysBack(out, save)
  const refocus = useRef(false)
  const focusSave = useRef(false)
  const wasOut = useRef(false)
  useLayoutEffect(() => {
    if (focusSave.current && save.current) {
      focusSave.current = false
      save.current.focus({ preventScroll: true })
    }
    const ended = wasOut.current && !out
    wasOut.current = out
    if (refocus.current || (ended && !form.dirty && (focusLost() || document.activeElement === save.current))) {
      refocus.current = false
      choices.current?.querySelector<HTMLElement>('[role="radio"][aria-checked="true"]')?.focus({ preventScroll: true })
    }
  })
  const lost = noAnswer(form.phase)
  const prunes = saved !== null && form.shown.days < saved
  return (
    <AnalyticsCard under={<>
      {lost && <NoAnswerRetry id={RETENTION_NO_ANSWER} status={form.failedWith} onRetry={() => { if (save.current) save.current.focus(); else focusSave.current = true; pressed(); form.retry() }} />}
      {/* A shorter retention prunes what is kept as it lands: said before Save, not after. */}
      {prunes && <p id={RETENTION_PRUNE} role="status" className="text-warning">{t("settings.pruneWarning", { span: retentionWord(form.shown.days) })}</p>}
    </>} choices={
      <div ref={choices} className="contents">
        <NumberChoices label={t("settings.retention")} offered={RETENTION_CHOICES} kept={[form.shown.days, saved]} value={String(form.shown.days)} disabled={out}
          word={retentionWord} describedBy={[lost && RETENTION_NO_ANSWER, prunes && RETENTION_PRUNE].filter(Boolean).join(" ") || undefined}
          onPick={(v) => form.edit({ days: Number(v) })} />
      </div>
    }>
      {(form.dirty || out) && (
        <>
          <DraftActions label={t("settings.retentionChanges")} saveRef={save} busy={out} canSave control={actions.settings.control} onSave={form.press}
            onDiscard={form.dirty ? () => { refocus.current = true; form.discard() } : undefined} />
          <StillSaving slow={out && form.slow} />
        </>
      )}
    </AnalyticsCard>
  )
}

const RETENTION_PRUNE = "retention-prune"
const RETENTION_NO_ANSWER = "retention-no-answer"

/** Retention as the settings' read has it: while it is on its way, the choices drawn, taking no press; a failed read where they
 * stand, under the card's heading, whose Retry hands its keys to the pick as the read lands; then the form. */
function Analytics({ onDraft }: { onDraft: OnDraft }) {
  const settings = useRead(settingsRead)
  const recovered = useRecovered(settings.state, () => firstControl(document.querySelector(`[data-slot=main] [role=radiogroup][aria-label="${t("settings.retention")}"]`)))
  if (settings.state === "read") return <AnalyticsForm onDraft={onDraft} />
  if (settings.state === "failed") return <AnalyticsCard choices={<div className="contents" {...recovered}><ReadFailed place="row" {...settings} /></div>} />
  return <AnalyticsCard choices={<NumberChoices label={t("settings.retention")} offered={RETENTION_CHOICES} kept={[]} value="" disabled word={retentionWord} onPick={() => {}} />} />
}

const EMPTY_DNS: FakeDNS = { enabled: false, listen: "", clients: "", upstream: "", vpnClient: "" }

const FAKE_DNS: Form<FakeDNS, FakeDNS, SettingsView> = {
  action: actions.fakeDNS,
  what: "FakeIP DNS",
  blank: EMPTY_DNS,
  stored: (data) => {
    const settings = data as SettingsView | undefined
    return settings ? { value: { ...EMPTY_DNS, ...settings.fakeDNS }, revision: settings.revision } : null
  },
  body: (shown) => shown,
  print: (_, value) => String(value),
  shows: (refusal) => refusal.reason === "dnsSettings",
  ownsNoAnswer: true,
}

function FakeDNSForm({ state, onDraft }: { state: Read<View>; onDraft: OnDraft }) {
  const form = useForm(FAKE_DNS)
  const out = form.phase === "out"
  const leaves = form.dirty && !out && !noAnswer(form.phase)
  useEffect(() => {
    onDraft(leaves ? form.discard : null)
    return () => onDraft(null)
  })
  const fill = [
    { key: "listen", label: t("settings.dns.listen"), placeholder: "192.168.10.1" },
    { key: "clients", label: t("settings.dns.clients"), placeholder: "192.168.10.0/24" },
    { key: "upstream", label: t("settings.dns.upstream"), placeholder: "https://dns.google/dns-query" },
  ] as const
  const view = state.state === "read" ? state.data : undefined
  const clients = (view?.slots ?? []).flatMap((slot) => {
    if (slot.exit.kind !== "route" || (slot.revert && slot.revert.exit.kind !== "route")) return []
    const exit = slot.exit
    const route = view?.routes.find(({ id }) => id === exit.route)
    return route ? [{ slot, route }] : []
  })
  const chosen = clients.find(({ slot }) => slot.id === form.shown.vpnClient)
  return (
    <Card>
      <CardHeader><CardTitle>FakeIP DNS</CardTitle></CardHeader>
      <CardContent className="flex flex-col gap-4">
        <Field orientation="horizontal" className="items-center justify-between gap-4 *:data-[slot=field-label]:flex-none">
          <FieldLabel htmlFor="fake-dns-enabled" className="w-fit font-normal">{t("settings.dns.enable")}</FieldLabel>
          <LiveSwitch id="fake-dns-enabled" checked={form.shown.enabled} waits={null} disabled={out}
            onToggle={() => {
              const enabled = !form.shown.enabled
              const onlyClient = enabled && !form.shown.vpnClient && clients.length === 1 ? clients[0]?.slot.id : undefined
              form.edit(onlyClient ? { enabled, vpnClient: onlyClient } : { enabled })
            }} />
        </Field>
        {form.shown.enabled && <>
          <Field>
            <FieldLabel htmlFor="fake-dns-client">{t("settings.dns.client")}</FieldLabel>
            <Select value={form.shown.vpnClient ?? ""} disabled={out || clients.length === 0} onValueChange={(value) => {
              const next = clients.find(({ slot }) => slot.id === value)
              if (next) form.edit({ vpnClient: next.slot.id })
            }}>
              <SelectTrigger id="fake-dns-client">
                <SelectValue placeholder={t("settings.dns.chooseClient")} />
              </SelectTrigger>
              <SelectContent>
                {form.shown.vpnClient && !chosen && (
                  <SelectItem value={form.shown.vpnClient} disabled>{t("settings.dns.clientUnavailable")}</SelectItem>
                )}
                {clients.map(({ slot }) => <SelectItem key={slot.id} value={slot.id}>{slot.name}</SelectItem>)}
              </SelectContent>
            </Select>
            {chosen ? (
              <FieldDescription className="flex items-center gap-2">
                {t("settings.dns.route")}
                <TextLink asChild><Link to={`/routes/${chosen.route.id}`} className="underline">{chosen.route.name}</Link></TextLink>
              </FieldDescription>
            ) : view && clients.length === 0 && <FieldDescription>{t("settings.dns.noClients")}</FieldDescription>}
          </Field>
          {fill.map(({ key, label, placeholder }) => (
            <Field key={key}>
              <FieldLabel htmlFor={`fake-dns-${key}`}>{label}</FieldLabel>
              <Input id={`fake-dns-${key}`} value={form.shown[key]} placeholder={placeholder} readOnly={out}
                autoCapitalize="off" autoCorrect="off" spellCheck={false} onChange={(e) => form.edit({ [key]: e.target.value })} />
              {key === "upstream" && <FieldDescription>{t("settings.dns.upstreamHelp")}</FieldDescription>}
            </Field>
          ))}
          {chosen && <div className="flex flex-col gap-1">
            <p className="text-sm text-muted-foreground">{t("settings.dns.unifi", { client: chosen.slot.name })}</p>
            {chosen.slot.unifi.fakeIPPolicy === "internetWide" && <ToneNote tone="warn">{t("settings.dns.internetWide")}</ToneNote>}
            {chosen.slot.unifi.fakeIPPolicy === "noKillSwitch" && <ToneNote tone="warn">{t("settings.dns.noKillSwitch")}</ToneNote>}
            {chosen.slot.unifi.fakeIPPolicy === "pool" && <Quiet>{t("settings.dns.poolFound")}</Quiet>}
          </div>}
        </>}
        {form.refusal?.reason === "dnsSettings" && <FieldError>{form.refusal.message}</FieldError>}
        {noAnswer(form.phase) && <NoAnswerRetry status={form.failedWith} onRetry={form.retry} />}
        {(form.dirty || out) && <div className={SAVE_ROW}>
          <DraftActions label="FakeIP DNS" busy={out} canSave={!form.shown.enabled || chosen !== undefined} control={actions.fakeDNS.control} onSave={form.press}
            onDiscard={form.dirty ? form.discard : undefined} />
          <StillSaving slow={out && form.slow} />
        </div>}
      </CardContent>
    </Card>
  )
}

// ───── About ─────

const versionWord = (version: string) => `v${version}`

/** Xray as About shows it: the release's version not read; the running core's not read, since no core runs or its read hasn't
 * answered; the release running; or another version running, an older one an upgrade left. */
type Core = { kind: "unknown" } | { kind: "runningUnknown" } | { kind: "same"; version: string } | { kind: "older"; running: string; version: string }

function coreOf({ version, running }: View["core"]): Core {
  if (version === null) return { kind: "unknown" }
  if (running === null) return { kind: "runningUnknown" }
  return running === version ? { kind: "same", version } : { kind: "older", running, version }
}

const CHECK_FIELD = "check-for-updates"

/** Whether the page checks for a newer release: a switch, saved at once, apart from Retention's Save. It shows what is stored, or
 * what it sent while its write is out. A busy switch takes no click and keeps focus, and after a second stands at half strength, so
 * nothing unconfirmed looks stored. A refusal or no answer is its toast. While the settings are read, or after their read failed,
 * whose Retry is Analytics', it is drawn and takes no click. */
function CheckForUpdatesSwitch() {
  const settings = useRead(settingsRead)
  const write = useControl(actions.checkForUpdates)
  const busy = isPending(write.phase)
  const stored = settings.state === "read" ? settings.data.checkForUpdates : null
  const on = write.sent?.checkForUpdates ?? stored ?? false
  return (
    <Field orientation="horizontal" className="items-center justify-between gap-4 *:data-[slot=field-label]:flex-none">
      <FieldLabel htmlFor={CHECK_FIELD} className="w-fit font-normal">{t("settings.automaticChecks")}</FieldLabel>
      <LiveSwitch id={CHECK_FIELD} checked={on} waits={busy ? (write.slow ? "slow" : "quick") : null} disabled={stored === null} data-control={actions.checkForUpdates.control}
        onToggle={() => write.press({ checkForUpdates: !on }, { what: t("settings.automaticChecks") })} />
    </Field>
  )
}

/** Xray and the version that runs, always plain. An older core is its version, an arrow, and the release's muted, the value known
 * but not in effect, with nothing offered for it. A version not read is the muted dash alone, as is a state read that failed. */
function XrayFact({ state }: { state: Read<View> }) {
  if (state.state === "failed") return <Unread words={t("settings.unavailable")} />
  if (state.state === "waiting") return <VersionWaiting />
  const core = coreOf(state.data.core)
  if (core.kind === "unknown") return <Quiet><span aria-hidden>—</span><span className="sr-only">{t("settings.versionUnknown")}</span></Quiet>
  if (core.kind === "runningUnknown") return <Quiet><span aria-hidden>—</span><span className="sr-only">{t("settings.runningVersionUnknown")}</span></Quiet>
  if (core.kind === "same") return <span className="tabular-nums">{versionWord(core.version)}</span>
  return <VersionLine running={versionWord(core.running)} next={versionWord(core.version)} heard={t("settings.releaseShips")} />
}

function About({ state }: { state: Read<View> }) {
  return (
    <Card>
      <CardHeader><CardTitle>{t("settings.about")}</CardTitle></CardHeader>
      <CardContent className="flex flex-col gap-2">
        <div className="flex min-h-6 items-center justify-between gap-4"><Quiet>sidegate</Quiet><SidegateVersion /></div>
        <div className="flex min-h-6 items-center justify-between gap-4"><Quiet>Xray</Quiet><XrayFact state={state} /></div>
      </CardContent>
    </Card>
  )
}

/** The key's Save and Retention's, which Keep editing falls back to. */
const SAVES = [actions.unifiKey.control, actions.settings.control, actions.fakeDNS.control].map((c) => `[data-slot=main] button[data-control="${c}"]`).join(", ")

/** Settings' one leave guard, over the key typed and Retention's pick: Discard drops both, Keep editing goes back to the field or
 * choice last in, or else a Save. */
export function SettingsPage() {
  const state = useRead(stateRead)
  const settings = useRead(settingsRead)
  /* The state read's failure stands once, over the parts it leaves at a dash, UniFi's and Xray's; its Retry hands the keys to the
   * key field as the read lands. */
  const recovered = useRecovered(state.state, keyFieldBack)
  const drafts = useRef<{ key: (() => void) | null; retention: (() => void) | null; dns: (() => void) | null }>({ key: null, retention: null, dns: null })
  const onKey = useCallback<OnDraft>((discard) => { drafts.current.key = discard }, [])
  const onRetention = useCallback<OnDraft>((discard) => { drafts.current.retention = discard }, [])
  const onDNS = useCallback<OnDraft>((discard) => { drafts.current.dns = discard }, [])
  const { blocker, asks } = useLeaveBlocker({ leaves: (current, next) => Object.values(drafts.current).some((discard) => discard !== null) && next.pathname !== current.pathname })
  const saves = () => [...document.querySelectorAll<HTMLElement>(SAVES)].find(usable) ?? null
  return (
    <>
      {state.state === "failed" && <div className="contents" {...recovered}><ReadFailed {...state} /></div>}
      <UnifiPart state={state} onDraft={onKey} />
      {settings.state === "read" && <FakeDNSForm state={state} onDraft={onDNS} />}
      <Analytics onDraft={onRetention} />
      <UpdatesCard automatic={<CheckForUpdatesSwitch />} />
      <About state={state} />
      <LeaveDialog open={asks} blocker={blocker} back={saves} onDiscard={() => { for (const discard of Object.values(drafts.current)) discard?.() }} />
    </>
  )
}
