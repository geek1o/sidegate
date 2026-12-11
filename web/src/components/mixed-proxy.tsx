import { useEffect, useMemo } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { DraftActions, LiveSwitch, NoAnswerRetry, StillSaving } from "@/components/commit"
import { ExitMenu } from "@/components/exit-menu"
import { useRead, type Read } from "@/components/page"
import { actions } from "@/lib/api"
import { t } from "@/lib/i18n"
import { serversRead } from "@/lib/queries"
import type { MixedProxy, SettingsView, View } from "@/lib/schema"
import { noAnswer, useForm } from "@/lib/use-write"
import type { Form } from "@/lib/write"

const EMPTY: MixedProxy = { enabled: false, listen: "", port: 10808, server: "" }
const invalidProxy = (reason: string) => reason === "mixedProxySettings" || reason === "serverGone"
const MIXED: Form<MixedProxy, MixedProxy, SettingsView> = {
  action: actions.mixedProxy,
  get what() { return t("settings.mixed.title") },
  blank: EMPTY,
  stored: (data) => {
    const settings = data as SettingsView | undefined
    return settings ? { value: settings.mixedProxy ?? EMPTY, revision: settings.revision } : null
  },
  body: (shown) => shown,
  print: (_, value) => String(value),
  shows: ({ reason }) => invalidProxy(reason),
  ownsNoAnswer: true,
}

function ServerChoice({ selected, state, busy, onSelect }: {
  selected: MixedProxy["server"]; state: Read<View>; busy: boolean; onSelect: (server: MixedProxy["server"]) => void
}) {
  const list = useRead(serversRead)
  const rows = list.state === "read" ? list.data : undefined
  const servers = useMemo(() => new Map((rows ?? []).map((server) => [server.id, server])), [rows])
  const label = t("settings.mixed.server")
  return (
    <Field>
      <FieldLabel>{label}</FieldLabel>
      <ExitMenu serverOnly busy={busy} label={label} placeholder={t("settings.mixed.choose")}
        value={selected ? { kind: "server", server: selected } : null}
        groups={[]} builtIns={[]} sources={state.state === "read" ? state.data.sources : []} servers={servers} list={list}
        exclude={(exit) => exit.kind !== "server" || servers.get(exit.server)?.presence !== "present"}
        onChange={(exit) => { if (exit.kind === "server") onSelect(exit.server) }} />
    </Field>
  )
}

export function MixedProxyForm({ state, onDraft }: { state: Read<View>; onDraft: (discard: (() => void) | null) => void }) {
  const form = useForm(MIXED)
  const out = form.phase === "out"
  const leaves = form.dirty && !out && !noAnswer(form.phase)
  useEffect(() => {
    onDraft(leaves ? form.discard : null)
    return () => onDraft(null)
  })
  const { enabled, listen, port, server } = form.shown
  const canSave = !enabled || (listen.trim() !== "" && Number.isInteger(port) && port >= 1024 && port <= 65535 && server !== "")
  return (
    <Card>
      <CardHeader><CardTitle>{t("settings.mixed.title")}</CardTitle></CardHeader>
      <CardContent className="flex flex-col gap-4">
        <Field orientation="horizontal" className="items-center justify-between gap-4 *:data-[slot=field-label]:flex-none">
          <FieldLabel htmlFor="mixed-proxy-enabled" className="w-fit font-normal">{t("settings.mixed.enable")}</FieldLabel>
          <LiveSwitch id="mixed-proxy-enabled" checked={enabled} waits={null} disabled={out}
            onToggle={() => form.edit({ enabled: !enabled })} />
        </Field>
        {enabled && <>
          <div className="grid gap-4 @row/main:grid-cols-2">
            <Field>
              <FieldLabel htmlFor="mixed-proxy-listen">{t("settings.dns.listen")}</FieldLabel>
              <Input id="mixed-proxy-listen" placeholder="192.168.10.1" value={listen} readOnly={out}
                autoCapitalize="off" autoCorrect="off" spellCheck={false} onChange={(e) => form.edit({ listen: e.target.value })} />
            </Field>
            <Field>
              <FieldLabel htmlFor="mixed-proxy-port">{t("settings.mixed.port")}</FieldLabel>
              <Input id="mixed-proxy-port" type="number" min={1024} max={65535} value={port || ""} readOnly={out}
                onChange={(e) => form.edit({ port: Number(e.target.value) })} />
            </Field>
          </div>
          <ServerChoice selected={server} state={state} busy={out} onSelect={(next) => form.edit({ server: next })} />
          <FieldDescription>{t("settings.mixed.help")}</FieldDescription>
        </>}
        {form.refusal && invalidProxy(form.refusal.reason) && <FieldError>{form.refusal.message}</FieldError>}
        {noAnswer(form.phase) && <NoAnswerRetry status={form.failedWith} onRetry={form.retry} />}
        {(form.dirty || out) && <div className="flex flex-wrap items-center gap-2">
          <DraftActions label={t("settings.mixed.title")} busy={out} canSave={canSave} control={actions.mixedProxy.control}
            onSave={form.press} onDiscard={form.dirty ? form.discard : undefined} />
          <StillSaving slow={out && form.slow} />
        </div>}
      </CardContent>
    </Card>
  )
}
