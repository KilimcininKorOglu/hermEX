import { useCallback, useEffect, useState } from "react"
import { Forward } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useI18n } from "@/hooks/useI18n"
import api, { type ForwardSettings } from "@/utils/api"
import { SettingSection } from "./setting-layout"

function formatUnixToInput(ts: number): string {
  if (!ts || ts <= 0) return ""
  return new Date(ts * 1000).toISOString().slice(0, 16)
}

function parseInputToUnix(raw: string): number {
  const trimmed = raw.trim()
  if (!trimmed) return 0
  const ms = Date.parse(`${trimmed}:00Z`)
  return Number.isNaN(ms) ? 0 : Math.floor(ms / 1000)
}

function applyForwardState(
  res: ForwardSettings,
  setPolicy: (p: ForwardSettings) => void,
  setMode: (m: string) => void,
  setDest: (d: string) => void,
  setExpiresRaw: (v: string) => void,
  setNote: (n: string) => void,
) {
  setPolicy(res)
  if (!res.destination) {
    setMode("none")
    setDest("")
    setExpiresRaw("")
    setNote("")
    return
  }
  setMode(res.forwardType === 1 ? "redirect" : "cc")
  setDest(res.destination)
  setExpiresRaw(formatUnixToInput(res.expiresAt))
  setNote(res.note ?? "")
}

function buildForwardPayload(mode: string, dest: string, expiresRaw: string, note: string) {
  const destination = mode === "none" ? "" : dest.trim()
  return {
    forwardType: mode === "redirect" ? 1 : 0,
    destination,
    expiresAt: destination ? parseInputToUnix(expiresRaw) : 0,
    note: destination ? note.trim() : "",
  }
}

function ForwardDestinationFields({
  dest,
  expiresRaw,
  note,
  disabled,
  allowExternal,
  onDestChange,
  onExpiresChange,
  onNoteChange,
}: {
  dest: string
  expiresRaw: string
  note: string
  disabled: boolean
  allowExternal: boolean
  onDestChange: (v: string) => void
  onExpiresChange: (v: string) => void
  onNoteChange: (v: string) => void
}) {
  const { t } = useI18n()
  return (
    <>
      <div className="space-y-1">
        <Label htmlFor="forward-dest">{t("settings.forward.destination")}</Label>
        <Input id="forward-dest" type="email" value={dest} disabled={disabled} onChange={(e) => onDestChange(e.target.value)} placeholder={t("settings.forward.destinationPlaceholder")} />
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor="forward-expires">{t("settings.forward.expiresAt")}</Label>
          <Input id="forward-expires" type="datetime-local" value={expiresRaw} disabled={disabled} onChange={(e) => onExpiresChange(e.target.value)} />
        </div>
        <div className="space-y-1">
          <Label htmlFor="forward-note">{t("settings.forward.note")}</Label>
          <Input id="forward-note" type="text" maxLength={512} value={note} disabled={disabled} onChange={(e) => onNoteChange(e.target.value)} placeholder={t("settings.forward.notePlaceholder")} />
        </div>
      </div>
      {!allowExternal && <p className="text-xs text-muted-foreground">{t("settings.forward.internalOnlyHint")}</p>}
    </>
  )
}

export function ForwardSection() {
  const { t } = useI18n()
  const [policy, setPolicy] = useState<ForwardSettings | null>(null)
  const [mode, setMode] = useState<string>("none")
  const [dest, setDest] = useState("")
  const [expiresRaw, setExpiresRaw] = useState("")
  const [note, setNote] = useState("")
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const res = await api.getForwardSettings()
      applyForwardState(res, setPolicy, setMode, setDest, setExpiresRaw, setNote)
    } catch {
      setPolicy(null)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const save = async () => {
    setBusy(true)
    try {
      const res = await api.setForwardSettings(buildForwardPayload(mode, dest, expiresRaw, note))
      applyForwardState(res, setPolicy, setMode, setDest, setExpiresRaw, setNote)
      toast.success(t("settings.forward.saved"))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("settings.forward.saveFailed"))
    } finally {
      setBusy(false)
    }
  }

  if (!policy || !policy.available) return null
  const disabledByPolicy = !policy.allowSelfForward
  return (
    <SettingSection icon={Forward} title={t("settings.forward.title")} description={t("settings.forward.description")}>
      <div className="space-y-3 rounded-lg border p-3">
        {disabledByPolicy && <p className="text-xs text-muted-foreground">{t("settings.forward.disabledByPolicy")}</p>}
        <div className="space-y-1">
          <Label htmlFor="forward-mode">{t("settings.forward.mode")}</Label>
          <Select value={mode} onValueChange={setMode} disabled={busy || disabledByPolicy}>
            <SelectTrigger id="forward-mode"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="none">{t("settings.forward.modeNone")}</SelectItem>
              <SelectItem value="cc">{t("settings.forward.modeCC")}</SelectItem>
              <SelectItem value="redirect">{t("settings.forward.modeRedirect")}</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {mode !== "none" && (
          <ForwardDestinationFields
            dest={dest}
            expiresRaw={expiresRaw}
            note={note}
            disabled={busy || disabledByPolicy}
            allowExternal={policy.allowExternalForward}
            onDestChange={setDest}
            onExpiresChange={setExpiresRaw}
            onNoteChange={setNote}
          />
        )}
        <Button onClick={() => void save()} disabled={busy || disabledByPolicy}>{t("settings.forward.save")}</Button>
      </div>
    </SettingSection>
  )
}
