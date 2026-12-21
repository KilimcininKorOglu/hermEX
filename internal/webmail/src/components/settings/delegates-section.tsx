import { useCallback, useEffect, useState } from "react"
import { Plus, Trash2, UserCog } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Separator } from "@/components/ui/separator"
import { useI18n } from "@/hooks/useI18n"
import api, { type DelegateSettingsUpdate, type Delegation, type SentCopySettings } from "@/utils/api"
import { SettingRow, SettingSection } from "./setting-layout"

const NO_SENT_COPY: SentCopySettings = { forSendAs: false, forSendOnBehalf: false, exclusive: false }
const DELIVER_MEETING_MODES = [
  "DelegatesAndMe",
  "DelegatesAndSendInformationToMe",
  "DelegatesOnly",
  "NoForward",
] as const

interface Grant {
  write: boolean
  sendOnBehalf: boolean
  sendAs: boolean
  receiveCopiesOfMeetingMessages: boolean
  viewPrivateItems: boolean
  autoMap: boolean
}

const NO_GRANT: Grant = {
  write: false,
  sendOnBehalf: false,
  sendAs: false,
  receiveCopiesOfMeetingMessages: false,
  viewPrivateItems: false,
  autoMap: true,
}

// useDelegates manages the people the user grants access to their own mailbox.
function useDelegates() {
  const { t } = useI18n()
  const [delegations, setDelegations] = useState<Delegation[]>([])
  const [deliverMode, setDeliverMode] = useState<string>("DelegatesAndMe")
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const res = await api.getDelegations()
      setDelegations(res.delegations ?? [])
      if (res.deliverMeetingRequests) {
        setDeliverMode(res.deliverMeetingRequests)
      }
    } catch {
      setDelegations([])
    }
  }, [])

  useEffect(() => { void load() }, [load])

  const add = async (grantee: string, grant: Grant, expiresAt?: number, reason?: string): Promise<boolean> => {
    setBusy(true)
    try {
      await api.createDelegation({
        grantee,
        rights: grant.write ? ["read", "write"] : ["read"],
        canSendOnBehalf: grant.sendOnBehalf,
        canSendAs: grant.sendAs,
        receiveCopiesOfMeetingMessages: grant.receiveCopiesOfMeetingMessages,
        viewPrivateItems: grant.viewPrivateItems,
        autoMap: grant.autoMap,
        expiresAt: expiresAt && expiresAt > 0 ? expiresAt : undefined,
        reason: reason?.trim() || undefined,
      })
      toast.success(t("settings.delegates.added"))
      await load()
      return true
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("settings.delegates.addFailed"))
      return false
    } finally {
      setBusy(false)
    }
  }

  const remove = async (id: string) => {
    setBusy(true)
    try {
      await api.deleteDelegation(id)
      toast.success(t("settings.delegates.removed"))
      await load()
    } catch {
      toast.error(t("settings.delegates.removeFailed"))
    } finally {
      setBusy(false)
    }
  }

  const updateSettings = async (patch: DelegateSettingsUpdate) => {
    setBusy(true)
    try {
      const res = await api.updateDelegateSettings(patch)
      if (res.deliverMeetingRequests) {
        setDeliverMode(res.deliverMeetingRequests)
      }
      await load()
      toast.success(t("settings.delegates.settingsSaved"))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("settings.delegates.settingsSaveFailed"))
    } finally {
      setBusy(false)
    }
  }

  return { delegations, deliverMode, busy, add, remove, updateSettings }
}

// useSentCopy manages whether mail a delegate sends in this mailbox's name also
// lands in this mailbox's Sent Items. Both default off, so an upgrade changes
// nothing.
function useSentCopy() {
  const { t } = useI18n()
  const [sentCopy, setSentCopy] = useState<SentCopySettings>(NO_SENT_COPY)

  useEffect(() => {
    api.getSentCopy().then(setSentCopy).catch(() => setSentCopy(NO_SENT_COPY))
  }, [])

  // toggle sends the whole object, so changing one flag never drops the other.
  // The previous value is restored when the save fails, or the switch would show
  // a setting the server never stored.
  const toggle = async (key: keyof SentCopySettings) => {
    const prev = sentCopy
    const next = { ...sentCopy, [key]: !sentCopy[key] }
    setSentCopy(next)
    try {
      setSentCopy(await api.setSentCopy(next))
    } catch {
      setSentCopy(prev)
      toast.error(t("settings.delegates.copySaveFailed"))
    }
  }

  return { sentCopy, toggle }
}

function DelegateRow({
  d,
  busy,
  onToggleFlag,
  onRemove,
}: {
  d: Delegation
  busy: boolean
  onToggleFlag: (key: "receiveCopiesOfMeetingMessages" | "viewPrivateItems" | "autoMap") => void
  onRemove: () => void
}) {
  const { t } = useI18n()
  const tags = [
    d.rights || t("settings.delegates.noAccess"),
    d.canSendOnBehalf ? t("settings.delegates.sendOnBehalfTag") : "",
    d.canSendAs ? t("settings.delegates.sendAsTag") : "",
  ].filter(Boolean)
  return (
    <div className="space-y-2 rounded-lg border p-3">
      <div className="flex items-center justify-between">
        <div className="min-w-0">
          <p className="font-medium truncate">{d.grantee}</p>
          <p className="text-xs text-muted-foreground">{tags.join(" · ")}</p>
          {d.expiresAt && d.expiresAt > 0 ? (
            <p className="text-xs text-amber-600 dark:text-amber-400">
              {t("settings.delegates.expiresLabel")}: {new Date(d.expiresAt * 1000).toISOString().slice(0, 16).replace("T", " ")} UTC
              {d.reason ? ` (${d.reason})` : ""}
            </p>
          ) : null}
        </div>
        <Button variant="ghost" size="icon" className="h-8 w-8 text-destructive" onClick={onRemove} disabled={busy}>
          <Trash2 className="h-4 w-4" />
        </Button>
      </div>
      <div className="flex flex-wrap gap-4 border-t pt-2 text-xs">
        <label className="flex items-center gap-1.5 cursor-pointer">
          <input
            type="checkbox"
            checked={Boolean(d.receiveCopiesOfMeetingMessages)}
            disabled={busy}
            onChange={() => onToggleFlag("receiveCopiesOfMeetingMessages")}
          />
          <span>{t("settings.delegates.receiveMeetingCopies")}</span>
        </label>
        <label className="flex items-center gap-1.5 cursor-pointer">
          <input
            type="checkbox"
            checked={Boolean(d.viewPrivateItems)}
            disabled={busy}
            onChange={() => onToggleFlag("viewPrivateItems")}
          />
          <span>{t("settings.delegates.viewPrivateItems")}</span>
        </label>
        <label className="flex items-center gap-1.5 cursor-pointer">
          <input
            type="checkbox"
            checked={d.autoMap !== false}
            disabled={busy}
            onChange={() => onToggleFlag("autoMap")}
          />
          <span>{t("settings.delegates.autoMap")}</span>
        </label>
      </div>
    </div>
  )
}

const GRANT_ROWS: { key: keyof Grant; name: string }[] = [
  { key: "write", name: "allowEditing" },
  { key: "sendOnBehalf", name: "sendOnBehalf" },
  { key: "sendAs", name: "sendAs" },
  { key: "receiveCopiesOfMeetingMessages", name: "receiveMeetingCopies" },
  { key: "viewPrivateItems", name: "viewPrivateItems" },
  { key: "autoMap", name: "autoMap" },
]

function parseLocalDateToUnix(raw: string): number | undefined {
  const trimmed = raw.trim()
  if (!trimmed) return undefined
  const ms = Date.parse(`${trimmed}:00Z`)
  return Number.isNaN(ms) ? undefined : Math.floor(ms / 1000)
}

function AddDelegateForm({ busy, onAdd }: { busy: boolean; onAdd: (grantee: string, grant: Grant, expiresAt?: number, reason?: string) => Promise<boolean> }) {
  const { t } = useI18n()
  const [email, setEmail] = useState("")
  const [expiresRaw, setExpiresRaw] = useState("")
  const [reason, setReason] = useState("")
  const [grant, setGrant] = useState<Grant>(NO_GRANT)

  const submit = async () => {
    const grantee = email.trim().toLowerCase()
    if (!grantee) {
      toast.error(t("settings.delegates.emailRequired"))
      return
    }
    const expiresAt = parseLocalDateToUnix(expiresRaw)
    if (await onAdd(grantee, grant, expiresAt, reason)) {
      setEmail("")
      setExpiresRaw("")
      setReason("")
      setGrant(NO_GRANT)
    }
  }

  return (
    <div className="space-y-3 rounded-lg border p-3">
      <div className="space-y-2">
        <Label htmlFor="delegate-email">{t("settings.delegates.add")}</Label>
        <Input
          id="delegate-email"
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder={t("settings.delegates.emailPlaceholder")}
        />
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <Label htmlFor="delegate-expires">{t("settings.delegates.expiresAt")}</Label>
          <Input
            id="delegate-expires"
            type="datetime-local"
            value={expiresRaw}
            onChange={(e) => setExpiresRaw(e.target.value)}
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="delegate-reason">{t("settings.delegates.reason")}</Label>
          <Input
            id="delegate-reason"
            type="text"
            maxLength={512}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={t("settings.delegates.reasonPlaceholder")}
          />
        </div>
      </div>
      {GRANT_ROWS.map(({ key, name }) => (
        <SettingRow
          key={key}
          title={t(`settings.delegates.${name}`)}
          description={t(`settings.delegates.${name}Description`)}
          checked={grant[key]}
          onChange={() => setGrant((g) => ({ ...g, [key]: !g[key] }))}
        />
      ))}
      <Button onClick={() => void submit()} disabled={busy || !email.trim()}>
        <Plus className="mr-2 h-4 w-4" />
        {t("settings.delegates.addDelegate")}
      </Button>
    </div>
  )
}

function DeliverMeetingSelect({
  value,
  busy,
  onChange,
}: {
  value: string
  busy: boolean
  onChange: (mode: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="space-y-2 rounded-lg border p-3">
      <Label>{t("settings.delegates.deliverMeetingTitle")}</Label>
      <p className="text-xs text-muted-foreground">{t("settings.delegates.deliverMeetingDescription")}</p>
      <Select value={value} onValueChange={onChange} disabled={busy}>
        <SelectTrigger>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {DELIVER_MEETING_MODES.map((m) => (
            <SelectItem key={m} value={m}>
              {t(`settings.delegates.deliverMode_${m}`)}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  )
}

function SentCopyOptions() {
  const { t } = useI18n()
  const { sentCopy, toggle } = useSentCopy()
  return (
    <div className="space-y-1 rounded-lg border p-3">
      <p className="text-sm font-medium">{t("settings.delegates.copyTitle")}</p>
      <SettingRow
        title={t("settings.delegates.copySendAs")}
        description={t("settings.delegates.copySendAsDescription")}
        checked={sentCopy.forSendAs}
        onChange={() => void toggle("forSendAs")}
      />
      <Separator />
      <SettingRow
        title={t("settings.delegates.copySendOnBehalf")}
        description={t("settings.delegates.copySendOnBehalfDescription")}
        checked={sentCopy.forSendOnBehalf}
        onChange={() => void toggle("forSendOnBehalf")}
      />
      <Separator />
      <SettingRow
        title={t("settings.delegates.copyExclusive")}
        description={t("settings.delegates.copyExclusiveDescription")}
        checked={sentCopy.exclusive}
        onChange={() => void toggle("exclusive")}
      />
    </div>
  )
}

export function DelegatesSection() {
  const { t } = useI18n()
  const delegates = useDelegates()
  return (
    <SettingSection icon={UserCog} title={t("settings.delegates.title")} description={t("settings.delegates.description")}>
      <div className="space-y-4">
        {delegates.delegations.length > 0 && (
          <div className="space-y-2">
            {delegates.delegations.map((d) => (
              <DelegateRow
                key={d.id}
                d={d}
                busy={delegates.busy}
                onToggleFlag={(key) => {
                  const cur = key === "autoMap" ? d.autoMap !== false : Boolean(d[key])
                  void delegates.updateSettings({
                    grantee: d.grantee,
                    [key]: !cur,
                  })
                }}
                onRemove={() => void delegates.remove(d.id)}
              />
            ))}
          </div>
        )}
        <DeliverMeetingSelect
          value={delegates.deliverMode}
          busy={delegates.busy}
          onChange={(mode) => void delegates.updateSettings({ deliverMeetingRequests: mode })}
        />
        <AddDelegateForm busy={delegates.busy} onAdd={delegates.add} />
        <SentCopyOptions />
      </div>
    </SettingSection>
  )
}
