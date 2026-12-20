import { useCallback, useEffect, useState } from "react"
import { Bell, Lock, Monitor, Smartphone } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { type ClientSession, type MobilePushDevice, type MobilePushStatus } from "@/utils/api"
import { PasswordTooShortError, passwordsMismatch } from "@/utils/passwordChange"
import { disablePushNotifications, enablePushNotifications, PushError, pushSupported } from "@/utils/push"
import { SettingSection } from "./setting-layout"

export function PushSection() {
  const { t } = useI18n()
  const [busy, setBusy] = useState(false)
  const supported = pushSupported()

  const run = async (action: () => Promise<void>, okKey: string, failKey: string) => {
    setBusy(true)
    try {
      await action()
      toast.success(t(okKey))
    } catch (err) {
      toast.error(t(err instanceof PushError ? err.key : failKey))
    } finally {
      setBusy(false)
    }
  }

  return (
    <SettingSection icon={Bell} title={t("settings.push.title")} description={t("settings.push.description")}>
      <div className="flex flex-wrap items-center gap-2">
        <Button
          onClick={() => void run(enablePushNotifications, "settings.push.enabled", "settings.push.enableFailed")}
          disabled={busy || !supported}
        >
          {busy ? t("settings.push.working") : t("settings.push.enable")}
        </Button>
        <Button
          variant="outline"
          onClick={() => void run(disablePushNotifications, "settings.push.disabled", "settings.push.disableFailed")}
          disabled={busy || !supported}
        >
          {t("settings.disable")}
        </Button>
        {!supported && <span className="text-sm text-muted-foreground">{t("settings.push.notSupported")}</span>}
      </div>
    </SettingSection>
  )
}

function MobilePushRow({
  d,
  onTest,
  onDelete,
}: {
  d: MobilePushDevice
  onTest: () => void
  onDelete: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
      <div className="min-w-0">
        <p className="text-sm font-medium truncate">
          {d.device_name || d.provider.toUpperCase()} · {d.provider} ({d.status})
        </p>
        <p className="text-xs text-muted-foreground truncate">{d.token_preview}</p>
        {d.last_error && <p className="text-xs text-destructive truncate">{d.last_error}</p>}
      </div>
      <div className="flex items-center gap-2">
        <Button variant="outline" size="sm" onClick={onTest}>{t("settings.mobilePush.test")}</Button>
        <Button variant="outline" size="sm" onClick={onDelete}>{t("settings.mobilePush.remove")}</Button>
      </div>
    </div>
  )
}

export function MobilePushSection() {
  const { t } = useI18n()
  const [status, setStatus] = useState<MobilePushStatus | null>(null)
  const [devices, setDevices] = useState<MobilePushDevice[]>([])
  const [provider, setProvider] = useState<"unifiedpush" | "fcm" | "apns">("unifiedpush")
  const [deviceName, setDeviceName] = useState("")
  const [deviceToken, setDeviceToken] = useState("")
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const [st, list] = await Promise.all([api.getMobilePushStatus(), api.listMobilePushDevices()])
      setStatus(st)
      setDevices(list.devices ?? [])
    } catch {
      setStatus(null)
      setDevices([])
    }
  }, [])

  useEffect(() => { void load() }, [load])

  const register = async () => {
    if (!deviceToken.trim()) return
    setBusy(true)
    try {
      await api.registerMobilePushDevice({ provider, device_name: deviceName.trim(), device_token: deviceToken.trim() })
      setDeviceName("")
      setDeviceToken("")
      toast.success(t("settings.mobilePush.registered"))
      await load()
    } catch {
      toast.error(t("settings.mobilePush.registerFailed"))
    } finally {
      setBusy(false)
    }
  }

  const remove = async (id: number) => {
    try {
      await api.deleteMobilePushDevice(id)
      setDevices((prev) => prev.filter((item) => item.id !== id))
      toast.success(t("settings.mobilePush.removed"))
    } catch {
      toast.error(t("settings.mobilePush.removeFailed"))
    }
  }

  const test = async (id: number) => {
    try {
      const res = await api.testMobilePushDevice(id)
      toast[res.ok ? "success" : "error"](res.ok ? t("settings.mobilePush.testOk") : t("settings.mobilePush.testFailed"))
      await load()
    } catch {
      toast.error(t("settings.mobilePush.testFailed"))
    }
  }

  return (
    <SettingSection icon={Smartphone} title={t("settings.mobilePush.title")} description={t("settings.mobilePush.description")}>
      {!status?.enabled ? (
        <p className="text-sm text-muted-foreground">{t("settings.mobilePush.disabled")}</p>
      ) : (
        <div className="space-y-3">
          <div className="grid gap-2 sm:grid-cols-3">
            <select
              aria-label={t("settings.mobilePush.provider")}
              className="rounded-md border bg-background px-3 py-2 text-sm"
              value={provider}
              onChange={(e) => setProvider(e.target.value as "unifiedpush" | "fcm" | "apns")}
            >
              {status.unifiedpush_enabled && <option value="unifiedpush">UnifiedPush</option>}
              {status.fcm_enabled && <option value="fcm">FCM</option>}
              {status.apns_enabled && <option value="apns">APNs</option>}
            </select>
            <Input
              placeholder={t("settings.mobilePush.deviceName")}
              value={deviceName}
              onChange={(e) => setDeviceName(e.target.value)}
            />
            <Input
              placeholder={t("settings.mobilePush.tokenOrEndpoint")}
              value={deviceToken}
              onChange={(e) => setDeviceToken(e.target.value)}
            />
          </div>
          <Button onClick={() => void register()} disabled={busy || !deviceToken.trim()}>
            {t("settings.mobilePush.register")}
          </Button>
          {devices.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("settings.mobilePush.empty")}</p>
          ) : (
            <div className="space-y-2">
              {devices.map((d) => (
                <MobilePushRow key={d.id} d={d} onTest={() => void test(d.id)} onDelete={() => void remove(d.id)} />
              ))}
            </div>
          )}
        </div>
      )}
    </SettingSection>
  )
}

function SessionRow({ s, onRevoke }: { s: ClientSession; onRevoke: () => void }) {
  const { t } = useI18n()
  return (
    <div className="flex items-center justify-between gap-4 rounded-lg border p-3">
      <div className="min-w-0">
        <p className="text-sm font-medium truncate">
          {s.device_type || t("settings.sessions.unknownDevice")} · {s.client_ip || t("settings.sessions.unknownIp")}
        </p>
        <p className="text-xs text-muted-foreground truncate">{s.user_agent || "-"}</p>
        <p className="text-xs text-muted-foreground">{t("settings.sessions.lastActive", { time: s.last_active })}</p>
      </div>
      <Button variant="outline" size="sm" onClick={onRevoke}>{t("settings.sessions.revoke")}</Button>
    </div>
  )
}

export function SessionsSection() {
  const { t } = useI18n()
  const [sessions, setSessions] = useState<ClientSession[]>([])

  const load = useCallback(async () => {
    try {
      setSessions((await api.getSessions()).sessions ?? [])
    } catch (err) {
      console.error("Failed to load sessions:", err)
      setSessions([])
    }
  }, [])

  useEffect(() => { void load() }, [load])

  const revoke = async (id: string) => {
    try {
      await api.revokeSession(id)
      toast.success(t("settings.sessions.revoked"))
      setSessions((prev) => prev.filter((s) => s.id !== id))
    } catch (err) {
      console.error("Failed to revoke session:", err)
      toast.error(t("settings.sessions.revokeFailed"))
    }
  }

  return (
    <SettingSection icon={Monitor} title={t("settings.sessions.title")} description={t("settings.sessions.description")}>
      {sessions.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("settings.sessions.empty")}</p>
      ) : (
        <div className="space-y-2">
          {sessions.map((s) => <SessionRow key={s.id} s={s} onRevoke={() => void revoke(s.id)} />)}
        </div>
      )}
    </SettingSection>
  )
}


const PASSWORD_FIELDS: { key: "current" | "next" | "confirm"; id: string; label: string; autoComplete: string }[] = [
  { key: "current", id: "pw-current", label: "settings.password.current", autoComplete: "current-password" },
  { key: "next", id: "pw-new", label: "settings.password.new", autoComplete: "new-password" },
  { key: "confirm", id: "pw-confirm", label: "settings.password.confirm", autoComplete: "new-password" },
]

const EMPTY_PASSWORDS = { current: "", next: "", confirm: "" }

function PasswordDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useI18n()
  const [values, setValues] = useState(EMPTY_PASSWORDS)
  const [saving, setSaving] = useState(false)

  const submit = async () => {
    if (passwordsMismatch(values.next, values.confirm)) {
      toast.error(t("settings.password.mismatch"))
      return
    }
    setSaving(true)
    try {
      await api.changePassword(values.current, values.next)
      toast.success(t("settings.password.updated"))
      onOpenChange(false)
      setValues(EMPTY_PASSWORDS)
    } catch (err) {
      console.error("Failed to change password:", err)
      if (err instanceof PasswordTooShortError) {
        toast.error(t("settings.password.tooShort", { count: String(err.minLength) }))
        return
      }
      toast.error(t("settings.password.changeFailed"))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("settings.password.title")}</DialogTitle>
          <DialogDescription>{t("settings.password.description")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          {PASSWORD_FIELDS.map((f) => (
            <div key={f.key} className="space-y-1">
              <Label htmlFor={f.id}>{t(f.label)}</Label>
              <Input
                id={f.id}
                type="password"
                value={values[f.key]}
                onChange={(e) => setValues((v) => ({ ...v, [f.key]: e.target.value }))}
                autoComplete={f.autoComplete}
              />
            </div>
          ))}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>{t("common.cancel")}</Button>
          <Button onClick={() => void submit()} disabled={saving}>
            {saving ? t("common.saving") : t("settings.password.update")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// AccountSection opens the password change dialog.
export function AccountSection() {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  return (
    <>
      <div className="rounded-lg border bg-card p-6">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-4">
            <div className="rounded-full bg-destructive/10 p-2">
              <Lock className="h-5 w-5 text-destructive" />
            </div>
            <div>
              <h3 className="font-semibold">{t("settings.account.title")}</h3>
              <p className="text-sm text-muted-foreground">{t("settings.account.description")}</p>
            </div>
          </div>
          <Button variant="outline" onClick={() => setOpen(true)}>{t("settings.account.manage")}</Button>
        </div>
      </div>
      <PasswordDialog open={open} onOpenChange={setOpen} />
    </>
  )
}
