import { useCallback, useEffect, useState } from "react"
import { LogOut, ShieldAlert } from "lucide-react"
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
import { useI18n } from "@/hooks/useI18n"
import api, {
  type LoginHistoryEvent,
  type SecurityAccessCounts,
  type SecurityCenterResponse,
} from "@/utils/api"
import { SettingSection } from "./setting-layout"

const PROTOCOL_OPTIONS = ["webmail", "admin", "imap", "pop3", "smtp", "eas", "ews", "mapi", "dav", "jmap", "sieve"]

function formatUnix(ts: number): string {
  if (!ts) return "-"
  return new Date(ts * 1000).toLocaleString()
}

function CountChip({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border px-3 py-2">
      <div className="text-lg font-semibold leading-none">{value}</div>
      <div className="mt-1 text-xs text-muted-foreground">{label}</div>
    </div>
  )
}

function AlertBanner({
  alerts,
  onDismiss,
}: {
  alerts: LoginHistoryEvent[]
  onDismiss: () => void
}) {
  const { t } = useI18n()
  if (alerts.length === 0) return null
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3">
      <div className="flex items-start gap-2 min-w-0">
        <ShieldAlert className="h-4 w-4 mt-0.5 shrink-0 text-amber-600 dark:text-amber-400" />
        <div className="min-w-0">
          <p className="text-sm font-medium">{t("settings.securityCenter.alertTitle")}</p>
          <p className="text-xs text-muted-foreground">
            {t("settings.securityCenter.alertCount", { count: String(alerts.length) })}
          </p>
        </div>
      </div>
      <Button variant="outline" size="sm" onClick={onDismiss}>
        {t("settings.securityCenter.dismissAll")}
      </Button>
    </div>
  )
}

function HistoryRow({ ev }: { ev: LoginHistoryEvent }) {
  const { t } = useI18n()
  const ok = ev.outcome === "success"
  return (
    <tr className="border-t">
      <td className="px-2 py-2 whitespace-nowrap text-xs">{formatUnix(ev.created_at)}</td>
      <td className="px-2 py-2 whitespace-nowrap text-xs">
        <code>{ev.protocol}</code> <span className="text-muted-foreground">({ev.auth_method})</span>
      </td>
      <td className="px-2 py-2 whitespace-nowrap text-xs">
        <span className={ok ? "text-emerald-700 dark:text-emerald-400" : "text-destructive"}>
          {ok ? t("settings.securityCenter.outcomeSuccess") : t("settings.securityCenter.outcomeFailure")}
        </span>
      </td>
      <td className="px-2 py-2 whitespace-nowrap text-xs"><code>{ev.client_ip || "-"}</code></td>
      <td className="px-2 py-2 whitespace-nowrap text-xs">
        {ev.location_label || "-"}{ev.country_code ? ` (${ev.country_code})` : ""}
      </td>
      <td className="px-2 py-2 text-xs">
        <div className="truncate max-w-[200px]" title={ev.user_agent || ev.device_label}>
          {ev.device_label || "-"}
        </div>
        <div className="flex flex-wrap gap-1 mt-0.5">
          {ev.is_new_device && (
            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:text-amber-300">
              {t("settings.securityCenter.badgeNewDevice")}
            </span>
          )}
          {ev.is_suspicious && (
            <span className="rounded bg-destructive/15 px-1.5 py-0.5 text-[10px] font-medium text-destructive">
              {t("settings.securityCenter.badgeSuspicious")}
            </span>
          )}
        </div>
      </td>
    </tr>
  )
}

function CountsGrid({ counts }: { counts: SecurityAccessCounts }) {
  const { t } = useI18n()
  return (
    <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
      <CountChip label={t("settings.securityCenter.countWebmail")} value={counts.webmail_sessions} />
      <CountChip label={t("settings.securityCenter.countAdmin")} value={counts.admin_sessions} />
      <CountChip label={t("settings.securityCenter.countOAuth")} value={counts.oauth_grants} />
      <CountChip label={t("settings.securityCenter.countAppPw")} value={counts.app_passwords} />
      <CountChip label={t("settings.securityCenter.countMCP")} value={counts.user_mcp_tokens} />
    </div>
  )
}

// SecurityCenterCard renders cross-protocol login history, new-device alerts,
// email alert toggle, and one-click revocation of all sessions and tokens.
export function SecurityCenterCard() {
  const { t } = useI18n()
  const [data, setData] = useState<SecurityCenterResponse | null>(null)
  const [events, setEvents] = useState<LoginHistoryEvent[]>([])
  const [protocol, setProtocol] = useState("")
  const [alertsOnly, setAlertsOnly] = useState(false)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [keepCurrent, setKeepCurrent] = useState(true)
  const [busy, setBusy] = useState(false)

  const loadCenter = useCallback(async () => {
    try {
      const res = await api.getSecurityCenter()
      setData(res)
      if (!protocol && !alertsOnly) {
        setEvents(res.login_history ?? [])
      }
    } catch {
      setData(null)
    }
  }, [alertsOnly, protocol])

  const loadFiltered = useCallback(async () => {
    if (!protocol && !alertsOnly) return
    try {
      const res = await api.getLoginHistory({ protocol: protocol || undefined, alertsOnly, limit: 50 })
      setEvents(res.events ?? [])
    } catch {
      setEvents([])
    }
  }, [alertsOnly, protocol])

  useEffect(() => { void loadCenter() }, [loadCenter])
  useEffect(() => { void loadFiltered() }, [loadFiltered])

  const toggleAlerts = async (enabled: boolean) => {
    try {
      const res = await api.updateSecurityPrefs(enabled)
      setData((prev) => (prev ? { ...prev, email_alerts: res.email_alerts } : prev))
      toast.success(t("settings.securityCenter.prefsSaved"))
    } catch {
      toast.error(t("settings.securityCenter.prefsFailed"))
    }
  }

  const dismissAlerts = async () => {
    try {
      await api.dismissSecurityAlerts(0)
      toast.success(t("settings.securityCenter.dismissed"))
      await loadCenter()
    } catch {
      toast.error(t("settings.securityCenter.dismissFailed"))
    }
  }

  const revokeAll = async () => {
    setBusy(true)
    try {
      await api.revokeAllAccess(keepCurrent)
      setDialogOpen(false)
      toast.success(t("settings.securityCenter.revokeAllDone"))
      if (!keepCurrent && typeof window !== "undefined") {
        window.location.href = "/login"
        return
      }
      await loadCenter()
    } catch {
      toast.error(t("settings.securityCenter.revokeAllFailed"))
    } finally {
      setBusy(false)
    }
  }

  const counts = data?.counts ?? { webmail_sessions: 0, admin_sessions: 0, oauth_grants: 0, app_passwords: 0, user_mcp_tokens: 0 }

  return (
    <SettingSection icon={ShieldAlert} title={t("settings.securityCenter.title")} description={t("settings.securityCenter.description")}>
      <div className="space-y-4">
        <AlertBanner alerts={data?.alerts ?? []} onDismiss={() => void dismissAlerts()} />
        <CountsGrid counts={counts} />

        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={data?.email_alerts ?? true}
              onChange={(e) => void toggleAlerts(e.target.checked)}
            />
            <span>{t("settings.securityCenter.emailAlerts")}</span>
          </label>
          <Button variant="destructive" size="sm" onClick={() => setDialogOpen(true)}>
            <LogOut className="h-4 w-4 mr-1.5" />
            {t("settings.securityCenter.revokeAll")}
          </Button>
        </div>
        {data && !data.policy_alert_email && (
          <p className="text-xs text-muted-foreground">{t("settings.securityCenter.emailAlertsDisabledByAdmin")}</p>
        )}

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="text-sm font-medium">{t("settings.securityCenter.historyTitle")}</h4>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label={t("settings.securityCenter.colProtocol")}
                className="rounded-md border bg-background px-2 py-1 text-xs"
                value={protocol}
                onChange={(e) => setProtocol(e.target.value)}
              >
                <option value="">{t("settings.securityCenter.allProtocols")}</option>
                {PROTOCOL_OPTIONS.map((p) => <option key={p} value={p}>{p}</option>)}
              </select>
              <label className="flex items-center gap-1.5 text-xs">
                <input type="checkbox" checked={alertsOnly} onChange={(e) => setAlertsOnly(e.target.checked)} />
                {t("settings.securityCenter.filterAlerts")}
              </label>
            </div>
          </div>

          {events.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("settings.securityCenter.empty")}</p>
          ) : (
            <div className="overflow-x-auto rounded-lg border">
              <table className="w-full text-left border-collapse">
                <thead className="bg-muted/50 text-xs text-muted-foreground">
                  <tr>
                    <th className="px-2 py-2 font-medium">{t("settings.securityCenter.colTime")}</th>
                    <th className="px-2 py-2 font-medium">{t("settings.securityCenter.colProtocol")}</th>
                    <th className="px-2 py-2 font-medium">{t("settings.securityCenter.colOutcome")}</th>
                    <th className="px-2 py-2 font-medium">{t("settings.securityCenter.colIP")}</th>
                    <th className="px-2 py-2 font-medium">{t("settings.securityCenter.colLocation")}</th>
                    <th className="px-2 py-2 font-medium">{t("settings.securityCenter.colDevice")}</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((ev) => <HistoryRow key={ev.id} ev={ev} />)}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("settings.securityCenter.revokeAllTitle")}</DialogTitle>
            <DialogDescription>{t("settings.securityCenter.revokeAllDescription")}</DialogDescription>
          </DialogHeader>
          <label className="flex items-center gap-2 text-sm py-2">
            <input type="checkbox" checked={keepCurrent} onChange={(e) => setKeepCurrent(e.target.checked)} />
            <span>{t("settings.securityCenter.keepCurrent")}</span>
          </label>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)} disabled={busy}>
              {t("common.cancel")}
            </Button>
            <Button variant="destructive" onClick={() => void revokeAll()} disabled={busy}>
              {t("settings.securityCenter.confirmRevokeAll")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </SettingSection>
  )
}
