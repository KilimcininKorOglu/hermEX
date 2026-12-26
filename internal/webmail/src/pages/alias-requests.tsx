import { useCallback, useEffect, useState } from "react"
import { AtSign, Plus, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { useI18n } from "@/hooks/useI18n"
import { formatAbsolute } from "@/utils/date"
import api, { type AliasItem, type AliasRequestItem } from "@/utils/api"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { PageHeader } from "@/components/page-header"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"

function statusVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  switch (status) {
    case "executed":
      return "default"
    case "denied":
    case "failed":
      return "destructive"
    case "cancelled":
    case "expired":
      return "secondary"
    default:
      return "outline"
  }
}

function statusKey(status: string): string {
  switch (status) {
    case "executed":
      return "aliasRequests.statusExecuted"
    case "denied":
      return "aliasRequests.statusDenied"
    case "cancelled":
      return "aliasRequests.statusCancelled"
    case "expired":
      return "aliasRequests.statusExpired"
    case "failed":
      return "aliasRequests.statusFailed"
    default:
      return "aliasRequests.statusPending"
  }
}

interface RequestDialogProps {
  open: boolean
  domains: string[]
  allowTemporary: boolean
  maxTemporaryDays: number
  onClose: () => void
  onCreated: () => void
}

function AliasRequestDialog({
  open,
  domains,
  allowTemporary,
  maxTemporaryDays,
  onClose,
  onCreated,
}: RequestDialogProps) {
  const { t } = useI18n()
  const [localPart, setLocalPart] = useState("")
  const [domain, setDomain] = useState("")
  const [kind, setKind] = useState<"permanent" | "temporary">("permanent")
  const [days, setDays] = useState("30")
  const [reason, setReason] = useState("")
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    if (open) {
      setLocalPart("")
      setDomain(domains[0] ?? "")
      setKind("permanent")
      setDays(String(Math.min(30, maxTemporaryDays || 30)))
      setReason("")
    }
  }, [open, domains, maxTemporaryDays])

  const submit = async () => {
    const cleanLocal = localPart.trim().toLowerCase()
    const cleanDomain = (domain || domains[0] || "").trim().toLowerCase()
    if (!cleanLocal || !cleanDomain) {
      toast.error(t("aliasRequests.invalidAlias"))
      return
    }
    const durationDays = kind === "temporary" ? Math.max(1, Number.parseInt(days, 10) || 1) : 0
    setSubmitting(true)
    try {
      const created = await api.createAliasRequest({
        alias: `${cleanLocal}@${cleanDomain}`,
        reason: reason.trim(),
        durationDays,
      })
      toast.success(t("aliasRequests.createdToast", { alias: created.alias }))
      onCreated()
      onClose()
    } catch {
      toast.error(t("aliasRequests.submitFailed"))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("aliasRequests.dialogTitle")}</DialogTitle>
          <DialogDescription>{t("aliasRequests.dialogDesc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 py-2">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <label htmlFor="alias-local" className="text-xs font-medium text-muted-foreground">
                {t("aliasRequests.fieldLocal")}
              </label>
              <Input
                id="alias-local"
                value={localPart}
                onChange={(e) => setLocalPart(e.target.value)}
                placeholder="press"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="alias-domain" className="text-xs font-medium text-muted-foreground">
                {t("aliasRequests.fieldDomain")}
              </label>
              <select
                id="alias-domain"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm"
              >
                {domains.map((d) => (
                  <option key={d} value={d}>{d}</option>
                ))}
              </select>
            </div>
          </div>
          {allowTemporary && (
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <label htmlFor="alias-kind" className="text-xs font-medium text-muted-foreground">
                  {t("aliasRequests.fieldKind")}
                </label>
                <select
                  id="alias-kind"
                  value={kind}
                  onChange={(e) => setKind(e.target.value === "temporary" ? "temporary" : "permanent")}
                  className="flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm"
                >
                  <option value="permanent">{t("aliasRequests.kindPermanent")}</option>
                  <option value="temporary">{t("aliasRequests.kindTemporary")}</option>
                </select>
              </div>
              {kind === "temporary" && (
                <div className="space-y-1">
                  <label htmlFor="alias-days" className="text-xs font-medium text-muted-foreground">
                    {t("aliasRequests.fieldDays")}
                  </label>
                  <Input
                    id="alias-days"
                    type="number"
                    min={1}
                    max={maxTemporaryDays}
                    value={days}
                    onChange={(e) => setDays(e.target.value)}
                  />
                </div>
              )}
            </div>
          )}
          <div className="space-y-1">
            <label htmlFor="alias-reason" className="text-xs font-medium text-muted-foreground">
              {t("aliasRequests.fieldReason")}
            </label>
            <Input
              id="alias-reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={512}
            />
          </div>
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>{t("aliasRequests.cancel")}</Button>
          <Button disabled={submitting} onClick={() => void submit()}>{t("aliasRequests.submit")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function AliasRequestsPage() {
  const { t } = useI18n()
  const [loading, setLoading] = useState(true)
  const [enabled, setEnabled] = useState(false)
  const [allowTemporary, setAllowTemporary] = useState(true)
  const [maxTemporaryDays, setMaxTemporaryDays] = useState(365)
  const [domains, setDomains] = useState<string[]>([])
  const [aliases, setAliases] = useState<AliasItem[]>([])
  const [requests, setRequests] = useState<AliasRequestItem[]>([])
  const [dialogOpen, setDialogOpen] = useState(false)
  const [busyId, setBusyId] = useState<number | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.getAliasRequests()
      setEnabled(res.enabled)
      setAllowTemporary(res.allowTemporary)
      setMaxTemporaryDays(res.maxTemporaryDays || 365)
      setDomains(res.domains ?? [])
      setAliases(res.aliases ?? [])
      setRequests(res.requests ?? [])
    } catch {
      toast.error(t("aliasRequests.loadFailed"))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    void load()
  }, [load])

  const cancelRequest = async (id: number) => {
    setBusyId(id)
    try {
      await api.cancelAliasRequest(id)
      toast.success(t("aliasRequests.cancelledToast"))
      await load()
    } catch {
      toast.error(t("aliasRequests.cancelFailed"))
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div className="flex h-full flex-col overflow-y-auto p-6 space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <PageHeader title={t("aliasRequests.title")} icon={AtSign} />
          <p className="mt-1 text-sm text-muted-foreground">{t("aliasRequests.subtitle")}</p>
        </div>
        {enabled && domains.length > 0 && (
          <Button onClick={() => setDialogOpen(true)}>
            <Plus className="mr-2 h-4 w-4" />
            {t("aliasRequests.requestButton")}
          </Button>
        )}
      </div>

      {!loading && !enabled && (
        <div className="rounded-md border border-border px-4 py-3 text-sm text-muted-foreground">
          {t("aliasRequests.disabled")}
        </div>
      )}

      {loading ? (
        <div className="space-y-3">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
        </div>
      ) : (
        <>
          <section className="space-y-2">
            <h2 className="text-sm font-medium">{t("aliasRequests.activeTitle")}</h2>
            {aliases.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("aliasRequests.activeEmpty")}</p>
            ) : (
              <div className="overflow-x-auto rounded-md border border-border">
                <table className="w-full text-sm">
                  <thead className="border-b border-border text-left text-xs text-muted-foreground">
                    <tr>
                      <th className="px-4 py-2">{t("aliasRequests.colAlias")}</th>
                      <th className="px-4 py-2">{t("aliasRequests.colDuration")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {aliases.map((item) => (
                      <tr key={item.id} className="border-b border-border/60 last:border-b-0">
                        <td className="px-4 py-2.5 font-mono">{item.alias}</td>
                        <td className="px-4 py-2.5 text-muted-foreground">
                          {item.expiresAt > 0
                            ? `${t("aliasRequests.expires")} ${formatAbsolute(new Date(item.expiresAt * 1000).toISOString())}`
                            : t("aliasRequests.permanent")}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="space-y-2">
            <h2 className="text-sm font-medium">{t("aliasRequests.requestsTitle")}</h2>
            {requests.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t("aliasRequests.requestsEmpty")}</p>
            ) : (
              <div className="overflow-x-auto rounded-md border border-border">
                <table className="w-full text-sm">
                  <thead className="border-b border-border text-left text-xs text-muted-foreground">
                    <tr>
                      <th className="px-4 py-2">{t("aliasRequests.colAlias")}</th>
                      <th className="px-4 py-2">{t("aliasRequests.colStatus")}</th>
                      <th className="px-4 py-2">{t("aliasRequests.colDuration")}</th>
                      <th className="px-4 py-2">{t("aliasRequests.colReason")}</th>
                      <th className="px-4 py-2 text-right">{t("aliasRequests.colActions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {requests.map((req) => (
                      <tr key={req.id} className="border-b border-border/60 last:border-b-0">
                        <td className="px-4 py-2.5 font-mono">{req.alias}</td>
                        <td className="px-4 py-2.5">
                          <Badge variant={statusVariant(req.status)}>{t(statusKey(req.status))}</Badge>
                        </td>
                        <td className="px-4 py-2.5 text-muted-foreground">
                          {req.durationDays > 0
                            ? t("aliasRequests.daysValue", { days: String(req.durationDays) })
                            : t("aliasRequests.permanent")}
                        </td>
                        <td className="px-4 py-2.5 text-muted-foreground">{req.reason || "-"}</td>
                        <td className="px-4 py-2.5 text-right">
                          {req.status === "pending" && (
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={busyId === req.id}
                              onClick={() => void cancelRequest(req.id)}
                            >
                              <Trash2 className="mr-1.5 h-3.5 w-3.5" />
                              {t("aliasRequests.cancelRequest")}
                            </Button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      )}

      <AliasRequestDialog
        open={dialogOpen}
        domains={domains}
        allowTemporary={allowTemporary}
        maxTemporaryDays={maxTemporaryDays}
        onClose={() => setDialogOpen(false)}
        onCreated={() => void load()}
      />
    </div>
  )
}
