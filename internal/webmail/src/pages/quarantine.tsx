import { useState, useEffect, useCallback } from "react"
import { useNavigate } from "react-router-dom"
import {
  ShieldAlert,
  MailCheck,
  Trash2,
  Send,
  RefreshCw,
} from "lucide-react"
import { useI18n } from "@/hooks/useI18n"
import { useMailEvents } from "@/utils/mailEvents"
import { formatAbsolute } from "@/utils/date"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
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
import { toast } from "sonner"
import api, { type PortalSpamItem, type PortalAVItem } from "@/utils/api"
import { useBulkSelection } from "@/hooks/useBulkSelection"
import { BulkActionBar, type BulkAction } from "@/components/bulk-action-bar"

export function QuarantinePage() {
  const navigate = useNavigate()
  const { t } = useI18n()
  const [tab, setTab] = useState<"spam" | "av">("spam")
  const [loading, setLoading] = useState(true)
  const [spamItems, setSpamItems] = useState<PortalSpamItem[]>([])
  const [avItems, setAVItems] = useState<PortalAVItem[]>([])
  const [avPolicy, setAVPolicy] = useState<string>("request_release")
  const [reqTarget, setReqTarget] = useState<PortalAVItem | null>(null)
  const [reqReason, setReqReason] = useState("")
  const [submitting, setSubmitting] = useState(false)
  const sel = useBulkSelection()

  const loadAll = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const [spamRes, avRes] = await Promise.all([
        api.getSpamQuarantine(),
        api.getAVQuarantine(),
      ])
      setSpamItems(spamRes.items ?? [])
      setAVItems(avRes.items ?? [])
      setAVPolicy(avRes.policy || "request_release")
    } catch {
      if (!silent) {
        toast.error(t("quarantinePortal.loadFailed"))
      }
    } finally {
      if (!silent) setLoading(false)
    }
  }, [t])

  useEffect(() => {
    loadAll()
  }, [loadAll])

  useMailEvents(() => {
    loadAll(true).catch(() => undefined)
  })

  const handleReleaseSpam = async (ids: string[], allowSender: boolean) => {
    if (ids.length === 0) return
    try {
      const res = await api.releaseSpamQuarantine(ids, allowSender)
      toast.success(
        allowSender
          ? t("quarantinePortal.releasedAllowed", { count: String(res.released) })
          : t("quarantinePortal.released", { count: String(res.released) })
      )
      sel.clear()
      await loadAll()
    } catch {
      toast.error(t("quarantinePortal.releaseFailed"))
    }
  }

  const handleDeleteSpam = async (ids: string[]) => {
    if (ids.length === 0) return
    try {
      const res = await api.deleteSpamQuarantine(ids)
      toast.success(t("quarantinePortal.deleted", { count: String(res.deleted) }))
      sel.clear()
      await loadAll()
    } catch {
      toast.error(t("quarantinePortal.deleteFailed"))
    }
  }

  const submitAVRequest = async () => {
    if (!reqTarget) return
    setSubmitting(true)
    try {
      await api.requestAVQuarantineRelease(reqTarget.id, reqReason.trim())
      toast.success(t("quarantinePortal.requestSent"))
      setReqTarget(null)
      setReqReason("")
      await loadAll()
    } catch {
      toast.error(t("quarantinePortal.requestFailed"))
    } finally {
      setSubmitting(false)
    }
  }

  const bulkActions: BulkAction[] = [
    { key: "release", label: t("spam.notSpam"), icon: MailCheck, onClick: () => handleReleaseSpam(sel.ids, false) },
    { key: "releaseAllow", label: t("spam.allowAndMove"), icon: MailCheck, onClick: () => handleReleaseSpam(sel.ids, true) },
    { key: "delete", label: t("common.delete"), icon: Trash2, onClick: () => handleDeleteSpam(sel.ids), destructive: true },
  ]

  return (
    <div className="space-y-4">
      <PageHeader
        icon={ShieldAlert}
        iconClassName="text-amber-500"
        title={t("quarantinePortal.title")}
        actions={
          <div className="flex items-center gap-2">
            {tab === "spam" && <BulkActionBar ids={sel.ids} actions={bulkActions} onClear={sel.clear} />}
            <Button variant="outline" size="sm" onClick={() => loadAll()} disabled={loading}>
              <RefreshCw className="h-4 w-4 mr-1" />
              {t("quarantinePortal.refresh")}
            </Button>
          </div>
        }
      />

      <p className="text-sm text-muted-foreground">{t("quarantinePortal.desc")}</p>

      <div className="flex items-center gap-2 border-b pb-2">
        <Button
          variant={tab === "spam" ? "default" : "ghost"}
          size="sm"
          onClick={() => setTab("spam")}
        >
          {t("quarantinePortal.tabSpam")}
          <Badge variant="secondary" className="ml-2">{spamItems.length}</Badge>
        </Button>
        <Button
          variant={tab === "av" ? "default" : "ghost"}
          size="sm"
          onClick={() => setTab("av")}
        >
          {t("quarantinePortal.tabAV")}
          <Badge variant="secondary" className="ml-2">{avItems.length}</Badge>
        </Button>
      </div>

      {loading ? (
        <div className="space-y-3">
          {[1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-16 w-full rounded-lg" />
          ))}
        </div>
      ) : tab === "spam" ? (
        spamItems.length === 0 ? (
          <div className="rounded-lg border p-8 text-center text-sm text-muted-foreground">
            {t("quarantinePortal.noSpam")}
          </div>
        ) : (
          <div className="rounded-lg border bg-card divide-y">
            {spamItems.map((item) => (
              <div
                key={item.id}
                className="flex items-start gap-3 p-4 hover:bg-accent/40 cursor-pointer"
                onClick={() => navigate(`/email/${item.id}`)}
              >
                <Checkbox
                  className="mt-1"
                  checked={sel.isSelected(item.id)}
                  onClick={(e) => e.stopPropagation()}
                  onCheckedChange={() => sel.toggle(item.id)}
                />
                <div className="flex-1 min-w-0">
                  <div className="font-medium truncate">{item.from}</div>
                  <div className="text-sm truncate">
                    <span className="font-medium">{item.subject}</span>
                    {item.preview && <span className="text-muted-foreground"> - {item.preview}</span>}
                  </div>
                  <div className="text-xs text-muted-foreground mt-1">{formatAbsolute(item.date)}</div>
                </div>
                <div className="flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                  <Button size="sm" variant="outline" onClick={() => handleReleaseSpam([item.id], false)}>
                    <MailCheck className="h-4 w-4 mr-1" />
                    {t("spam.notSpam")}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => handleReleaseSpam([item.id], true)}>
                    {t("spam.allowAndMove")}
                  </Button>
                  <Button size="sm" variant="ghost" className="text-destructive" onClick={() => handleDeleteSpam([item.id])}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )
      ) : avPolicy === "admin_only" ? (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-sm">
          {t("quarantinePortal.avAdminOnlyNotice")}
        </div>
      ) : avItems.length === 0 ? (
        <div className="rounded-lg border p-8 text-center text-sm text-muted-foreground">
          {t("quarantinePortal.noAV")}
        </div>
      ) : (
        <div className="rounded-lg border bg-card divide-y">
          {avItems.map((item) => (
            <div key={item.id} className="flex items-start justify-between gap-4 p-4">
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2 flex-wrap">
                  <Badge variant="outline">{item.direction}</Badge>
                  <Badge variant="destructive">{item.virus_name}</Badge>
                  {item.infected_file && <code className="text-xs bg-muted px-1.5 py-0.5 rounded">{item.infected_file}</code>}
                </div>
                <div className="text-sm font-medium truncate">{item.subject || t("quarantinePortal.noSubject")}</div>
                <div className="text-xs text-muted-foreground">
                  {item.from} &rarr; {item.recipients?.join(", ")} ({item.size_bytes} B)
                </div>
                {item.release_request_status === "pending" && (
                  <Badge variant="secondary">{t("quarantinePortal.requestPending")}</Badge>
                )}
                {item.release_request_status === "denied" && (
                  <p className="text-xs text-destructive">{t("quarantinePortal.requestDenied")} {item.decision_reason}</p>
                )}
              </div>
              <div className="shrink-0">
                {item.status === "held" && (item.release_request_status === "" || item.release_request_status === "denied") && (
                  <Button size="sm" variant="outline" onClick={() => setReqTarget(item)}>
                    <Send className="h-4 w-4 mr-1" />
                    {t("quarantinePortal.requestRelease")}
                  </Button>
                )}
                {item.status === "released" && (
                  <Badge>{t("quarantinePortal.avReleased")}</Badge>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <Dialog open={reqTarget !== null} onOpenChange={(open) => { if (!open) setReqTarget(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("quarantinePortal.requestDialogTitle")}</DialogTitle>
            <DialogDescription>{t("quarantinePortal.requestDialogDesc")}</DialogDescription>
          </DialogHeader>
          <Input
            value={reqReason}
            onChange={(e) => setReqReason(e.target.value)}
            placeholder={t("quarantinePortal.reasonPlaceholder")}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setReqTarget(null)}>{t("common.cancel")}</Button>
            <Button onClick={submitAVRequest} disabled={submitting}>{t("quarantinePortal.submitRequest")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
