import { useState, useEffect, useCallback } from "react"
import { useNavigate } from "react-router-dom"
import {
  MailMinus,
  RefreshCw,
  Archive,
  Trash2,
  Ban,
  ExternalLink,
  ShieldCheck,
  RotateCcw,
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
import api, { type SubscriptionItem } from "@/utils/api"
import { useBulkSelection } from "@/hooks/useBulkSelection"

function safeWebURL(raw?: string): string | null {
  if (!raw) return null
  try {
    const parsed = new URL(raw)
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString()
    }
    return null
  } catch {
    return null
  }
}

function senderDisplayName(item: SubscriptionItem): string {
  return item.listName || item.senderName || item.senderEmail
}

function methodLabelKey(method?: string): string {
  if (method === "one_click") return "subscriptions.methodOneClick"
  if (method === "mailto") return "subscriptions.methodMailto"
  return "subscriptions.methodLink"
}

function statusLabelKey(status: string): string {
  switch (status) {
    case "unsubscribed":
      return "subscriptions.statusUnsubscribed"
    case "manual_required":
      return "subscriptions.statusManual"
    case "failed":
      return "subscriptions.statusFailed"
    default:
      return "subscriptions.statusActive"
  }
}

function subscriptionDialogDescKey(method?: string): string {
  if (method === "one_click") return "subscriptions.dialogDescOneClick"
  if (method === "mailto") return "subscriptions.dialogDescMailto"
  return "subscriptions.dialogDescLink"
}

function subscriptionBadgeVariant(status: string): "secondary" | "destructive" | "outline" {
  if (status === "unsubscribed") return "secondary"
  return status === "failed" ? "destructive" : "outline"
}

function SubscriptionStatGrid({ summary }: { summary: { totalSenders: number; totalMessages: number; oneClickReady: number; unsubscribed: number } }) {
  const { t } = useI18n()
  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
      <StatCard label={t("subscriptions.statSenders")} value={summary.totalSenders} />
      <StatCard label={t("subscriptions.statMessages")} value={summary.totalMessages} />
      <StatCard label={t("subscriptions.statOneClick")} value={summary.oneClickReady} />
      <StatCard label={t("subscriptions.statUnsubscribed")} value={summary.unsubscribed} />
    </div>
  )
}

export function SubscriptionsPage() {
  const navigate = useNavigate()
  const { t } = useI18n()
  const [loading, setLoading] = useState(true)
  const [enabled, setEnabled] = useState(true)
  const [items, setItems] = useState<SubscriptionItem[]>([])
  const [summary, setSummary] = useState({ totalSenders: 0, totalMessages: 0, oneClickReady: 0, unsubscribed: 0 })
  const [search, setSearch] = useState("")
  const [statusFilter, setStatusFilter] = useState("all")
  const [sortBy, setSortBy] = useState("count")
  const [includeArchive, setIncludeArchive] = useState(false)
  const [includeSpam, setIncludeSpam] = useState(false)
  const [target, setTarget] = useState<SubscriptionItem | null>(null)
  const [optArchive, setOptArchive] = useState(false)
  const [optDelete, setOptDelete] = useState(false)
  const [optBlock, setOptBlock] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const sel = useBulkSelection()

  const loadList = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const res = await api.getSubscriptions({
        q: search.trim() || undefined,
        status: statusFilter,
        sort: sortBy,
        includeArchive,
        includeSpam,
      })
      setEnabled(res.enabled)
      setItems(res.items ?? [])
      setSummary(res.summary ?? { totalSenders: 0, totalMessages: 0, oneClickReady: 0, unsubscribed: 0 })
    } catch {
      if (!silent) toast.error(t("subscriptions.loadFailed"))
    } finally {
      if (!silent) setLoading(false)
    }
  }, [search, statusFilter, sortBy, includeArchive, includeSpam, t])

  useEffect(() => {
    loadList()
  }, [loadList])

  useMailEvents(() => {
    loadList(true).catch(() => undefined)
  })

  const openUnsubDialog = (item: SubscriptionItem) => {
    setTarget(item)
    setOptArchive(false)
    setOptDelete(false)
    setOptBlock(false)
  }

  const handleConfirmUnsubscribe = async () => {
    if (!target) return
    setSubmitting(true)
    try {
      const res = await api.unsubscribeSender({
        key: target.key,
        messageId: target.latestMessageId,
        archiveExisting: optArchive,
        deleteExisting: optDelete,
        blockSender: optBlock,
        includeArchive,
        includeSpam,
      })
      if (res.method === "one_click") {
        toast.success(t("subscriptions.successOneClick"))
      } else if (res.method === "mailto") {
        toast.success(t("subscriptions.successMailto"))
      } else {
        toast.success(t("subscriptions.successManual"))
        const url = safeWebURL(res.webUrl)
        if (url) window.open(url, "_blank", "noopener,noreferrer")
      }
      setTarget(null)
      await loadList(true)
    } catch {
      toast.error(t("subscriptions.failed"))
    } finally {
      setSubmitting(false)
    }
  }

  const handleBulk = async (action: "archive" | "delete" | "block" | "mark_active", keys?: string[]) => {
    const targetKeys = keys ?? sel.ids
    if (targetKeys.length === 0) return
    try {
      const res = await api.bulkSubscriptionAction({
        keys: targetKeys,
        action,
        includeArchive,
        includeSpam,
      })
      toast.success(
        t("subscriptions.bulkDone", {
          senders: String(res.affectedSenders),
          messages: String(res.affectedMessages),
        }),
      )
      sel.clear()
      await loadList(true)
    } catch {
      toast.error(t("subscriptions.bulkFailed"))
    }
  }

  const allSelected = items.length > 0 && items.every((item) => sel.isSelected(item.key))
  const dialogDescKey = subscriptionDialogDescKey(target?.method)

  return (
    <div className="space-y-4">
      <div className="space-y-1">
        <PageHeader
          icon={MailMinus}
          title={t("subscriptions.title")}
          actions={
            <Button variant="outline" size="sm" onClick={() => loadList()}>
              <RefreshCw className="mr-2 h-4 w-4" />
              {t("subscriptions.refresh")}
            </Button>
          }
        />
        <p className="text-sm text-muted-foreground">{t("subscriptions.subtitle")}</p>
      </div>

      {!enabled && (
        <div className="rounded-md border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-100">
          {t("subscriptions.disabledNotice")}
        </div>
      )}

      <SubscriptionStatGrid summary={summary} />

      <div className="flex flex-wrap items-center gap-3 rounded-lg border bg-card p-3">
        <Input
          className="w-full sm:w-64"
          placeholder={t("subscriptions.searchPlaceholder")}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          className="h-9 rounded-md border bg-background px-3 text-sm"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          <option value="all">{t("subscriptions.statusAll")}</option>
          <option value="active">{t("subscriptions.statusActive")}</option>
          <option value="unsubscribed">{t("subscriptions.statusUnsubscribed")}</option>
          <option value="manual_required">{t("subscriptions.statusManual")}</option>
          <option value="failed">{t("subscriptions.statusFailed")}</option>
          <option value="blocked">{t("subscriptions.statusBlocked")}</option>
        </select>
        <select
          className="h-9 rounded-md border bg-background px-3 text-sm"
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
        >
          <option value="count">{t("subscriptions.sortCount")}</option>
          <option value="frequency">{t("subscriptions.sortFrequency")}</option>
          <option value="recent">{t("subscriptions.sortRecent")}</option>
          <option value="name">{t("subscriptions.sortName")}</option>
        </select>
        <label className="flex items-center gap-2 text-sm">
          <Checkbox checked={includeArchive} onCheckedChange={(v) => setIncludeArchive(v === true)} />
          <span>{t("subscriptions.includeArchive")}</span>
        </label>
        <label className="flex items-center gap-2 text-sm">
          <Checkbox checked={includeSpam} onCheckedChange={(v) => setIncludeSpam(v === true)} />
          <span>{t("subscriptions.includeSpam")}</span>
        </label>
      </div>

      {sel.count > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/40 px-3 py-2">
          <span className="text-sm text-muted-foreground">{t("bulk.selectedCount", { count: String(sel.count) })}</span>
          <Button variant="outline" size="sm" onClick={() => handleBulk("archive")}>
            <Archive className="mr-1 h-4 w-4" />
            {t("subscriptions.bulkArchive")}
          </Button>
          <Button variant="destructive" size="sm" onClick={() => handleBulk("delete")}>
            <Trash2 className="mr-1 h-4 w-4" />
            {t("subscriptions.bulkDelete")}
          </Button>
          <Button variant="outline" size="sm" onClick={() => handleBulk("block")}>
            <Ban className="mr-1 h-4 w-4" />
            {t("subscriptions.bulkBlock")}
          </Button>
          <Button variant="ghost" size="sm" onClick={sel.clear}>
            {t("subscriptions.cancel")}
          </Button>
        </div>
      )}

      <div className="rounded-lg border bg-card">
        {loading ? (
          <div className="space-y-2 p-4">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : items.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-4 py-12 text-center">
            <MailMinus className="h-10 w-10 text-muted-foreground" />
            <h3 className="mt-3 text-base font-medium">{t("subscriptions.emptyTitle")}</h3>
            <p className="mt-1 text-sm text-muted-foreground">{t("subscriptions.emptyDesc")}</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="border-b bg-muted/40 text-left text-xs uppercase text-muted-foreground">
                <tr>
                  <th className="w-10 px-3 py-2">
                    <Checkbox
                      checked={allSelected}
                      onCheckedChange={() => sel.toggleAll(items.map((it) => it.key))}
                    />
                  </th>
                  <th className="px-3 py-2">{t("subscriptions.colSender")}</th>
                  <th className="px-3 py-2">{t("subscriptions.colVolume")}</th>
                  <th className="px-3 py-2">{t("subscriptions.colFrequency")}</th>
                  <th className="px-3 py-2">{t("subscriptions.colMethod")}</th>
                  <th className="px-3 py-2">{t("subscriptions.colStatus")}</th>
                  <th className="px-3 py-2 text-right">{t("subscriptions.colActions")}</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {items.map((item) => (
                  <SubscriptionRow
                    key={item.key}
                    item={item}
                    selected={sel.isSelected(item.key)}
                    enabled={enabled}
                    onToggle={() => sel.toggle(item.key)}
                    onUnsubscribe={() => openUnsubDialog(item)}
                    onOpenLatest={() => navigate(`/email/${encodeURIComponent(item.latestMessageId)}`)}
                    onMarkActive={() => handleBulk("mark_active", [item.key])}
                    t={t}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <Dialog open={target !== null} onOpenChange={(open) => { if (!open) setTarget(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("subscriptions.dialogTitle", { name: target ? senderDisplayName(target) : "" })}</DialogTitle>
            <DialogDescription>{t(dialogDescKey)}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={optArchive}
                onCheckedChange={(v) => {
                  setOptArchive(v === true)
                  if (v === true) setOptDelete(false)
                }}
              />
              <span>{t("subscriptions.optArchive")}</span>
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={optDelete}
                onCheckedChange={(v) => {
                  setOptDelete(v === true)
                  if (v === true) setOptArchive(false)
                }}
              />
              <span>{t("subscriptions.optDelete")}</span>
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={optBlock} onCheckedChange={(v) => setOptBlock(v === true)} />
              <span>{t("subscriptions.optBlock")}</span>
            </label>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTarget(null)}>{t("subscriptions.cancel")}</Button>
            <Button onClick={handleConfirmUnsubscribe} disabled={submitting}>
              {t("subscriptions.confirm")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

function StatCard({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border bg-card p-3">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="mt-1 text-2xl font-semibold">{value}</div>
    </div>
  )
}

function SubscriptionStatusCell({ status, blocked }: { status: string; blocked: boolean }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center gap-1">
      <Badge variant={subscriptionBadgeVariant(status)}>{t(statusLabelKey(status))}</Badge>
      {blocked && <Badge variant="destructive">{t("subscriptions.blockedBadge")}</Badge>}
    </div>
  )
}

function SubscriptionMethodCell({ method, oneClickAvailable, dkimVerified }: {
  method?: string
  oneClickAvailable: boolean
  dkimVerified: boolean
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center gap-1">
      <Badge variant={oneClickAvailable ? "default" : "secondary"}>{t(methodLabelKey(method))}</Badge>
      {dkimVerified ? (
        <Badge variant="outline" className="gap-1 border-emerald-500 text-emerald-700 dark:text-emerald-300">
          <ShieldCheck className="h-3 w-3" />{t("subscriptions.dkimBadge")}
        </Badge>
      ) : (
        <Badge variant="outline" className="text-muted-foreground">{t("subscriptions.dkimUnverified")}</Badge>
      )}
    </div>
  )
}

function SubscriptionRow({
  item,
  selected,
  enabled,
  onToggle,
  onUnsubscribe,
  onOpenLatest,
  onMarkActive,
  t,
}: {
  item: SubscriptionItem
  selected: boolean
  enabled: boolean
  onToggle: () => void
  onUnsubscribe: () => void
  onOpenLatest: () => void
  onMarkActive: () => void
  t: (key: string, params?: Record<string, string>) => string
}) {
  const safeUrl = safeWebURL(item.webUrl)
  const displayName = senderDisplayName(item)
  return (
    <tr className="hover:bg-muted/30">
      <td className="px-3 py-3">
        <Checkbox checked={selected} onCheckedChange={onToggle} />
      </td>
      <td className="px-3 py-3">
        <div className="font-medium">{displayName}</div>
        <div className="text-xs text-muted-foreground">{item.senderEmail}</div>
        {item.listId && <div className="text-[11px] text-muted-foreground">{item.listId}</div>}
        {item.recentSubjects[0] && (
          <div className="mt-1 truncate text-xs text-muted-foreground max-w-xs">{item.recentSubjects[0]}</div>
        )}
      </td>
      <td className="px-3 py-3">
        <div>{item.messageCount}</div>
        {item.unreadCount > 0 && (
          <div className="text-xs text-muted-foreground">{t("subscriptions.unreadCount", { count: String(item.unreadCount) })}</div>
        )}
        {item.lastSeen && (
          <div className="text-[11px] text-muted-foreground">{formatAbsolute(item.lastSeen)}</div>
        )}
      </td>
      <td className="px-3 py-3 text-muted-foreground">
        {item.frequencyPerWeek > 0
          ? t("subscriptions.freqPerWeek", { count: String(item.frequencyPerWeek) })
          : t("subscriptions.freqOnce")}
      </td>
      <td className="px-3 py-3">
        <SubscriptionMethodCell method={item.method} oneClickAvailable={item.oneClickAvailable} dkimVerified={item.dkimVerified} />
      </td>
      <td className="px-3 py-3">
        <SubscriptionStatusCell status={item.status} blocked={item.blocked} />
      </td>
      <td className="px-3 py-3 text-right">
        <div className="flex justify-end gap-1">
          <Button variant="ghost" size="sm" onClick={onOpenLatest} title={t("subscriptions.viewLatest")}>
            {t("subscriptions.viewLatest")}
          </Button>
          {item.status === "unsubscribed" ? (
            <Button variant="outline" size="sm" onClick={onMarkActive}>
              <RotateCcw className="mr-1 h-3.5 w-3.5" />
              {t("subscriptions.markActive")}
            </Button>
          ) : item.method === "http_link" && safeUrl ? (
            <Button variant="outline" size="sm" disabled={!enabled} onClick={onUnsubscribe}>
              <ExternalLink className="mr-1 h-3.5 w-3.5" />
              {t("subscriptions.openLink")}
            </Button>
          ) : (
            <Button size="sm" disabled={!enabled} onClick={onUnsubscribe}>
              <MailMinus className="mr-1 h-3.5 w-3.5" />
              {item.status === "failed" ? t("subscriptions.retry") : t("subscriptions.unsubscribe")}
            </Button>
          )}
        </div>
      </td>
    </tr>
  )
}
