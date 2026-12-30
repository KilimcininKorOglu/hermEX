import { useCallback, useEffect, useState } from "react"
import { Archive, HardDrive, Paperclip, RefreshCw, ShieldAlert, Trash2, MessagesSquare, FileText } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { useConfirm } from "@/components/confirm-dialog"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { Progress } from "@/components/ui/progress"
import { useI18n } from "@/hooks/useI18n"
import { formatAbsolute } from "@/utils/date"
import { notifyMailChanged, useMailEvents } from "@/utils/mailEvents"
import { formatStorageBytes } from "@/utils/settingsRecords"
import api, {
  type StorageLargestAttachment,
  type StorageLargestMessage,
  type StorageOldestConversation,
  type StorageOverview,
} from "@/utils/api"

type StorageTab = "messages" | "attachments" | "conversations"

function barColorClass(pct: number): string {
  if (pct >= 95) return "bg-red-600"
  if (pct >= 90) return "bg-orange-500"
  if (pct >= 80) return "bg-amber-500"
  return "bg-primary"
}

function StorageOverviewCard({
  overview,
  thresholds,
  canArchiveOnline,
  busy,
  onRunAction,
}: {
  overview: StorageOverview
  thresholds: number[]
  canArchiveOnline: boolean
  busy: boolean
  onRunAction: (payload: Parameters<typeof api.runStorageCleanup>[0], confirmKey?: string) => void
}) {
  const { t } = useI18n()
  return (
    <section className="rounded-xl border bg-card p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <HardDrive className="h-5 w-5 text-primary" />
          <span className="text-lg font-semibold">
            {overview.effectiveLimitBytes > 0
              ? t("storage.usedOfLimit", {
                  used: formatStorageBytes(overview.usedBytes),
                  limit: formatStorageBytes(overview.effectiveLimitBytes),
                  pct: String(overview.percent),
                })
              : t("storage.unlimitedUsed", { used: formatStorageBytes(overview.usedBytes) })}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {thresholds.map((thr) => (
            <Badge key={thr} variant={overview.percent >= thr && overview.effectiveLimitBytes > 0 ? "destructive" : "secondary"}>
              %{thr}
            </Badge>
          ))}
          {canArchiveOnline && <Badge variant="outline">{t("storage.onlineArchiveReady")}</Badge>}
        </div>
      </div>
      {overview.effectiveLimitBytes > 0 && (
        <div className="space-y-1">
          <Progress value={Math.min(overview.percent, 100)} className={`h-3 [&>div]:${barColorClass(overview.percent)}`} />
          <p className="text-xs text-muted-foreground">
            {t("storage.remaining", {
              size: formatStorageBytes(overview.remainingBytes),
              messages: String(overview.totalMessages),
              attachments: formatStorageBytes(overview.attachmentBytes),
            })}
          </p>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" disabled={busy || overview.trashMessages === 0} onClick={() => onRunAction({ action: "empty_trash" }, "storage.confirmEmptyTrash")}>
          <Trash2 className="mr-1.5 h-4 w-4" />
          {t("storage.emptyTrash", { size: formatStorageBytes(overview.trashBytes) })}
        </Button>
        <Button size="sm" variant="outline" disabled={busy || overview.junkMessages === 0} onClick={() => onRunAction({ action: "empty_junk" }, "storage.confirmEmptyJunk")}>
          <ShieldAlert className="mr-1.5 h-4 w-4" />
          {t("storage.emptyJunk", { size: formatStorageBytes(overview.junkBytes) })}
        </Button>
        <Button size="sm" variant="destructive" disabled={busy || (overview.trashMessages === 0 && overview.junkMessages === 0)} onClick={() => onRunAction({ action: "empty_trash_and_junk" }, "storage.confirmEmptyBoth")}>
          {t("storage.emptyBoth")}
        </Button>
      </div>
    </section>
  )
}

function StorageFoldersSection({
  folders,
  folderFilter,
  onSelect,
}: {
  folders: StorageOverview["folders"]
  folderFilter: string
  onSelect: (slug: string) => void
}) {
  const { t } = useI18n()
  if (!folders || folders.length === 0) return null
  return (
    <section className="rounded-xl border bg-card p-5 space-y-3">
      <h3 className="text-sm font-semibold">{t("storage.byFolder")}</h3>
      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
        {folders.map((f) => (
          <button
            key={f.folderId}
            type="button"
            onClick={() => onSelect(folderFilter === f.slug ? "all" : f.slug)}
            className={`rounded-lg border p-3 text-left transition hover:bg-muted/50 ${folderFilter === f.slug ? "border-primary bg-primary/5" : ""}`}
          >
            <div className="font-medium text-sm truncate">{f.name || f.slug}</div>
            <div className="text-xs text-muted-foreground">{formatStorageBytes(f.totalBytes)} · {f.messageCount}</div>
          </button>
        ))}
      </div>
    </section>
  )
}

function StorageMessagesTab({
  messages,
  loading,
  busy,
  selectedIDs,
  canArchiveOnline,
  onToggleID,
  onRunAction,
}: {
  messages: StorageLargestMessage[]
  loading: boolean
  busy: boolean
  selectedIDs: string[]
  canArchiveOnline: boolean
  onToggleID: (id: string) => void
  onRunAction: (payload: Parameters<typeof api.runStorageCleanup>[0], confirmKey?: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="space-y-3">
      {selectedIDs.length > 0 && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" disabled={busy} onClick={() => onRunAction({ action: "archive", ids: selectedIDs, fallbackLocalArchive: !canArchiveOnline })}>
            <Archive className="mr-1.5 h-4 w-4" />{t("storage.archiveSelected", { count: String(selectedIDs.length) })}
          </Button>
          <Button size="sm" variant="outline" disabled={busy} onClick={() => onRunAction({ action: "trash", ids: selectedIDs })}>
            {t("storage.trashSelected")}
          </Button>
          <Button size="sm" variant="destructive" disabled={busy} onClick={() => onRunAction({ action: "delete_permanent", ids: selectedIDs }, "storage.confirmPermanentDelete")}>
            {t("storage.deletePermanentSelected")}
          </Button>
        </div>
      )}
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b text-left text-xs text-muted-foreground">
              <th className="py-2 pr-2 w-8" />
              <th className="py-2 pr-3">{t("storage.colSubject")}</th>
              <th className="py-2 pr-3">{t("storage.colFolder")}</th>
              <th className="py-2 pr-3">{t("storage.colDate")}</th>
              <th className="py-2 pr-3 text-right">{t("storage.colSize")}</th>
              <th className="py-2 text-right">{t("storage.colActions")}</th>
            </tr>
          </thead>
          <tbody>
            {messages.map((m) => (
              <tr key={m.id} className="border-b last:border-0">
                <td className="py-2 pr-2"><Checkbox checked={selectedIDs.includes(m.id)} onCheckedChange={() => onToggleID(m.id)} /></td>
                <td className="py-2 pr-3">
                  <div className="font-medium truncate max-w-xs">{m.subject || t("storage.noSubject")}</div>
                  <div className="text-xs text-muted-foreground truncate max-w-xs">{m.from}</div>
                </td>
                <td className="py-2 pr-3 text-xs">{m.folderName || m.folder}</td>
                <td className="py-2 pr-3 text-xs whitespace-nowrap">{m.date ? formatAbsolute(m.date) : ""}</td>
                <td className="py-2 pr-3 text-right font-medium whitespace-nowrap">{formatStorageBytes(m.sizeBytes)}</td>
                <td className="py-2 text-right whitespace-nowrap space-x-1">
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => onRunAction({ action: "archive", ids: [m.id], fallbackLocalArchive: !canArchiveOnline })}>{t("storage.archive")}</Button>
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => onRunAction({ action: "trash", ids: [m.id] })}>{t("storage.trash")}</Button>
                  <Button size="sm" variant="ghost" className="text-destructive" disabled={busy} onClick={() => onRunAction({ action: "delete_permanent", ids: [m.id] }, "storage.confirmPermanentDelete")}>{t("storage.deletePermanent")}</Button>
                </td>
              </tr>
            ))}
            {!loading && messages.length === 0 && (
              <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">{t("storage.empty")}</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function StorageAttachmentsTab({
  attachments,
  loading,
  busy,
  selectedAtts,
  canArchiveOnline,
  attKey,
  onToggleAtt,
  parseAttSelections,
  onRunAction,
}: {
  attachments: StorageLargestAttachment[]
  loading: boolean
  busy: boolean
  selectedAtts: string[]
  canArchiveOnline: boolean
  attKey: (a: StorageLargestAttachment) => string
  onToggleAtt: (key: string) => void
  parseAttSelections: () => { id: string; attachNum: number }[]
  onRunAction: (payload: Parameters<typeof api.runStorageCleanup>[0], confirmKey?: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="space-y-3">
      {selectedAtts.length > 0 && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="destructive" disabled={busy} onClick={() => onRunAction({ action: "strip_attachments", attachments: parseAttSelections() }, "storage.confirmStripAttachments")}>
            {t("storage.stripSelected", { count: String(selectedAtts.length) })}
          </Button>
        </div>
      )}
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b text-left text-xs text-muted-foreground">
              <th className="py-2 pr-2 w-8" />
              <th className="py-2 pr-3">{t("storage.colFilename")}</th>
              <th className="py-2 pr-3">{t("storage.colSubject")}</th>
              <th className="py-2 pr-3 text-right">{t("storage.colSize")}</th>
              <th className="py-2 text-right">{t("storage.colActions")}</th>
            </tr>
          </thead>
          <tbody>
            {attachments.map((a) => {
              const key = attKey(a)
              return (
                <tr key={key} className="border-b last:border-0">
                  <td className="py-2 pr-2"><Checkbox disabled={!a.strippable} checked={selectedAtts.includes(key)} onCheckedChange={() => onToggleAtt(key)} /></td>
                  <td className="py-2 pr-3">
                    <div className="font-medium truncate max-w-xs">{a.filename}</div>
                    <div className="text-xs text-muted-foreground">{a.contentType}</div>
                  </td>
                  <td className="py-2 pr-3">
                    <div className="truncate max-w-xs">{a.subject || t("storage.noSubject")}</div>
                    <div className="text-xs text-muted-foreground">{a.from}</div>
                  </td>
                  <td className="py-2 pr-3 text-right font-medium whitespace-nowrap">{formatStorageBytes(a.sizeBytes)}</td>
                  <td className="py-2 text-right whitespace-nowrap space-x-1">
                    {a.strippable ? (
                      <Button size="sm" variant="outline" disabled={busy} onClick={() => onRunAction({ action: "strip_attachments", attachments: [{ id: a.id, attachNum: a.attachNum }] }, "storage.confirmStripAttachments")}>{t("storage.stripKeepMail")}</Button>
                    ) : (
                      <Badge variant="secondary">{t("storage.smimeProtected")}</Badge>
                    )}
                    <Button size="sm" variant="ghost" disabled={busy} onClick={() => onRunAction({ action: "archive", ids: [a.id], fallbackLocalArchive: !canArchiveOnline })}>{t("storage.archive")}</Button>
                  </td>
                </tr>
              )
            })}
            {!loading && attachments.length === 0 && (
              <tr><td colSpan={5} className="py-6 text-center text-muted-foreground">{t("storage.empty")}</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function StorageConversationsTab({
  conversations,
  loading,
  busy,
  canArchiveOnline,
  onRunAction,
}: {
  conversations: StorageOldestConversation[]
  loading: boolean
  busy: boolean
  canArchiveOnline: boolean
  onRunAction: (payload: Parameters<typeof api.runStorageCleanup>[0], confirmKey?: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-xs text-muted-foreground">
            <th className="py-2 pr-3">{t("storage.colSubject")}</th>
            <th className="py-2 pr-3">{t("storage.colCount")}</th>
            <th className="py-2 pr-3">{t("storage.colLastActivity")}</th>
            <th className="py-2 pr-3 text-right">{t("storage.colSize")}</th>
            <th className="py-2 text-right">{t("storage.colActions")}</th>
          </tr>
        </thead>
        <tbody>
          {conversations.map((c) => {
            const ids = c.messages.map((r) => r.id)
            return (
              <tr key={c.key} className="border-b last:border-0">
                <td className="py-2 pr-3">
                  <div className="font-medium truncate max-w-xs">{c.subject}</div>
                  <div className="text-xs text-muted-foreground truncate max-w-xs">{c.participants.join(", ")}</div>
                </td>
                <td className="py-2 pr-3 text-xs">{c.messageCount}</td>
                <td className="py-2 pr-3 text-xs whitespace-nowrap">{c.newestDate ? formatAbsolute(c.newestDate) : ""}</td>
                <td className="py-2 pr-3 text-right font-medium whitespace-nowrap">{formatStorageBytes(c.totalBytes)}</td>
                <td className="py-2 text-right whitespace-nowrap space-x-1">
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => onRunAction({ action: "archive", ids, fallbackLocalArchive: !canArchiveOnline })}>{t("storage.archive")}</Button>
                  <Button size="sm" variant="ghost" disabled={busy} onClick={() => onRunAction({ action: "trash", ids })}>{t("storage.trash")}</Button>
                  <Button size="sm" variant="ghost" className="text-destructive" disabled={busy} onClick={() => onRunAction({ action: "delete_permanent", ids }, "storage.confirmPermanentDelete")}>{t("storage.deletePermanent")}</Button>
                </td>
              </tr>
            )
          })}
          {!loading && conversations.length === 0 && (
            <tr><td colSpan={5} className="py-6 text-center text-muted-foreground">{t("storage.empty")}</td></tr>
          )}
        </tbody>
      </table>
    </div>
  )
}

function StorageTabHeader({
  tab,
  olderDays,
  convSort,
  onTabChange,
  onOlderDaysChange,
  onConvSortChange,
}: {
  tab: StorageTab
  olderDays: number
  convSort: "oldest" | "size"
  onTabChange: (tab: StorageTab) => void
  onOlderDaysChange: (days: number) => void
  onConvSortChange: (sort: "oldest" | "size") => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant={tab === "messages" ? "default" : "outline"} onClick={() => onTabChange("messages")}>
          <FileText className="mr-1.5 h-4 w-4" />
          {t("storage.tabMessages")}
        </Button>
        <Button size="sm" variant={tab === "attachments" ? "default" : "outline"} onClick={() => onTabChange("attachments")}>
          <Paperclip className="mr-1.5 h-4 w-4" />
          {t("storage.tabAttachments")}
        </Button>
        <Button size="sm" variant={tab === "conversations" ? "default" : "outline"} onClick={() => onTabChange("conversations")}>
          <MessagesSquare className="mr-1.5 h-4 w-4" />
          {t("storage.tabConversations")}
        </Button>
      </div>

      {tab === "conversations" && (
        <div className="flex items-center gap-2 text-sm">
          <select
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={olderDays}
            onChange={(e) => onOlderDaysChange(Number(e.target.value))}
          >
            <option value={90}>{t("storage.older90")}</option>
            <option value={180}>{t("storage.older180")}</option>
            <option value={365}>{t("storage.older365")}</option>
            <option value={730}>{t("storage.older730")}</option>
            <option value={0}>{t("storage.olderAll")}</option>
          </select>
          <select
            className="h-8 rounded-md border bg-background px-2 text-xs"
            value={convSort}
            onChange={(e) => onConvSortChange(e.target.value === "size" ? "size" : "oldest")}
          >
            <option value="oldest">{t("storage.sortOldest")}</option>
            <option value="size">{t("storage.sortSize")}</option>
          </select>
        </div>
      )}
    </div>
  )
}

function StorageTabPanel({
  tab,
  messages,
  attachments,
  conversations,
  loading,
  busy,
  selectedIDs,
  selectedAtts,
  canArchiveOnline,
  attKey,
  onToggleID,
  onToggleAtt,
  parseAttSelections,
  onRunAction,
}: {
  tab: StorageTab
  messages: StorageLargestMessage[]
  attachments: StorageLargestAttachment[]
  conversations: StorageOldestConversation[]
  loading: boolean
  busy: boolean
  selectedIDs: string[]
  selectedAtts: string[]
  canArchiveOnline: boolean
  attKey: (a: StorageLargestAttachment) => string
  onToggleID: (id: string) => void
  onToggleAtt: (key: string) => void
  parseAttSelections: () => { id: string; attachNum: number }[]
  onRunAction: (payload: Parameters<typeof api.runStorageCleanup>[0], confirmKey?: string) => void
}) {
  if (tab === "messages") {
    return (
      <StorageMessagesTab
        messages={messages}
        loading={loading}
        busy={busy}
        selectedIDs={selectedIDs}
        canArchiveOnline={canArchiveOnline}
        onToggleID={onToggleID}
        onRunAction={onRunAction}
      />
    )
  }
  if (tab === "attachments") {
    return (
      <StorageAttachmentsTab
        attachments={attachments}
        loading={loading}
        busy={busy}
        selectedAtts={selectedAtts}
        canArchiveOnline={canArchiveOnline}
        attKey={attKey}
        onToggleAtt={onToggleAtt}
        parseAttSelections={parseAttSelections}
        onRunAction={onRunAction}
      />
    )
  }
  return (
    <StorageConversationsTab
      conversations={conversations}
      loading={loading}
      busy={busy}
      canArchiveOnline={canArchiveOnline}
      onRunAction={onRunAction}
    />
  )
}

export function StoragePage() {
  const { t } = useI18n()
  const confirm = useConfirm()
  const [tab, setTab] = useState<StorageTab>("messages")
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [overview, setOverview] = useState<StorageOverview | null>(null)
  const [messages, setMessages] = useState<StorageLargestMessage[]>([])
  const [attachments, setAttachments] = useState<StorageLargestAttachment[]>([])
  const [conversations, setConversations] = useState<StorageOldestConversation[]>([])
  const [folderFilter, setFolderFilter] = useState("all")
  const [olderDays, setOlderDays] = useState(180)
  const [convSort, setConvSort] = useState<"oldest" | "size">("oldest")
  const [selectedIDs, setSelectedIDs] = useState<string[]>([])
  const [selectedAtts, setSelectedAtts] = useState<string[]>([])

  const loadAll = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const folderArg = folderFilter === "all" ? undefined : folderFilter
      const [ov, msgs, atts, convs] = await Promise.all([
        api.getStorageOverview(),
        api.getStorageLargestMessages({ folder: folderArg, limit: 50 }),
        api.getStorageLargestAttachments({ folder: folderArg, limit: 50 }),
        api.getStorageOldestConversations({ folder: folderArg, olderThanDays: olderDays, sort: convSort, limit: 50 }),
      ])
      setOverview(ov)
      setMessages(msgs.items ?? [])
      setAttachments(atts.items ?? [])
      setConversations(convs.items ?? [])
    } catch {
      if (!silent) toast.error(t("storage.loadFailed"))
    } finally {
      if (!silent) setLoading(false)
    }
  }, [folderFilter, olderDays, convSort, t])

  useEffect(() => {
    void loadAll()
  }, [loadAll])

  useMailEvents(() => {
    void loadAll(true)
  })

  const runAction = async (
    payload: Parameters<typeof api.runStorageCleanup>[0],
    confirmKey?: string,
  ) => {
    if (confirmKey) {
      const ok = await confirm({
        title: t("storage.confirmTitle"),
        message: t(confirmKey),
        confirmLabel: t("common.confirm"),
        destructive: payload.action !== "archive",
      })
      if (!ok) return
    }
    setBusy(true)
    try {
      const res = await api.runStorageCleanup(payload)
      toast.success(
        t("storage.cleanupDone", {
          count: String(res.processed),
          size: formatStorageBytes(res.reclaimedBytes),
        }),
      )
      setSelectedIDs([])
      setSelectedAtts([])
      notifyMailChanged()
      await loadAll(true)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("storage.cleanupFailed"))
    } finally {
      setBusy(false)
    }
  }

  const toggleID = (id: string) => {
    setSelectedIDs((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]))
  }

  const attKey = (a: StorageLargestAttachment) => `${a.id}#${a.attachNum}`
  const toggleAtt = (key: string) => {
    setSelectedAtts((prev) => (prev.includes(key) ? prev.filter((x) => x !== key) : [...prev, key]))
  }

  const parseAttSelections = () =>
    selectedAtts.map((k) => {
      const [id, num] = k.split("#")
      return { id, attachNum: Number(num) }
    })

  const canArchiveOnline = !!overview?.onlineArchiveEnabled
  const thresholds = overview?.thresholds?.length ? overview.thresholds : [80, 90, 95]

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <PageHeader
          icon={HardDrive}
          title={t("storage.title")}
          actions={
            <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading || busy}>
              <RefreshCw className="mr-2 h-4 w-4" />
              {t("storage.refresh")}
            </Button>
          }
        />
        <p className="text-sm text-muted-foreground">{t("storage.description")}</p>
      </div>

      {overview && (
        <StorageOverviewCard
          overview={overview}
          thresholds={thresholds}
          canArchiveOnline={canArchiveOnline}
          busy={busy}
          onRunAction={(payload, key) => void runAction(payload, key)}
        />
      )}

      <StorageFoldersSection
        folders={overview?.folders ?? null}
        folderFilter={folderFilter}
        onSelect={(slug) => setFolderFilter(slug)}
      />

      <section className="rounded-xl border bg-card p-5 space-y-4">
        <StorageTabHeader
          tab={tab}
          olderDays={olderDays}
          convSort={convSort}
          onTabChange={setTab}
          onOlderDaysChange={setOlderDays}
          onConvSortChange={setConvSort}
        />

        <StorageTabPanel
          tab={tab}
          messages={messages}
          attachments={attachments}
          conversations={conversations}
          loading={loading}
          busy={busy}
          selectedIDs={selectedIDs}
          selectedAtts={selectedAtts}
          canArchiveOnline={canArchiveOnline}
          attKey={attKey}
          onToggleID={toggleID}
          onToggleAtt={toggleAtt}
          parseAttSelections={parseAttSelections}
          onRunAction={(p, k) => void runAction(p, k)}
        />
      </section>
    </div>
  )
}
