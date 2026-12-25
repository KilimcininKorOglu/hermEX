import { useCallback, useEffect, useMemo, useState } from "react"
import { useParams } from "react-router-dom"
import { ArchiveRestore, FolderOpen, FolderPlus, HardDrive, Inbox, Search, Shield, Trash2 } from "lucide-react"
import api, {
  folderLabel,
  type ArchiveStatus,
  type FolderRetention,
  type Mail,
  type RetentionTag,
  type UserFolder,
} from "@/utils/api"
import { escapeTextBody } from "@/utils/sanitize"
import { SmartEmailBody } from "@/components/smart-email-body"
import { formatWhen } from "@/utils/date"
import { useI18n } from "@/hooks/useI18n"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { toast } from "sonner"

const BUILTIN_ARCHIVE_FOLDERS = [
  { id: "inbox", key: "nav.inbox" },
  { id: "sent", key: "nav.sent" },
  { id: "archive", key: "nav.archive" },
  { id: "trash", key: "nav.trash" },
]

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B"
  const units = ["B", "KB", "MB", "GB", "TB"]
  let n = bytes
  let idx = 0
  while (n >= 1024 && idx < units.length - 1) {
    n /= 1024
    idx++
  }
  return `${n >= 10 || idx === 0 ? n.toFixed(0) : n.toFixed(1)} ${units[idx]}`
}

export function OnlineArchivePage() {
  const { folder: routeFolder } = useParams<{ folder?: string }>()
  const { t } = useI18n()
  const [status, setStatus] = useState<ArchiveStatus | null>(null)
  const [loadingStatus, setLoadingStatus] = useState(true)
  const [activeFolder, setActiveFolder] = useState(routeFolder || "inbox")
  const [customFolders, setCustomFolders] = useState<UserFolder[]>([])
  const [folderRetention, setFolderRetention] = useState<Record<string, FolderRetention>>({})
  const [tags, setTags] = useState<RetentionTag[]>([])
  const [emails, setEmails] = useState<Mail[]>([])
  const [loadingMails, setLoadingMails] = useState(false)
  const [selectedIds, setSelectedIds] = useState<string[]>([])
  const [activeMail, setActiveMail] = useState<Mail | null>(null)
  const [searchQuery, setSearchQuery] = useState("")
  const [newFolderName, setNewFolderName] = useState("")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (routeFolder) setActiveFolder(routeFolder)
  }, [routeFolder])

  const loadArchiveMeta = useCallback(async () => {
    setLoadingStatus(true)
    try {
      const st = await api.getArchiveStatus()
      setStatus(st)
      if (!st.enabled) {
        setCustomFolders([])
        setEmails([])
        return
      }
      const [mboxes, ret] = await Promise.all([
        api.getArchiveMailboxes().catch(() => ({ folders: [], folderRetention: {} })),
        api.getRetentionTags("archive").catch(() => ({ tags: [], folderRetention: {}, policyName: "", source: "", hold: false, holdComment: "" })),
      ])
      setCustomFolders(mboxes.folders ?? [])
      setFolderRetention(ret.folderRetention ?? mboxes.folderRetention ?? {})
      setTags(ret.tags ?? [])
    } catch {
      setStatus(null)
    } finally {
      setLoadingStatus(false)
    }
  }, [])

  const loadFolderMessages = useCallback(async (folder: string, q: string) => {
    setLoadingMails(true)
    try {
      const res = q.trim()
        ? await api.searchArchive(q.trim())
        : await api.getArchiveFolder(folder, { page: 0, pageSize: 50, sort: "date", dir: "desc" })
      setEmails(res.emails ?? [])
    } catch {
      setEmails([])
    } finally {
      setLoadingMails(false)
    }
  }, [])

  useEffect(() => {
    void loadArchiveMeta()
  }, [loadArchiveMeta])

  useEffect(() => {
    if (status?.enabled) {
      void loadFolderMessages(activeFolder, searchQuery)
    }
  }, [status?.enabled, activeFolder, searchQuery, loadFolderMessages])

  const tagMap = useMemo(() => new Map(tags.map((tag) => [tag.guid.toUpperCase(), tag])), [tags])

  const handleOpenMail = async (mail: Mail) => {
    try {
      const full = await api.getArchiveMessage(mail.id)
      setActiveMail(full)
    } catch {
      setActiveMail(mail)
    }
  }

  const handleRestore = async (ids: string[]) => {
    if (ids.length === 0) return
    setBusy(true)
    try {
      const res = await api.restoreFromArchive(ids)
      toast.success(t("onlineArchive.restored", { count: String(res.moved || ids.length) }))
      setSelectedIds([])
      if (activeMail && ids.includes(activeMail.id)) {
        setActiveMail(null)
      }
      await Promise.all([loadArchiveMeta(), loadFolderMessages(activeFolder, searchQuery)])
    } catch (err) {
      const msg = err instanceof Error && err.message.includes("507")
        ? t("onlineArchive.restoreQuotaExceeded")
        : t("onlineArchive.restoreFailed")
      toast.error(msg)
    } finally {
      setBusy(false)
    }
  }

  const handleCreateFolder = async () => {
    const trimmed = newFolderName.trim()
    if (!trimmed) return
    setBusy(true)
    try {
      await api.createArchiveFolder(trimmed)
      setNewFolderName("")
      toast.success(t("onlineArchive.folderCreated"))
      await loadArchiveMeta()
    } catch {
      toast.error(t("onlineArchive.folderCreateFailed"))
    } finally {
      setBusy(false)
    }
  }

  const handleFolderRetention = async (policyTag: string | null, archiveTag?: string | null) => {
    setBusy(true)
    try {
      await api.setFolderRetention(activeFolder, { policyTag, archiveTag }, "archive")
      toast.success(t("retention.updated"))
      await loadArchiveMeta()
    } catch {
      toast.error(t("retention.updateFailed"))
    } finally {
      setBusy(false)
    }
  }

  if (loadingStatus) {
    return <div className="p-6 text-sm text-muted-foreground">{t("common.loading")}</div>
  }

  if (!status?.enabled) {
    return (
      <div className="mx-auto max-w-2xl rounded-xl border bg-card p-8 text-center shadow-sm">
        <HardDrive className="mx-auto mb-3 h-10 w-10 text-muted-foreground" />
        <h1 className="text-xl font-semibold">{t("onlineArchive.title")}</h1>
        <p className="mt-2 text-sm text-muted-foreground">{t("onlineArchive.notEnabled")}</p>
      </div>
    )
  }

  const quotaPct = status.quotaBytes > 0 ? Math.min(100, Math.round((status.usedBytes / status.quotaBytes) * 100)) : 0
  const currentRetention = folderRetention[activeFolder]
  const visiblePolicyTags = tags.filter((tag) => tag.isVisible && tag.action !== "MoveToArchive")
  const archiveDetailContent = activeMail
    ? (activeMail.bodyType === "html"
      ? activeMail.body || ""
      : `<pre style="white-space:pre-wrap;font-family:inherit">${escapeTextBody(activeMail.body || "")}</pre>`)
    : ""
  const archiveBlockRemote = activeMail
    ? !(activeMail.senderTrusted || activeMail.privacy?.autoLoadProxied)
    : true
  const archiveIsPlain = activeMail?.bodyType !== "html"

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border bg-card p-4 shadow-sm">
        <div>
          <h1 className="text-xl font-semibold">{status.displayName || t("onlineArchive.title")}</h1>
          <p className="text-xs text-muted-foreground">
            {t("onlineArchive.subtitle")} · {t("onlineArchive.messageCount", { count: String(status.messageCount) })}
          </p>
        </div>
        <div className="min-w-[220px] space-y-1">
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>
              {status.quotaBytes > 0
                ? t("onlineArchive.quotaUsed", { used: formatBytes(status.usedBytes), total: formatBytes(status.quotaBytes) })
                : t("onlineArchive.quotaUnlimited", { used: formatBytes(status.usedBytes) })}
            </span>
            {status.quotaBytes > 0 && <span>{quotaPct}%</span>}
          </div>
          {status.quotaBytes > 0 && (
            <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
              <div className="h-full bg-indigo-500 transition-all" style={{ width: `${quotaPct}%` }} />
            </div>
          )}
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-12">
        <div className="space-y-3 rounded-xl border bg-card p-3 lg:col-span-3">
          <div className="space-y-1">
            {BUILTIN_ARCHIVE_FOLDERS.map((f) => (
              <button
                key={f.id}
                type="button"
                onClick={() => { setSearchQuery(""); setActiveFolder(f.id) }}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2 text-sm font-medium ${
                  activeFolder === f.id && !searchQuery ? "bg-primary/10 text-primary" : "hover:bg-accent"
                }`}
              >
                <span className="flex items-center gap-2">
                  {f.id === "trash" ? <Trash2 className="h-4 w-4" /> : <Inbox className="h-4 w-4" />}
                  {t(f.key)}
                </span>
                {(status.folderCounts?.[f.id] ?? 0) > 0 && (
                  <Badge variant="secondary">{status.folderCounts?.[f.id]}</Badge>
                )}
              </button>
            ))}
            {customFolders.map((cf) => (
              <button
                key={cf.id}
                type="button"
                onClick={() => { setSearchQuery(""); setActiveFolder(cf.id) }}
                className={`flex w-full items-center gap-2 rounded-lg px-3 py-2 text-sm ${
                  activeFolder === cf.id && !searchQuery ? "bg-primary/10 text-primary" : "hover:bg-accent"
                }`}
              >
                <FolderOpen className="h-4 w-4 shrink-0" />
                <span className="truncate">{folderLabel(cf, customFolders)}</span>
              </button>
            ))}
          </div>

          <div className="flex gap-1.5 border-t pt-3">
            <Input
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder={t("onlineArchive.newFolderPlaceholder")}
              className="h-8 text-xs"
            />
            <Button type="button" size="sm" variant="outline" disabled={busy || !newFolderName.trim()} onClick={() => void handleCreateFolder()}>
              <FolderPlus className="h-4 w-4" />
            </Button>
          </div>

          {visiblePolicyTags.length > 0 && (
            <div className="space-y-1.5 border-t pt-3">
              <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <Shield className="h-3.5 w-3.5" />
                <span>{t("retention.retentionTag")}</span>
              </div>
              <select
                aria-label={t("retention.retentionTag")}
                className="h-8 w-full rounded-md border bg-background px-2 text-xs"
                value={currentRetention?.policyTag ?? ""}
                disabled={busy}
                onChange={(e) => void handleFolderRetention(e.target.value)}
              >
                <option value="">{t("retention.inherit")}</option>
                {visiblePolicyTags.map((tag) => (
                  <option key={tag.guid} value={tag.guid}>
                    {tag.name} ({tag.retentionDays > 0 ? t("retention.daysUnit", { days: String(tag.retentionDays) }) : t("retention.neverExpire")})
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>

        <div className="space-y-3 rounded-xl border bg-card p-3 lg:col-span-4">
          <div className="flex items-center gap-2">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={t("onlineArchive.searchPlaceholder")}
                className="h-9 pl-8 text-sm"
              />
            </div>
            {selectedIds.length > 0 && (
              <Button type="button" size="sm" disabled={busy} onClick={() => void handleRestore(selectedIds)}>
                <ArchiveRestore className="mr-1.5 h-4 w-4" />
                {t("onlineArchive.restoreSelected")}
              </Button>
            )}
          </div>

          {loadingMails ? (
            <div className="py-8 text-center text-sm text-muted-foreground">{t("common.loading")}</div>
          ) : emails.length === 0 ? (
            <div className="py-8 text-center text-sm text-muted-foreground">{t("onlineArchive.emptyFolder")}</div>
          ) : (
            <div className="divide-y">
              {emails.map((mail) => {
                const checked = selectedIds.includes(mail.id)
                const polTag = mail.policyTag ? tagMap.get(mail.policyTag.toUpperCase()) : undefined
                return (
                  <div
                    key={mail.id}
                    className={`flex items-start gap-2.5 py-2.5 px-2 rounded-md cursor-pointer ${activeMail?.id === mail.id ? "bg-accent" : "hover:bg-accent/50"}`}
                    onClick={() => void handleOpenMail(mail)}
                  >
                    <Checkbox
                      checked={checked}
                      onClick={(e) => e.stopPropagation()}
                      onCheckedChange={(v) =>
                        setSelectedIds((prev) => v === true ? [...prev, mail.id] : prev.filter((x) => x !== mail.id))
                      }
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate text-sm font-medium">{mail.fromName || mail.from}</span>
                        <span className="shrink-0 text-xs text-muted-foreground">{formatWhen(mail.date, t)}</span>
                      </div>
                      <div className="truncate text-sm">{mail.subject}</div>
                      {polTag && (
                        <Badge variant="outline" className="mt-1 text-[10px]">{polTag.name}</Badge>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>

        <div className="rounded-xl border bg-card p-4 lg:col-span-5">
          {!activeMail ? (
            <div className="py-12 text-center text-sm text-muted-foreground">{t("inbox.selectMessage")}</div>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-2 border-b pb-3">
                <div>
                  <h2 className="text-lg font-semibold">{activeMail.subject}</h2>
                  <p className="text-xs text-muted-foreground">
                    {activeMail.fromName ? `${activeMail.fromName} <${activeMail.from}>` : activeMail.from} · {formatWhen(activeMail.date, t)}
                  </p>
                </div>
                <Button type="button" size="sm" variant="outline" disabled={busy} onClick={() => void handleRestore([activeMail.id])}>
                  <ArchiveRestore className="mr-1.5 h-4 w-4" />
                  {t("onlineArchive.restoreSelected")}
                </Button>
              </div>
              {activeMail.retentionDate && (
                <div className="flex items-center gap-2 text-xs text-muted-foreground">
                  <Shield className="h-3.5 w-3.5" />
                  <span>{t("retention.expiresOn", { date: activeMail.retentionDate.slice(0, 10) })}</span>
                </div>
              )}
              <SmartEmailBody
                content={archiveDetailContent}
                blockRemote={archiveBlockRemote}
                isPlainText={archiveIsPlain}
                className="prose-sm"
              />
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
