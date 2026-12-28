import { useState, useEffect, useCallback, useRef } from "react"
import { useNavigate } from "react-router-dom"
import {
  Rss,
  RefreshCw,
  Pencil,
  Trash2,
  FolderOpen,
  AlertCircle,
  Plus,
} from "lucide-react"
import { useI18n } from "@/hooks/useI18n"
import { useMailEvents } from "@/utils/mailEvents"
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
import { toast } from "sonner"
import api, { type RSSFeed, type RSSSettings } from "@/utils/api"

const DEFAULT_SETTINGS: RSSSettings = {
  enabled: true,
  minRefreshSec: 900,
  defaultRefreshSec: 3600,
  maxFeedsPerUser: 50,
  maxItemsPerFeed: 200,
  maxFeedBytes: 5 * 1024 * 1024,
}

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback
}

function notifyMailChanged(): void {
  window.dispatchEvent(new Event("hermex:mail-changed"))
}

export function RSSFeedsPage() {
  const navigate = useNavigate()
  const { t } = useI18n()
  const urlInputRef = useRef<HTMLInputElement>(null)
  const [loading, setLoading] = useState(true)
  const [settings, setSettings] = useState<RSSSettings>(DEFAULT_SETTINGS)
  const [feeds, setFeeds] = useState<RSSFeed[]>([])
  const [feedUrl, setFeedUrl] = useState("")
  const [feedName, setFeedName] = useState("")
  const [formError, setFormError] = useState("")
  const [adding, setAdding] = useState(false)
  const [refreshingAll, setRefreshingAll] = useState(false)
  const [refreshingId, setRefreshingId] = useState<number | null>(null)
  const [editTarget, setEditTarget] = useState<RSSFeed | null>(null)
  const [editName, setEditName] = useState("")
  const [editMinutes, setEditMinutes] = useState("60")
  const [savingEdit, setSavingEdit] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState<RSSFeed | null>(null)
  const [deleting, setDeleting] = useState(false)

  const loadFeeds = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const res = await api.listRSSFeeds()
      setFeeds(res.feeds ?? [])
      setSettings(res.settings ?? DEFAULT_SETTINGS)
    } catch {
      if (!silent) toast.error(t("rss.loadFailed"))
    } finally {
      if (!silent) setLoading(false)
    }
  }, [t])

  useEffect(() => {
    loadFeeds()
  }, [loadFeeds])

  useMailEvents(() => {
    loadFeeds(true).catch(() => undefined)
  })

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault()
    const trimmedUrl = feedUrl.trim()
    if (!trimmedUrl) {
      setFormError(t("rss.urlRequired"))
      return
    }
    setFormError("")
    setAdding(true)
    try {
      await api.createRSSFeed({
        url: trimmedUrl,
        name: feedName.trim() || undefined,
      })
      setFeedUrl("")
      setFeedName("")
      toast.success(t("rss.feedAdded"))
      await loadFeeds(true)
      notifyMailChanged()
    } catch (err) {
      const msg = errorText(err, t("rss.addFailed"))
      setFormError(msg)
      toast.error(msg)
    } finally {
      setAdding(false)
    }
  }

  const handleRefreshOne = async (feed: RSSFeed) => {
    setRefreshingId(feed.id)
    try {
      const res = await api.refreshRSSFeed(feed.id)
      toast.success(
        res.added > 0
          ? t("rss.refreshedWithNew", { count: String(res.added) })
          : t("rss.refreshedNoNew"),
      )
      await loadFeeds(true)
      notifyMailChanged()
    } catch (err) {
      toast.error(errorText(err, t("rss.refreshFailed")))
    } finally {
      setRefreshingId(null)
    }
  }

  const handleRefreshAll = async () => {
    setRefreshingAll(true)
    try {
      const res = await api.refreshAllRSSFeeds()
      toast.success(
        res.added > 0
          ? t("rss.refreshedWithNew", { count: String(res.added) })
          : t("rss.refreshedNoNew"),
      )
      await loadFeeds(true)
      notifyMailChanged()
    } catch (err) {
      toast.error(errorText(err, t("rss.refreshFailed")))
    } finally {
      setRefreshingAll(false)
    }
  }

  const openEdit = (feed: RSSFeed) => {
    setEditTarget(feed)
    setEditName(feed.name)
    setEditMinutes(String(Math.max(1, Math.round(feed.refreshIntervalSec / 60))))
  }

  const handleSaveEdit = async () => {
    if (!editTarget) return
    const nextName = editName.trim()
    if (!nextName) {
      toast.error(t("rss.nameRequired"))
      return
    }
    const mins = Number.parseInt(editMinutes, 10)
    const refreshIntervalSec = Number.isFinite(mins) && mins > 0
      ? mins * 60
      : settings.defaultRefreshSec
    setSavingEdit(true)
    try {
      await api.updateRSSFeed(editTarget.id, {
        name: nextName,
        refreshIntervalSec,
      })
      toast.success(t("rss.feedUpdated"))
      setEditTarget(null)
      await loadFeeds(true)
      notifyMailChanged()
    } catch (err) {
      toast.error(errorText(err, t("rss.updateFailed")))
    } finally {
      setSavingEdit(false)
    }
  }

  const handleConfirmDelete = async () => {
    if (!deleteTarget) return
    setDeleting(true)
    try {
      await api.deleteRSSFeed(deleteTarget.id)
      toast.success(t("rss.feedDeleted"))
      setDeleteTarget(null)
      await loadFeeds(true)
      notifyMailChanged()
    } catch (err) {
      toast.error(errorText(err, t("rss.deleteFailed")))
    } finally {
      setDeleting(false)
    }
  }

  const minMinutes = Math.max(1, Math.ceil(settings.minRefreshSec / 60))

  return (
    <div className="space-y-6">
      <PageHeader
        icon={Rss}
        title={t("rss.title")}
        actions={
          feeds.length > 0 && settings.enabled ? (
            <Button
              variant="outline"
              size="sm"
              disabled={refreshingAll}
              onClick={() => void handleRefreshAll()}
            >
              <RefreshCw className={`mr-2 h-4 w-4 ${refreshingAll ? "animate-spin" : ""}`} />
              {t("rss.refreshAll")}
            </Button>
          ) : undefined
        }
      />

      {!settings.enabled && (
        <div className="rounded-lg bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:bg-amber-950/60 dark:text-amber-100">
          {t("rss.disabledNotice")}
        </div>
      )}

      {settings.enabled && (
        <form onSubmit={(e) => void handleAdd(e)} className="grid grid-cols-1 gap-3 md:grid-cols-[1fr_240px_auto] md:items-end">
          <div className="space-y-1.5">
            <label htmlFor="rss-url" className="text-sm font-medium">
              {t("rss.urlLabel")}
            </label>
            <Input
              ref={urlInputRef}
              id="rss-url"
              type="url"
              value={feedUrl}
              onChange={(e) => {
                setFeedUrl(e.target.value)
                if (formError) setFormError("")
              }}
              placeholder={t("rss.urlPlaceholder")}
              disabled={adding}
              aria-invalid={formError !== ""}
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="rss-name" className="text-sm font-medium">
              {t("rss.nameLabel")}
            </label>
            <Input
              id="rss-name"
              value={feedName}
              onChange={(e) => setFeedName(e.target.value)}
              placeholder={t("rss.namePlaceholder")}
              disabled={adding}
            />
          </div>
          <Button type="submit" disabled={adding}>
            <Plus className="mr-2 h-4 w-4" />
            {adding ? t("rss.adding") : t("rss.addFeed")}
          </Button>
          {formError && (
            <p className="text-sm text-destructive md:col-span-3" role="alert">
              {formError}
            </p>
          )}
        </form>
      )}

      {loading ? (
        <div className="rounded-lg border bg-card divide-y">
          {[1, 2, 3].map((row) => (
            <div key={row} className="flex items-center justify-between gap-4 p-4">
              <div className="flex-1 space-y-2">
                <Skeleton className="h-4 w-48" />
                <Skeleton className="h-3 w-80 max-w-full" />
              </div>
              <Skeleton className="h-8 w-24" />
            </div>
          ))}
        </div>
      ) : feeds.length === 0 ? (
        <div className="flex flex-col items-center justify-center rounded-lg border bg-card px-6 py-16 text-center">
          <Rss className="h-9 w-9 text-muted-foreground" />
          <h2 className="mt-4 text-base font-semibold">{t("rss.emptyTitle")}</h2>
          <p className="mt-1 text-sm text-muted-foreground">{t("rss.emptyDescription")}</p>
          {settings.enabled && (
            <Button
              variant="outline"
              size="sm"
              className="mt-4"
              onClick={() => urlInputRef.current?.focus()}
            >
              {t("rss.addFirstFeed")}
            </Button>
          )}
        </div>
      ) : (
        <div className="rounded-lg border bg-card divide-y">
          {feeds.map((feed) => (
            <div
              key={feed.id}
              role="button"
              tabIndex={0}
              onClick={() => navigate(`/folder/${encodeURIComponent(feed.folderId)}`)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault()
                  navigate(`/folder/${encodeURIComponent(feed.folderId)}`)
                }
              }}
              className="flex flex-wrap items-center gap-4 p-4 cursor-pointer transition-colors hover:bg-accent/50"
            >
              <div className="flex min-w-0 flex-1 items-start gap-3">
                <Rss className="mt-0.5 h-5 w-5 shrink-0 text-muted-foreground" />
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium truncate">{feed.name}</span>
                    {feed.unreadCount > 0 && (
                      <Badge variant="secondary">{feed.unreadCount}</Badge>
                    )}
                    {feed.lastStatus === "error" && (
                      <Badge variant="destructive" className="gap-1" title={feed.lastError || t("rss.statusError")}>
                        <AlertCircle className="h-3 w-3" />
                        {t("rss.statusError")}
                      </Badge>
                    )}
                  </div>
                  <div className="text-xs text-muted-foreground truncate">{feed.url}</div>
                  {feed.lastStatus === "error" && feed.lastError && (
                    <div className="text-xs text-destructive truncate">{feed.lastError}</div>
                  )}
                </div>
              </div>
              <div className="flex shrink-0 items-center gap-1" onClick={(e) => e.stopPropagation()}>
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label={t("rss.openFolder")}
                  onClick={() => navigate(`/folder/${encodeURIComponent(feed.folderId)}`)}
                >
                  <FolderOpen className="mr-1.5 h-4 w-4" />
                  {t("rss.openFolder")}
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-8 w-8"
                  aria-label={t("rss.refreshFeed")}
                  title={t("rss.refreshFeed")}
                  disabled={!settings.enabled || refreshingId === feed.id}
                  onClick={() => void handleRefreshOne(feed)}
                >
                  <RefreshCw className={`h-4 w-4 ${refreshingId === feed.id ? "animate-spin" : ""}`} />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-8 w-8"
                  aria-label={t("rss.editFeed")}
                  title={t("rss.editFeed")}
                  onClick={() => openEdit(feed)}
                >
                  <Pencil className="h-4 w-4" />
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-8 w-8 text-destructive hover:text-destructive"
                  aria-label={t("rss.deleteFeed")}
                  title={t("rss.deleteFeed")}
                  onClick={() => setDeleteTarget(feed)}
                >
                  <Trash2 className="h-4 w-4" />
                </Button>
              </div>
            </div>
          ))}
        </div>
      )}

      <Dialog open={editTarget !== null} onOpenChange={(open) => { if (!open) setEditTarget(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("rss.editDialogTitle")}</DialogTitle>
            <DialogDescription>{editTarget?.url ?? ""}</DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-1.5">
              <label htmlFor="rss-edit-name" className="text-sm font-medium">
                {t("rss.nameLabel")}
              </label>
              <Input
                id="rss-edit-name"
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="rss-edit-interval" className="text-sm font-medium">
                {t("rss.intervalMinutesLabel")}
              </label>
              <Input
                id="rss-edit-interval"
                type="number"
                min={minMinutes}
                max={1440}
                value={editMinutes}
                onChange={(e) => setEditMinutes(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditTarget(null)} disabled={savingEdit}>
              {t("common.cancel")}
            </Button>
            <Button onClick={() => void handleSaveEdit()} disabled={savingEdit}>
              {t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={deleteTarget !== null} onOpenChange={(open) => { if (!open) setDeleteTarget(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("rss.deleteDialogTitle")}</DialogTitle>
            <DialogDescription>
              {t("rss.deleteDialogDescription", { name: deleteTarget?.name ?? "" })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)} disabled={deleting}>
              {t("common.cancel")}
            </Button>
            <Button variant="destructive" onClick={() => void handleConfirmDelete()} disabled={deleting}>
              {t("rss.deleteFeed")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
