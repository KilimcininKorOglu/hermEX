import { useState, useEffect, useCallback } from "react"
import { useParams, useNavigate } from "react-router-dom"
import {
  FolderOpen,
  Trash2,
  MoreHorizontal,
  Star,
  AlarmClock,
  Rss,
} from "lucide-react"
import { SnoozePopover } from "@/components/snooze-popover"
import { cn } from "@/lib/utils"
import { useI18n } from "@/hooks/useI18n"
import { slugLabel, useUserFolders } from "@/hooks/useFolderLabels"
import { formatAbsolute } from "@/utils/date"
import { useMailEvents } from "@/utils/mailEvents"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Badge } from "@/components/ui/badge"
import { PageHeader } from "@/components/page-header"
import { Skeleton } from "@/components/ui/skeleton"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { toast } from "sonner"
import api from "@/utils/api"
import type { Mail } from "@/utils/api"
import { useBulkSelection } from "@/hooks/useBulkSelection"
import { BulkActionBar, type BulkAction } from "@/components/bulk-action-bar"
import { splitAddress } from "@/utils/address"

interface FolderEmail {
  id: string
  from: string
  fromEmail: string
  subject: string
  preview: string
  date: string
  read: boolean
  starred: boolean
}

function isRSSFolderMeta(folder: ReturnType<typeof useUserFolders>[number] | undefined): boolean {
  return Boolean(folder?.readOnly || folder?.kind === "rss" || folder?.kind === "rss-root")
}

function FolderMessageList({
  emails,
  isRSSFolder,
  canSnoozeFolder,
  sel,
  onOpen,
  onSnooze,
  onDeleteOne,
}: {
  emails: FolderEmail[]
  isRSSFolder: boolean
  canSnoozeFolder: boolean
  sel: ReturnType<typeof useBulkSelection>
  onOpen: (id: string) => void
  onSnooze: (ids: string[], iso: string) => void
  onDeleteOne: (id: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="rounded-lg border bg-card divide-y">
      {emails.map((email) => (
        <div
          key={email.id}
          className={cn("flex items-start gap-3 p-4 cursor-pointer transition-colors hover:bg-accent/50", !email.read && "bg-accent/10")}
          onClick={() => onOpen(email.id)}
        >
          {!isRSSFolder && (
            <Checkbox className="mt-1" checked={sel.isSelected(email.id)} onClick={(e) => e.stopPropagation()} onCheckedChange={() => sel.toggle(email.id)} />
          )}
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2">
              {email.starred && <Star className="h-4 w-4 fill-amber-400 text-amber-400" />}
              {!email.read && <span className="h-2 w-2 rounded-full bg-primary shrink-0" />}
              <span className="font-medium">{email.from}</span>
            </div>
            <div className="text-sm">
              <span className="font-medium">{email.subject}</span>
              <span className="text-muted-foreground"> - {email.preview}</span>
            </div>
            <div className="text-xs text-muted-foreground mt-1">{formatAbsolute(email.date)}</div>
          </div>
          {canSnoozeFolder && (
            <div className="shrink-0" onClick={(e) => e.stopPropagation()}>
              <SnoozePopover
                onSnooze={(iso) => onSnooze([email.id], iso)}
                trigger={<Button variant="ghost" size="icon" className="h-8 w-8" title={t("snoozed.snooze")}><AlarmClock className="h-4 w-4" /></Button>}
              />
            </div>
          )}
          {!isRSSFolder && (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button variant="ghost" size="icon" className="h-8 w-8" onClick={(e) => e.stopPropagation()}>
                  <MoreHorizontal className="h-4 w-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem className="text-destructive" onClick={(e) => { e.stopPropagation(); onDeleteOne(email.id) }}>
                  <Trash2 className="h-4 w-4 mr-2" />
                  {t("common.delete")}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          )}
        </div>
      ))}
    </div>
  )
}

function FolderHeaderActions({
  isRSSFolder,
  canSnoozeFolder,
  sel,
  bulkActions,
  onManageFeeds,
  onSnooze,
}: {
  isRSSFolder: boolean
  canSnoozeFolder: boolean
  sel: ReturnType<typeof useBulkSelection>
  bulkActions: BulkAction[]
  onManageFeeds: () => void
  onSnooze: (iso: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex items-center gap-2 flex-wrap">
      {isRSSFolder ? (
        <Button variant="outline" size="sm" onClick={onManageFeeds}>
          <Rss className="h-4 w-4 mr-1.5" />
          {t("rss.manageFeeds")}
        </Button>
      ) : (
        <BulkActionBar ids={sel.ids} actions={bulkActions} onClear={sel.clear} />
      )}
      {canSnoozeFolder && sel.ids.length > 0 && (
        <SnoozePopover
          onSnooze={onSnooze}
          trigger={<Button variant="outline" size="sm"><AlarmClock className="h-4 w-4 mr-1" />{t("snoozed.snooze")}</Button>}
        />
      )}
    </div>
  )
}

function FolderStateBody({
  loading,
  unavailable,
  pageTitle,
  emails,
  isRSSFolder,
  canSnoozeFolder,
  sel,
  onOpen,
  onSnooze,
  onDeleteOne,
}: {
  loading: boolean
  unavailable: boolean
  pageTitle: string
  emails: FolderEmail[]
  isRSSFolder: boolean
  canSnoozeFolder: boolean
  sel: ReturnType<typeof useBulkSelection>
  onOpen: (id: string) => void
  onSnooze: (ids: string[], iso: string) => void
  onDeleteOne: (id: string) => void
}) {
  const { t } = useI18n()
  if (loading) {
    return (
      <div className="space-y-4">
        {[1, 2].map((i) => (
          <div key={i} className="flex items-start gap-4 p-4 rounded-lg border">
            <Skeleton className="h-4 w-4" />
            <div className="flex-1 space-y-2"><Skeleton className="h-4 w-64" /><Skeleton className="h-3 w-full" /></div>
          </div>
        ))}
      </div>
    )
  }
  if (unavailable) {
    return (
      <div className="flex flex-col items-center justify-center py-16 text-center">
        <div className="rounded-full bg-muted p-4"><FolderOpen className="h-8 w-8 text-muted-foreground" /></div>
        <h3 className="mt-4 text-lg font-semibold">{t("folder.unavailableTitle", { name: pageTitle })}</h3>
        <p className="text-sm text-muted-foreground">{t("folder.unavailableDescription")}</p>
      </div>
    )
  }
  if (emails.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center py-16 text-center">
        <div className="rounded-full bg-muted p-4"><FolderOpen className="h-8 w-8 text-muted-foreground" /></div>
        <h3 className="mt-4 text-lg font-semibold">{t("folder.emptyTitle", { name: pageTitle })}</h3>
        <p className="text-sm text-muted-foreground">{t("folder.emptyDescription")}</p>
      </div>
    )
  }
  return (
    <FolderMessageList
      emails={emails}
      isRSSFolder={isRSSFolder}
      canSnoozeFolder={canSnoozeFolder}
      sel={sel}
      onOpen={onOpen}
      onSnooze={onSnooze}
      onDeleteOne={onDeleteOne}
    />
  )
}

export function FolderPage() {
  const { t } = useI18n()
  const { type } = useParams()
  const navigate = useNavigate()
  const [loading, setLoading] = useState(true)
  const [unavailable, setUnavailable] = useState(false)
  const [emails, setEmails] = useState<FolderEmail[]>([])
  const sel = useBulkSelection()

  const userFolders = useUserFolders()
  const activeFolder = userFolders.find((f) => f.id === type)
  const isRSSFolder = isRSSFolderMeta(activeFolder)
  const pageTitle = type ? slugLabel(type, userFolders, t) : t("folder.title")
  const canSnoozeFolder = !isRSSFolder && type !== "drafts" && type !== "trash" && type !== "sent"

  const loadFolder = useCallback(async (silent = false) => {
    if (!type) return
    if (!silent) setLoading(true)
    setUnavailable(false)
    try {
      const result = await api.getMail(type)
      setEmails((result.emails ?? []).map((mail: Mail) => {
        const sender = splitAddress(mail.from || "")
        return { id: mail.id, from: sender.name, fromEmail: sender.email, subject: mail.subject, preview: mail.preview, date: mail.date, read: mail.read, starred: mail.starred }
      }))
    } catch {
      setEmails([])
      setUnavailable(true)
    } finally {
      if (!silent) setLoading(false)
    }
  }, [type])

  useEffect(() => {
    loadFolder()
  }, [loadFolder])

  useMailEvents(() => {
    loadFolder(true).catch(() => undefined)
  })

  const handleDelete = async () => {
    const ids = sel.ids
    try {
      await Promise.all(ids.map((id) => api.deleteMail(id)))
      toast.success(t(ids.length !== 1 ? "folder.messagesDeletedCount" : "folder.messageDeletedCount", { count: String(ids.length) }))
      sel.clear()
      await loadFolder()
    } catch {
      toast.error(t("folder.deleteFailed"))
    }
  }

  const handleDeleteOne = async (id: string) => {
    try {
      await api.deleteMail(id)
      toast.success(t("folder.messageDeleted"))
      await loadFolder()
    } catch {
      toast.error(t("folder.deleteMessageFailed"))
    }
  }

  const snoozeIds = async (ids: string[], untilIso: string) => {
    if (ids.length === 0) return
    try {
      await Promise.all(ids.map((id) => api.snoozeMail(id, untilIso)))
      toast.success(t("snoozed.snoozedToast"))
      sel.clear()
      await loadFolder()
    } catch {
      toast.error(t("snoozed.snoozeFailed"))
    }
  }

  const bulkActions: BulkAction[] = isRSSFolder
    ? []
    : [{ key: "delete", label: t("common.remove"), icon: Trash2, onClick: handleDelete, destructive: true }]

  return (
    <div className="space-y-4">
      <PageHeader
        icon={isRSSFolder ? Rss : FolderOpen}
        iconClassName="text-muted-foreground"
        title={pageTitle}
        badge={
          <div className="flex items-center gap-2">
            {isRSSFolder && <Badge variant="outline">{t("rss.readOnlyBadge")}</Badge>}
            <Badge variant="secondary">{emails.length}</Badge>
          </div>
        }
        actions={
          <FolderHeaderActions
            isRSSFolder={isRSSFolder}
            canSnoozeFolder={canSnoozeFolder}
            sel={sel}
            bulkActions={bulkActions}
            onManageFeeds={() => navigate("/rss")}
            onSnooze={(iso) => void snoozeIds(sel.ids, iso)}
          />
        }
      />
      <FolderStateBody
        loading={loading}
        unavailable={unavailable}
        pageTitle={pageTitle}
        emails={emails}
        isRSSFolder={isRSSFolder}
        canSnoozeFolder={canSnoozeFolder}
        sel={sel}
        onOpen={(id) => navigate(`/email/${id}`)}
        onSnooze={(ids, iso) => void snoozeIds(ids, iso)}
        onDeleteOne={(id) => void handleDeleteOne(id)}
      />
    </div>
  )
}
