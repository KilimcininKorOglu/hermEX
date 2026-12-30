import { useState, useEffect, useCallback } from "react"
import {
  ArrowRightLeft,
  ChevronLeft,
  ChevronRight,
  Download,
  Edit3,
  FolderOpen,
  FolderPlus,
  History,
  Mail as MailIcon,
  Paperclip,
  Pencil,
  Plus,
  Reply,
  Shield,
  Trash2,
} from "lucide-react"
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
import { Skeleton } from "@/components/ui/skeleton"
import { useConfirm } from "@/components/confirm-dialog"
import { PublicFolderAclDialog } from "@/components/public-folder-acl-dialog"
import { PublicFolderMoveDialog } from "@/components/public-folder-move-dialog"
import { PublicFolderPostDialog, PublicPostMode } from "@/components/public-folder-post-dialog"
import { VersionHistoryDialog } from "@/components/version-history-dialog"
import { useI18n } from "@/hooks/useI18n"
import { formatAbsolute, formatDate } from "@/utils/date"
import { escapeTextBody } from "@/utils/sanitize"
import { SmartEmailBody } from "@/components/smart-email-body"
import api, { Mail, PublicFolder } from "@/utils/api"

const skeletons = (
  <div className="p-4 space-y-2">
    {[1, 2, 3].map((i) => (
      <Skeleton key={i} className="h-14 w-full rounded-md" />
    ))}
  </div>
)

interface FolderTreeNode {
  folder: PublicFolder
  depth: number
}

function buildFolderTree(folders: PublicFolder[]): FolderTreeNode[] {
  const byId = new Map<number, PublicFolder>()
  const children = new Map<number, PublicFolder[]>()
  for (const f of folders) {
    byId.set(f.id, f)
    const pid = f.parent_id ?? 0
    const list = children.get(pid) ?? []
    list.push(f)
    children.set(pid, list)
  }
  const result: FolderTreeNode[] = []
  const visited = new Set<number>()
  const walk = (parentId: number, depth: number) => {
    for (const f of children.get(parentId) ?? []) {
      if (visited.has(f.id)) continue
      visited.add(f.id)
      result.push({ folder: f, depth })
      walk(f.id, depth + 1)
    }
  }
  walk(0, 0)
  for (const f of folders) {
    if (!visited.has(f.id)) {
      if (!f.parent_id || !byId.has(f.parent_id)) {
        visited.add(f.id)
        result.push({ folder: f, depth: 0 })
        walk(f.id, 1)
      }
    }
  }
  return result
}

function ListBody({
  loading,
  failed,
  empty,
  icon: Icon,
  emptyText,
  children,
}: {
  loading: boolean
  failed: boolean
  empty: boolean
  icon: React.ElementType
  emptyText: string
  children: React.ReactNode
}) {
  const { t } = useI18n()
  if (loading) return skeletons
  if (failed || empty) {
    return (
      <div className="flex flex-col items-center justify-center h-64 text-muted-foreground">
        <Icon className="h-12 w-12 mb-3 opacity-30" />
        <p className={failed ? "text-sm text-destructive" : "text-sm"}>
          {failed ? t("publicFolders.loadFailed") : emptyText}
        </p>
      </div>
    )
  }
  return <div className="p-2">{children}</div>
}

function BackHeader({ onBack, children }: { onBack: () => void; children: React.ReactNode }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
      <div className="flex items-center gap-2 min-w-0">
        <button onClick={onBack} className="p-1 rounded hover:bg-accent" aria-label={t("common.back")} title={t("common.back")}>
          <ChevronLeft className="h-5 w-5" />
        </button>
        {children}
      </div>
    </div>
  )
}

function FolderNameDialog({
  open,
  title,
  description,
  initialValue,
  placeholder,
  confirmLabel,
  onOpenChange,
  onSubmit,
}: {
  open: boolean
  title: string
  description: string
  initialValue: string
  placeholder: string
  confirmLabel: string
  onOpenChange: (open: boolean) => void
  onSubmit: (name: string) => Promise<void>
}) {
  const { t } = useI18n()
  const [name, setName] = useState(initialValue)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (open) setName(initialValue)
  }, [open, initialValue])

  const submit = async () => {
    const trimmed = name.trim()
    if (!trimmed || busy) return
    setBusy(true)
    try {
      await onSubmit(trimmed)
      onOpenChange(false)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-sm">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <Input
          placeholder={placeholder}
          value={name}
          onChange={(e) => setName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") void submit()
          }}
        />
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => void submit()} disabled={busy || !name.trim()}>
            {confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function PublicMessageToolbar({
  canReply,
  canEdit,
  canDelete,
  onReply,
  onEdit,
  onHistory,
  onMoveOrCopy,
  onDelete,
}: {
  canReply: boolean
  canEdit: boolean
  canDelete: boolean
  onReply: () => void
  onEdit: () => void
  onHistory: () => void
  onMoveOrCopy: () => void
  onDelete: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center gap-2 border-b px-4 py-2 bg-muted/20">
      {canReply && (
        <Button variant="outline" size="sm" onClick={onReply}>
          <Reply className="mr-1.5 h-3.5 w-3.5" />{t("publicFolders.replyPost")}
        </Button>
      )}
      {canEdit && (
        <Button variant="outline" size="sm" onClick={onEdit}>
          <Edit3 className="mr-1.5 h-3.5 w-3.5" />{t("publicFolders.editPost")}
        </Button>
      )}
      <Button variant="outline" size="sm" onClick={onHistory}>
        <History className="mr-1.5 h-3.5 w-3.5" />{t("versioning.history")}
      </Button>
      <Button variant="outline" size="sm" onClick={onMoveOrCopy}>
        <ArrowRightLeft className="mr-1.5 h-3.5 w-3.5" />{canDelete ? t("publicFolders.move") : t("publicFolders.copy")}
      </Button>
      {canDelete && (
        <Button variant="outline" size="sm" className="text-destructive hover:text-destructive" onClick={onDelete}>
          <Trash2 className="mr-1.5 h-3.5 w-3.5" />{t("common.delete")}
        </Button>
      )}
    </div>
  )
}

function PublicMessageView({
  folder,
  message,
  onBack,
  onReply,
  onEdit,
  onHistory,
  onDelete,
  onMoveOrCopy,
}: {
  folder: PublicFolder
  message: Mail
  onBack: () => void
  onReply: () => void
  onEdit: () => void
  onHistory: () => void
  onDelete: () => void
  onMoveOrCopy: () => void
}) {
  const { t } = useI18n()
  const isPlain = message.bodyType === "text"
  const body = isPlain ? escapeTextBody(message.body) : message.body
  const attachments = message.attachments ?? []

  return (
    <div className="flex flex-col h-full">
      <BackHeader onBack={onBack}>
        <h1 className="font-semibold truncate">{message.subject || t("common.noSubject")}</h1>
      </BackHeader>
      <PublicMessageToolbar
        canReply={message.canReply ?? folder.can_post}
        canEdit={Boolean(message.canEdit)}
        canDelete={Boolean(message.canDelete)}
        onReply={onReply}
        onEdit={onEdit}
        onHistory={onHistory}
        onMoveOrCopy={onMoveOrCopy}
        onDelete={onDelete}
      />
      <div className="flex-1 overflow-y-auto p-4 space-y-4">
        <div className="text-sm text-muted-foreground space-y-1">
          <div>
            <span className="font-medium text-foreground">{message.fromName || message.from}</span>
            {message.fromName && <span> &lt;{message.from}&gt;</span>}
            {message.date && <span> · {formatAbsolute(message.date)}</span>}
          </div>
          {message.creator && <div className="text-xs">{t("publicFolders.postedBy", { creator: message.creator })}</div>}
        </div>
        {attachments.length > 0 && (
          <div className="flex flex-wrap gap-2">
            {attachments.map((att) => (
              <a key={att.index} href={api.publicAttachmentUrl(folder.id, message.id, att.index, "attachment")} download={att.filename} className="inline-flex items-center gap-1.5 rounded-md border bg-muted/40 px-2.5 py-1.5 text-xs hover:bg-accent">
                <Download className="h-3.5 w-3.5" />
                <span>{att.filename}</span>
              </a>
            ))}
          </div>
        )}
        <SmartEmailBody content={body} blockRemote isPlainText={isPlain} className="prose-sm" />
      </div>
    </div>
  )
}

function MessageRow({ m, onOpen }: { m: Mail; onOpen: (m: Mail) => void }) {
  const { t } = useI18n()
  return (
    <button
      onClick={() => onOpen(m)}
      className="w-full flex items-center gap-3 px-3 py-3 rounded-md hover:bg-accent transition-colors text-left"
    >
      <MailIcon className="h-5 w-5 text-muted-foreground shrink-0" />
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <p className={`truncate ${!m.read ? "font-semibold" : "font-medium"}`}>
            {m.subject || t("common.noSubject")}
          </p>
          {m.hasAttachments && <Paperclip className="h-3.5 w-3.5 text-muted-foreground shrink-0" />}
        </div>
        <p className="text-xs text-muted-foreground truncate">
          {m.creator || m.fromName || m.from}
          {m.date ? " · " + formatDate(m.date) : ""}
          {m.preview ? " · " + m.preview : ""}
        </p>
      </div>
      <ChevronRight className="h-4 w-4 text-muted-foreground shrink-0" />
    </button>
  )
}

function FolderRow({ node, onOpen }: { node: FolderTreeNode; onOpen: (f: PublicFolder) => void }) {
  const { t } = useI18n()
  const { folder: f, depth } = node
  const count = String(f.total)
  return (
    <button
      onClick={() => onOpen(f)}
      style={{ paddingLeft: `${12 + depth * 20}px` }}
      className="w-full flex items-center gap-3 pr-3 py-3 rounded-md hover:bg-accent transition-colors text-left"
    >
      <FolderOpen className="h-5 w-5 text-muted-foreground shrink-0" />
      <div className="flex-1 min-w-0">
        <p className="font-medium truncate">
          {f.name}
          {f.email && <span className="ml-2 text-xs font-normal text-muted-foreground">&lt;{f.email}&gt;</span>}
        </p>
        <p className="text-xs text-muted-foreground truncate">
          {t(f.total === 1 ? "publicFolders.messageOne" : "publicFolders.messageMany", { count })}
          {f.unread > 0 ? " · " + t("publicFolders.unread", { count: String(f.unread) }) : ""}
        </p>
      </div>
      <ChevronRight className="h-4 w-4 text-muted-foreground shrink-0" />
    </button>
  )
}

function useFolderList() {
  const [folders, setFolders] = useState<PublicFolder[]>([])
  const [owner, setOwner] = useState("")
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)

  const refresh = useCallback(async () => {
    try {
      const res = await api.getPublicFolders()
      setFolders(res.folders ?? [])
      setOwner(res.owner ?? "")
      setFailed(false)
    } catch {
      setFailed(true)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  return { folders, owner, loading, failed, refresh }
}

/**
 * PublicFoldersPage provides permission-gated browsing, posting, replies,
 * editing, soft deletion, move/copy, subfolder creation, and ACL management
 * for the caller's domain public folders.
 */
function PublicFolderView({
  activeFolder,
  messages,
  msgLoading,
  msgFailed,
  onBack,
  onNewPost,
  onNewSubfolder,
  onOpenAcl,
  onRename,
  onDeleteFolder,
  onOpenMessage,
}: {
  activeFolder: PublicFolder
  messages: Mail[]
  msgLoading: boolean
  msgFailed: boolean
  onBack: () => void
  onNewPost: () => void
  onNewSubfolder: () => void
  onOpenAcl: () => void
  onRename: () => void
  onDeleteFolder: () => void
  onOpenMessage: (m: Mail) => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-col h-full">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-4 py-3">
        <div className="flex items-center gap-2 min-w-0">
          <button onClick={onBack} className="p-1 rounded hover:bg-accent" aria-label={t("common.back")} title={t("common.back")}>
            <ChevronLeft className="h-5 w-5" />
          </button>
          <FolderOpen className="h-5 w-5 text-muted-foreground shrink-0" />
          <h1 className="font-semibold truncate">{activeFolder.name}</h1>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {activeFolder.can_post && (
            <Button size="sm" onClick={onNewPost}>
              <Plus className="mr-1.5 h-4 w-4" />{t("publicFolders.newPost")}
            </Button>
          )}
          {activeFolder.can_create_subfolder && (
            <Button variant="outline" size="sm" onClick={onNewSubfolder}>
              <FolderPlus className="mr-1.5 h-4 w-4" />{t("publicFolders.newSubfolder")}
            </Button>
          )}
          {activeFolder.can_manage_acl && (
            <>
              <Button variant="outline" size="sm" onClick={onOpenAcl}>
                <Shield className="mr-1.5 h-4 w-4" />{t("publicFolders.permissions")}
              </Button>
              <Button variant="outline" size="sm" onClick={onRename}>
                <Pencil className="mr-1.5 h-4 w-4" />{t("publicFolders.renameFolder")}
              </Button>
              <Button variant="outline" size="sm" className="text-destructive hover:text-destructive" onClick={onDeleteFolder}>
                <Trash2 className="mr-1.5 h-4 w-4" />{t("publicFolders.deleteFolder")}
              </Button>
            </>
          )}
        </div>
      </div>
      <div className="flex-1 overflow-y-auto">
        <ListBody loading={msgLoading} failed={msgFailed} empty={messages.length === 0} icon={MailIcon} emptyText={t("publicFolders.emptyFolder")}>
          {messages.map((m) => (<MessageRow key={m.id} m={m} onOpen={onOpenMessage} />))}
        </ListBody>
      </div>
    </div>
  )
}

export function PublicFoldersPage() {
  const { t } = useI18n()
  const confirm = useConfirm()
  const list = useFolderList()
  const [folder, setFolder] = useState<PublicFolder | null>(null)
  const [messages, setMessages] = useState<Mail[]>([])
  const [msgLoading, setMsgLoading] = useState(false)
  const [msgFailed, setMsgFailed] = useState(false)
  const [message, setMessage] = useState<Mail | null>(null)

  const [postDialog, setPostDialog] = useState<{ open: boolean; mode: PublicPostMode; target?: Mail | null }>({
    open: false,
    mode: "new",
  })
  const [aclOpen, setAclOpen] = useState(false)
  const [moveOpen, setMoveOpen] = useState(false)
  const [subfolderOpen, setSubfolderOpen] = useState(false)
  const [renameOpen, setRenameOpen] = useState(false)
  const [historyOpen, setHistoryOpen] = useState(false)

  const loadFolderMessages = useCallback(async (fid: number) => {
    setMsgFailed(false)
    setMsgLoading(true)
    try {
      const res = await api.getPublicFolderMessages(fid)
      setMessages(res.emails ?? [])
    } catch {
      setMsgFailed(true)
    } finally {
      setMsgLoading(false)
    }
  }, [])

  const openFolder = (f: PublicFolder) => {
    setFolder(f)
    setMessage(null)
    setMessages([])
    void loadFolderMessages(f.id)
  }

  const openMessage = (m: Mail) => {
    if (!folder) return
    api.getPublicMessage(folder.id, m.id)
      .then((detail) => {
        setMessage(detail)
        void loadFolderMessages(folder.id)
        void list.refresh()
      })
      .catch(() => toast.error(t("publicFolders.messageLoadFailed")))
  }

  const handleDeleteCurrentMessage = async () => {
    if (!folder || !message) return
    const ok = await confirm({
      title: t("publicFolders.deleteMessageTitle"),
      message: t("publicFolders.deleteMessageConfirm", { subject: message.subject || t("common.noSubject") }),
      confirmLabel: t("common.delete"),
      destructive: true,
    })
    if (!ok) return
    try {
      await api.deletePublicMessage(folder.id, message.id, message.etag)
      toast.success(t("publicFolders.messageDeleted"))
      setMessage(null)
      await loadFolderMessages(folder.id)
      await list.refresh()
    } catch {
      toast.error(t("publicFolders.deleteMessageFailed"))
    }
  }

  const handleDeleteCurrentFolder = async () => {
    if (!folder) return
    const ok = await confirm({
      title: t("publicFolders.deleteFolderTitle"),
      message: t("publicFolders.deleteFolderConfirm", { name: folder.name }),
      confirmLabel: t("publicFolders.deleteFolder"),
      destructive: true,
    })
    if (!ok) return
    try {
      await api.deletePublicFolder(folder.id)
      toast.success(t("publicFolders.folderDeleted"))
      setFolder(null)
      setMessage(null)
      await list.refresh()
    } catch {
      toast.error(t("publicFolders.deleteFolderFailed"))
    }
  }

  const activeFolder = folder ? list.folders.find((f) => f.id === folder.id) ?? folder : null
  const treeNodes = buildFolderTree(list.folders)

  return (
    <div className="flex flex-col h-full">
      {message && activeFolder ? (
        <PublicMessageView
          folder={activeFolder}
          message={message}
          onBack={() => setMessage(null)}
          onReply={() => setPostDialog({ open: true, mode: "reply", target: message })}
          onEdit={() => setPostDialog({ open: true, mode: "edit", target: message })}
          onHistory={() => setHistoryOpen(true)}
          onDelete={() => void handleDeleteCurrentMessage()}
          onMoveOrCopy={() => setMoveOpen(true)}
        />
      ) : activeFolder ? (
        <PublicFolderView
          activeFolder={activeFolder}
          messages={messages}
          msgLoading={msgLoading}
          msgFailed={msgFailed}
          onBack={() => setFolder(null)}
          onNewPost={() => setPostDialog({ open: true, mode: "new", target: null })}
          onNewSubfolder={() => setSubfolderOpen(true)}
          onOpenAcl={() => setAclOpen(true)}
          onRename={() => setRenameOpen(true)}
          onDeleteFolder={() => void handleDeleteCurrentFolder()}
          onOpenMessage={openMessage}
        />
      ) : (
        <div className="flex flex-col h-full">
          <div className="flex items-center gap-3 border-b px-4 py-3">
            <FolderOpen className="h-5 w-5 text-muted-foreground" />
            <h1 className="font-semibold">{t("nav.publicFolders")}</h1>
            {list.owner && <span className="text-xs text-muted-foreground">{list.owner}</span>}
          </div>
          <div className="flex-1 overflow-y-auto">
            <ListBody
              loading={list.loading}
              failed={list.failed}
              empty={treeNodes.length === 0}
              icon={FolderOpen}
              emptyText={t("publicFolders.empty")}
            >
              {treeNodes.map((node) => (
                <FolderRow key={node.folder.id} node={node} onOpen={openFolder} />
              ))}
            </ListBody>
          </div>
        </div>
      )}

      {activeFolder && (
        <>
          <PublicFolderPostDialog
            open={postDialog.open}
            onOpenChange={(open) => setPostDialog((prev) => ({ ...prev, open }))}
            folderId={activeFolder.id}
            mode={postDialog.mode}
            targetMessage={postDialog.target}
            onSaved={(nextUid) => {
              void loadFolderMessages(activeFolder.id)
              void list.refresh()
              if (postDialog.mode === "edit" && nextUid) {
                api.getPublicMessage(activeFolder.id, String(nextUid)).then(setMessage).catch(() => setMessage(null))
              }
            }}
          />

          <PublicFolderAclDialog
            open={aclOpen}
            onOpenChange={setAclOpen}
            folderId={activeFolder.id}
            folderName={activeFolder.name}
            isOwner={Boolean(activeFolder.can_manage_acl)}
            onUpdated={() => void list.refresh()}
          />

          {message && (
            <VersionHistoryDialog
              open={historyOpen}
              onOpenChange={setHistoryOpen}
              kind="public_post"
              itemId={message.id}
              folderId={activeFolder.id}
              currentEtag={message.etag}
              canRestore={Boolean(message.canEdit)}
              onRestored={() => {
                void loadFolderMessages(activeFolder.id)
                void list.refresh()
                api.getPublicMessage(activeFolder.id, message.id).then(setMessage).catch(() => setMessage(null))
              }}
            />
          )}

          {message && (
            <PublicFolderMoveDialog
              open={moveOpen}
              onOpenChange={setMoveOpen}
              sourceFolderId={activeFolder.id}
              messageUid={message.id}
              publicFolders={list.folders}
              canMove={Boolean(message.canDelete)}
              onMoved={(copied) => {
                if (!copied) setMessage(null)
                void loadFolderMessages(activeFolder.id)
                void list.refresh()
              }}
            />
          )}

          <FolderNameDialog
            open={subfolderOpen}
            onOpenChange={setSubfolderOpen}
            title={t("publicFolders.newSubfolderTitle")}
            description={t("publicFolders.newSubfolderDescription", { parent: activeFolder.name })}
            initialValue=""
            placeholder={t("publicFolders.subfolderNamePlaceholder")}
            confirmLabel={t("common.create")}
            onSubmit={async (name) => {
              try {
                await api.createPublicFolder(activeFolder.id, name)
                toast.success(t("publicFolders.subfolderCreated"))
                await list.refresh()
              } catch {
                toast.error(t("publicFolders.subfolderFailed"))
              }
            }}
          />

          <FolderNameDialog
            open={renameOpen}
            onOpenChange={setRenameOpen}
            title={t("publicFolders.renameFolderTitle")}
            description={t("publicFolders.renameFolderDescription", { name: activeFolder.name })}
            initialValue={activeFolder.name}
            placeholder={t("sidebar.folderNamePlaceholder")}
            confirmLabel={t("common.save")}
            onSubmit={async (name) => {
              try {
                await api.renamePublicFolder(activeFolder.id, name)
                toast.success(t("publicFolders.folderRenamed"))
                await list.refresh()
              } catch {
                toast.error(t("publicFolders.renameFailed"))
              }
            }}
          />
        </>
      )}
    </div>
  )
}
