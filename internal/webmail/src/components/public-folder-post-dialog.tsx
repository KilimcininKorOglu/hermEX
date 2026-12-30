import { useEffect, useState } from "react"
import { Loader2, Paperclip, Send, X } from "lucide-react"
import { toast } from "sonner"
import { useI18n } from "@/hooks/useI18n"
import { useBusyGate } from "@/hooks/useBusyGate"
import { RichTextEditor } from "@/components/RichTextEditor"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { sanitizeHTML } from "@/utils/sanitize"
import api, { isConflictError, type ConflictPayload, Mail, MailAttachment } from "@/utils/api"
import { ConflictResolutionDialog, type ConflictFieldChoice } from "@/components/conflict-resolution-dialog"
import { applyConflictMerge } from "@/utils/conflictMerge"

export type PublicPostMode = "new" | "reply" | "edit"

interface PublicFolderPostDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  folderId: number
  mode: PublicPostMode
  targetMessage?: Mail | null
  onSaved: (nextUid?: number) => void
}

function fileToAttachment(file: File): Promise<MailAttachment> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => {
      const res = typeof reader.result === "string" ? reader.result : ""
      const b64 = res.includes(",") ? res.slice(res.indexOf(",") + 1) : res
      resolve({
        filename: file.name,
        contentType: file.type || "application/octet-stream",
        content: b64,
      })
    }
    reader.onerror = () => reject(new Error("read failed"))
    reader.readAsDataURL(file)
  })
}

function initialSubjectForMode(mode: PublicPostMode, target?: Mail | null): string {
  if (!target) return ""
  const subj = target.subject || ""
  if (mode === "edit") return subj
  if (mode === "reply") {
    return /^re:/i.test(subj.trim()) ? subj : `Re: ${subj}`
  }
  return ""
}

function initialBodyForMode(mode: PublicPostMode, target?: Mail | null): string {
  if (mode === "edit" && target) {
    return target.bodyType === "html" ? sanitizeHTML(target.body) : target.body
  }
  return ""
}

export function PublicFolderPostDialog({
  open,
  onOpenChange,
  folderId,
  mode,
  targetMessage,
  onSaved,
}: PublicFolderPostDialogProps) {
  const { t } = useI18n()
  const { busy: saving, begin, end } = useBusyGate()
  const [subject, setSubject] = useState("")
  const [body, setBody] = useState("")
  const [attachments, setAttachments] = useState<MailAttachment[]>([])
  const [conflict, setConflict] = useState<ConflictPayload<Mail> | null>(null)
  const [conflictBusy, setConflictBusy] = useState(false)

  useEffect(() => {
    if (!open) return
    setSubject(initialSubjectForMode(mode, targetMessage))
    setBody(initialBodyForMode(mode, targetMessage))
    setAttachments([])
  }, [open, mode, targetMessage])

  const handleFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return
    try {
      const list = await Promise.all(Array.from(files).map(fileToAttachment))
      setAttachments((prev) => [...prev, ...list])
    } catch {
      toast.error(t("publicFolders.postFailed"))
    }
  }

  const handleSubmit = async () => {
    if (!begin()) return
    try {
      const cleanBody = sanitizeHTML(body)
      const payload = {
        subject: subject.trim(),
        body: cleanBody,
        is_html: true,
        body_type: "html" as const,
        attachments,
        reply_to_uid: mode === "reply" && targetMessage ? Number(targetMessage.id) : undefined,
      }
      if (mode === "edit" && targetMessage) {
        const res = await api.updatePublicPost(folderId, targetMessage.id, payload, targetMessage.etag)
        toast.success(t("publicFolders.postUpdated"))
        onOpenChange(false)
        onSaved(res.uid)
        return
      }
      const res = await api.createPublicPost(folderId, payload)
      toast.success(t("publicFolders.postCreated"))
      onOpenChange(false)
      onSaved(res.uid)
    } catch (err) {
      if (isConflictError<Mail>(err)) {
        setConflict(err.payload)
        return
      }
      toast.error(t("publicFolders.postFailed"))
    } finally {
      end()
    }
  }

  const buildMergedPostPayload = (modeType: "mine" | "merge", choices?: Record<string, ConflictFieldChoice>) => {
    const mine = { subject: subject.trim(), body: sanitizeHTML(body) }
    if (modeType !== "merge" || !conflict?.currentItem || !choices) return mine
    return applyConflictMerge({ subject: conflict.currentItem.subject || "", body: conflict.currentItem.body || "" }, mine, choices)
  }

  const resolvePostConflict = async (modeType: "mine" | "merge", currentEtag: string, choices?: Record<string, ConflictFieldChoice>) => {
    if (!targetMessage) return
    setConflictBusy(true)
    try {
      const merged = buildMergedPostPayload(modeType, choices)
      const targetUid = conflict?.currentItem?.id || targetMessage.id
      const res = await api.updatePublicPost(folderId, targetUid, {
        subject: merged.subject,
        body: sanitizeHTML(merged.body),
        is_html: true,
        body_type: "html",
        attachments,
      }, currentEtag)
      toast.success(t("publicFolders.postUpdated"))
      setConflict(null)
      onOpenChange(false)
      onSaved(res.uid)
    } catch (err) {
      if (isConflictError<Mail>(err)) {
        setConflict(err.payload)
        return
      }
      toast.error(t("publicFolders.postFailed"))
    } finally {
      setConflictBusy(false)
    }
  }

  const titleKey =
    mode === "edit"
      ? "publicFolders.postDialogTitleEdit"
      : mode === "reply"
        ? "publicFolders.postDialogTitleReply"
        : "publicFolders.postDialogTitleNew"

  return (
    <>
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t(titleKey)}</DialogTitle>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <div className="space-y-1.5">
            <Label htmlFor="pf-post-subject">{t("publicFolders.subjectLabel")}</Label>
            <Input
              id="pf-post-subject"
              placeholder={t("publicFolders.subjectPlaceholder")}
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
            />
          </div>

          <div className="space-y-1.5">
            <Label>{t("publicFolders.bodyLabel")}</Label>
            <RichTextEditor
              value={body}
              onChange={setBody}
              placeholder={t("publicFolders.bodyPlaceholder")}
            />
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <Label className="text-xs text-muted-foreground">{t("publicFolders.attachmentsLabel")}</Label>
              <label className="inline-flex items-center gap-1.5 text-xs font-medium cursor-pointer hover:underline">
                <Paperclip className="h-3.5 w-3.5" />
                {t("publicFolders.attachFiles")}
                <input
                  type="file"
                  multiple
                  className="hidden"
                  onChange={(e) => {
                    void handleFiles(e.target.files)
                    e.target.value = ""
                  }}
                />
              </label>
            </div>
            {attachments.length > 0 && (
              <div className="flex flex-wrap gap-1.5">
                {attachments.map((att, idx) => (
                  <span
                    key={`${att.filename}-${idx}`}
                    className="inline-flex items-center gap-1 rounded border bg-muted/40 px-2 py-1 text-xs"
                  >
                    <span className="truncate max-w-[180px]">{att.filename}</span>
                    <button
                      type="button"
                      aria-label={t("publicFolders.removeAttachment")}
                      onClick={() => setAttachments((prev) => prev.filter((_, i) => i !== idx))}
                      className="text-muted-foreground hover:text-foreground"
                    >
                      <X className="h-3 w-3" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => void handleSubmit()} disabled={saving}>
            {saving ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <Send className="mr-2 h-4 w-4" />}
            {mode === "edit" ? t("publicFolders.saveChanges") : t("publicFolders.publish")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
    <ConflictResolutionDialog
      open={conflict !== null}
      onOpenChange={(next) => { if (!next) setConflict(null) }}
      conflict={conflict}
      busy={conflictBusy}
      onKeepServer={() => {
        setConflict(null)
        onOpenChange(false)
        onSaved(targetMessage ? Number(targetMessage.id) : undefined)
      }}
      onKeepMine={(currentEtag) => void resolvePostConflict("mine", currentEtag)}
      onMerge={(choices, currentEtag) => void resolvePostConflict("merge", currentEtag, choices)}
    />
    </>
  )
}
