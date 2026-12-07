import { useEffect, useState } from "react"
import { ArrowRightLeft, Loader2 } from "lucide-react"
import { toast } from "sonner"
import { useI18n } from "@/hooks/useI18n"
import { useBusyGate } from "@/hooks/useBusyGate"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import api, { PublicFolder, UserFolder } from "@/utils/api"

interface PublicFolderMoveDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  sourceFolderId: number
  messageUid: string
  publicFolders: PublicFolder[]
  canMove: boolean
  onMoved: (copied: boolean) => void
}

export function PublicFolderMoveDialog({
  open,
  onOpenChange,
  sourceFolderId,
  messageUid,
  publicFolders,
  canMove,
  onMoved,
}: PublicFolderMoveDialogProps) {
  const { t } = useI18n()
  const { busy: saving, begin, end } = useBusyGate()
  const [targetType, setTargetType] = useState<"public" | "mailbox">("public")
  const [targetPublicId, setTargetPublicId] = useState("")
  const [targetMailboxSlug, setTargetMailboxSlug] = useState("inbox")
  const [mailboxFolders, setMailboxFolders] = useState<UserFolder[]>([])
  const [copyOnly, setCopyOnly] = useState(!canMove)

  const postableTargets = publicFolders.filter((f) => f.can_post && f.id !== sourceFolderId)

  useEffect(() => {
    if (!open) return
    setCopyOnly(!canMove)
    const first = publicFolders.find((f) => f.can_post && f.id !== sourceFolderId)
    if (first) {
      setTargetType("public")
      setTargetPublicId(String(first.id))
    } else {
      setTargetType("mailbox")
      setTargetPublicId("")
    }
    api.getMailboxes()
      .then((res) => setMailboxFolders(res.folders ?? []))
      .catch(() => setMailboxFolders([]))
  }, [open, canMove, sourceFolderId, publicFolders])

  const handleSubmit = async () => {
    if (!begin()) return
    try {
      const effectiveCopy = !canMove || copyOnly
      await api.movePublicMessage(sourceFolderId, messageUid, {
        target_type: targetType,
        target_folder_id: targetType === "public" ? Number(targetPublicId) : undefined,
        target_mailbox_folder: targetType === "mailbox" ? targetMailboxSlug : undefined,
        copy: effectiveCopy,
      })
      toast.success(effectiveCopy ? t("publicFolders.copyCompleted") : t("publicFolders.moveCompleted"))
      onOpenChange(false)
      onMoved(effectiveCopy)
    } catch {
      toast.error(t("publicFolders.moveFailed"))
    } finally {
      end()
    }
  }

  const canSubmit =
    targetType === "mailbox" ? Boolean(targetMailboxSlug) : Boolean(targetPublicId)

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{t("publicFolders.moveDialogTitle")}</DialogTitle>
          <DialogDescription>{t("publicFolders.moveDialogDescription")}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <div className="space-y-1.5">
            <Label className="text-xs text-muted-foreground">{t("publicFolders.targetTypeLabel")}</Label>
            <Select value={targetType} onValueChange={(v) => setTargetType(v as "public" | "mailbox")}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {postableTargets.length > 0 && (
                  <SelectItem value="public">{t("publicFolders.targetTypePublic")}</SelectItem>
                )}
                <SelectItem value="mailbox">{t("publicFolders.targetTypeMailbox")}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="space-y-1.5">
            <Label className="text-xs text-muted-foreground">{t("publicFolders.targetFolderLabel")}</Label>
            {targetType === "public" ? (
              <Select value={targetPublicId} onValueChange={setTargetPublicId}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {postableTargets.map((f) => (
                    <SelectItem key={f.id} value={String(f.id)}>
                      {f.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            ) : (
              <Select value={targetMailboxSlug} onValueChange={setTargetMailboxSlug}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="inbox">{t("nav.inbox")}</SelectItem>
                  <SelectItem value="archive">{t("nav.archive")}</SelectItem>
                  {mailboxFolders.map((mf) => (
                    <SelectItem key={mf.id} value={mf.id}>
                      {mf.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
          </div>

          {canMove && (
            <div className="flex items-center justify-between">
              <Label htmlFor="pf-copy-mode" className="text-sm">
                {t("publicFolders.copyInsteadOfMove")}
              </Label>
              <Switch id="pf-copy-mode" checked={copyOnly} onCheckedChange={setCopyOnly} />
            </div>
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => void handleSubmit()} disabled={saving || !canSubmit}>
            {saving ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <ArrowRightLeft className="mr-2 h-4 w-4" />}
            {!canMove || copyOnly ? t("publicFolders.copy") : t("publicFolders.move")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
