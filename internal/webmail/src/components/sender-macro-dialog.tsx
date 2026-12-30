import { useEffect, useState } from "react"
import { ExternalLink, Loader2 } from "lucide-react"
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
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { type SenderMacroAction, type SenderMacroResponse } from "@/utils/api"

export const SENDER_MACRO_ACTIONS: SenderMacroAction[] = [
  "archive_all",
  "archive_block",
  "archive_unsubscribe",
  "archive_block_unsubscribe",
  "delete_block",
]

interface SenderMacroDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  senderEmail: string
  messageId?: string
  initialAction?: SenderMacroAction
  onCompleted?: (res: SenderMacroResponse) => void
}

const UNSUBSCRIBE_TOAST_KEY: Record<string, string> = {
  unsubscribed: "senderMacro.toast.unsubscribed",
  manual_required: "senderMacro.toast.manualUnsubscribe",
  not_available: "senderMacro.toast.noUnsubscribe",
  disabled: "senderMacro.toast.unsubscribeDisabled",
  failed: "senderMacro.toast.unsubscribeFailed",
}

function macroToastSummary(
  res: SenderMacroResponse,
  t: (k: string, params?: Record<string, string>) => string,
): string {
  const parts: string[] = []
  if (res.deletedCount && res.deletedCount > 0) {
    parts.push(t("senderMacro.toast.deleted", { count: String(res.deletedCount) }))
  } else {
    parts.push(t("senderMacro.toast.archived", { count: String(res.archivedCount ?? 0) }))
  }
  if (res.senderBlocked) {
    parts.push(t("senderMacro.toast.blocked"))
  } else if (res.blockSupported === false) {
    parts.push(t("senderMacro.toast.blockUnsupported"))
  }
  const unsubKey = res.unsubscribeStatus ? UNSUBSCRIBE_TOAST_KEY[res.unsubscribeStatus] : undefined
  if (unsubKey) parts.push(t(unsubKey))
  return parts.join(" ")
}

function MacroPreviewSummary({
  preview,
  wantsUnsub,
}: {
  preview: SenderMacroResponse
  wantsUnsub: boolean
}) {
  const { t } = useI18n()
  return (
    <div className="space-y-2 text-sm">
      <p>
        {preview.capped
          ? t("senderMacro.previewCapped", { count: String(preview.matchedCount) })
          : t("senderMacro.previewCount", { count: String(preview.matchedCount) })}
      </p>
      {preview.affectedFolders.length > 0 && (
        <p className="text-muted-foreground">
          {t("senderMacro.folders", { folders: preview.affectedFolders.join(", ") })}
        </p>
      )}
      {wantsUnsub && !preview.hasUnsubscribe && (
        <p className="text-muted-foreground">{t("senderMacro.noUnsubscribeHeader")}</p>
      )}
      {preview.unsubscribeStatus === "manual_required" && preview.unsubscribeWebUrl && (
        <a
          href={preview.unsubscribeWebUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 text-primary hover:underline"
        >
          <ExternalLink className="h-4 w-4" />
          {t("senderMacro.openUnsubscribeLink")}
        </a>
      )}
    </div>
  )
}

function needsUnsubscribeHeader(action: SenderMacroAction): boolean {
  return action === "archive_unsubscribe" || action === "archive_block_unsubscribe"
}

function MacroDialogStatus({
  loadingPreview,
  preview,
  error,
  wantsUnsub,
}: {
  loadingPreview: boolean
  preview: SenderMacroResponse | null
  error: string | null
  wantsUnsub: boolean
}) {
  const { t } = useI18n()
  if (loadingPreview) {
    return (
      <div className="flex items-center gap-2 text-sm text-muted-foreground" role="status">
        <Loader2 className="h-4 w-4 animate-spin" />
        {t("senderMacro.loadingPreview")}
      </div>
    )
  }
  if (error) return <p className="text-sm text-destructive" role="alert">{error}</p>
  if (!preview) return null
  return <MacroPreviewSummary preview={preview} wantsUnsub={wantsUnsub} />
}

export function SenderMacroDialog({
  open,
  onOpenChange,
  senderEmail,
  messageId,
  initialAction = "archive_block_unsubscribe",
  onCompleted,
}: SenderMacroDialogProps) {
  const { t } = useI18n()
  const [action, setAction] = useState<SenderMacroAction>(initialAction)
  const [preview, setPreview] = useState<SenderMacroResponse | null>(null)
  const [loadingPreview, setLoadingPreview] = useState(false)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!open || !senderEmail) return
    setAction(initialAction)
    setError(null)
    let cancelled = false
    setLoadingPreview(true)
    setPreview(null)
    api.runSenderMacro({ senderEmail, messageId, action: initialAction, dryRun: true })
      .then((res) => {
        if (!cancelled) setPreview(res)
      })
      .catch(() => {
        if (!cancelled) setError(t("senderMacro.previewFailed"))
      })
      .finally(() => {
        if (!cancelled) setLoadingPreview(false)
      })
    return () => { cancelled = true }
  }, [open, senderEmail, messageId, initialAction, t])

  const handleConfirm = async () => {
    if (!senderEmail || running) return
    setRunning(true)
    setError(null)
    try {
      const res = await api.runSenderMacro({ senderEmail, messageId, action, dryRun: false })
      window.dispatchEvent(new Event("hermex:mail-changed"))
      toast.success(macroToastSummary(res, t))
      if (res.unsubscribeStatus === "manual_required" && res.unsubscribeWebUrl) {
        setPreview(res)
        onCompleted?.(res)
        return
      }
      onCompleted?.(res)
      onOpenChange(false)
    } catch {
      setError(t("senderMacro.runFailed"))
    } finally {
      setRunning(false)
    }
  }

  const wantsUnsub = needsUnsubscribeHeader(action)
  const destructive = action === "delete_block"

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!running) onOpenChange(next) }}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{t("senderMacro.title")}</DialogTitle>
          <DialogDescription>{senderEmail}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="sender-macro-action">{t("senderMacro.actionLabel")}</Label>
            <select
              id="sender-macro-action"
              value={action}
              disabled={running}
              onChange={(e) => setAction(e.target.value as SenderMacroAction)}
              className="h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
            >
              {SENDER_MACRO_ACTIONS.map((opt) => (
                <option key={opt} value={opt}>{t(`senderMacro.actions.${opt}`)}</option>
              ))}
            </select>
          </div>

          <MacroDialogStatus
            loadingPreview={loadingPreview}
            preview={preview}
            error={error}
            wantsUnsub={wantsUnsub}
          />
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={running}>{t("common.cancel")}</Button>
          <Button variant={destructive ? "destructive" : "default"} onClick={() => void handleConfirm()} disabled={running || loadingPreview}>
            {running ? t("common.loading") : t(`senderMacro.confirm.${action}`)}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
