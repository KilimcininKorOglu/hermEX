import { useCallback, useEffect, useRef, useState } from "react"
import { Download, Paperclip, Trash2, Upload } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { type CalendarAttachment } from "@/utils/api"

function formatAttachSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
}

export function CalendarAttachments({
  eventUid,
  disabled = false,
}: {
  eventUid: string
  disabled?: boolean
}) {
  const { t } = useI18n()
  const [items, setItems] = useState<CalendarAttachment[]>([])
  const [busy, setBusy] = useState(false)
  const fileRef = useRef<HTMLInputElement | null>(null)

  const reload = useCallback(async () => {
    try {
      const list = await api.listCalendarAttachments(eventUid)
      setItems(list)
    } catch {
      toast.error(t("calendar.attachmentsLoadFailed"))
    }
  }, [eventUid, t])

  useEffect(() => {
    void reload()
  }, [reload])

  const handleUpload = async (file: File | undefined) => {
    if (!file) return
    setBusy(true)
    try {
      const added = await api.uploadCalendarAttachment(eventUid, file)
      setItems((prev) => [...prev, added])
      toast.success(t("calendar.attachmentUploaded"))
    } catch (err) {
      toast.error(err instanceof Error && err.message ? err.message : t("calendar.attachmentUploadFailed"))
    } finally {
      setBusy(false)
      if (fileRef.current) fileRef.current.value = ""
    }
  }

  const handleDelete = async (managedId: string) => {
    setBusy(true)
    try {
      await api.deleteCalendarAttachment(eventUid, managedId)
      setItems((prev) => prev.filter((item) => item.managedId !== managedId))
      toast.success(t("calendar.attachmentDeleted"))
    } catch {
      toast.error(t("calendar.attachmentDeleteFailed"))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="space-y-2 border-t pt-3">
      <div className="flex items-center justify-between gap-2">
        <Label className="flex items-center gap-1.5">
          <Paperclip className="h-3.5 w-3.5" />
          {t("calendar.attachments")}
        </Label>
        <input
          ref={fileRef}
          type="file"
          className="hidden"
          onChange={(e) => void handleUpload(e.target.files?.[0])}
        />
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled || busy}
          onClick={() => fileRef.current?.click()}
        >
          <Upload className="h-3.5 w-3.5 mr-1" />
          {t("calendar.addAttachment")}
        </Button>
      </div>
      {items.length === 0 ? (
        <p className="text-xs text-muted-foreground">{t("calendar.noAttachments")}</p>
      ) : (
        <ul className="space-y-1.5">
          {items.map((item) => (
            <li
              key={item.managedId}
              className="flex items-center justify-between gap-2 rounded-md border px-2.5 py-1.5 text-xs"
            >
              <div className="min-w-0 flex-1 truncate">
                <span className="font-medium">{item.filename}</span>{" "}
                <span className="text-muted-foreground">({formatAttachSize(item.size)})</span>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                <a
                  href={api.calendarAttachmentDownloadUrl(eventUid, item.managedId)}
                  download={item.filename}
                  aria-label={t("calendar.attachmentDownload")}
                  className="inline-flex h-7 w-7 items-center justify-center rounded-md hover:bg-accent"
                >
                  <Download className="h-3.5 w-3.5" />
                </a>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7 text-destructive hover:text-destructive"
                  aria-label={t("calendar.attachmentRemove")}
                  disabled={disabled || busy}
                  onClick={() => void handleDelete(item.managedId)}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
