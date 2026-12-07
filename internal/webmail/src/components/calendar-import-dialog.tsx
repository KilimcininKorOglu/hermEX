import { useState } from "react"
import { Upload } from "lucide-react"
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
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { Calendar, CalendarImportMode, CalendarImportResult } from "@/utils/api"

interface CalendarImportDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  calendars: Calendar[]
  onImported: () => void | Promise<void>
}

export function CalendarImportDialog({
  open,
  onOpenChange,
  calendars,
  onImported,
}: CalendarImportDialogProps) {
  const { t } = useI18n()
  const [file, setFile] = useState<File | null>(null)
  const [calendarId, setCalendarId] = useState("calendar")
  const [mode, setMode] = useState<CalendarImportMode>("skip")
  const [busy, setBusy] = useState(false)
  const [errorMsg, setErrorMsg] = useState("")
  const [result, setResult] = useState<CalendarImportResult | null>(null)

  const handleOpenChange = (next: boolean) => {
    if (!next) {
      setFile(null)
      setErrorMsg("")
      setResult(null)
    } else if (calendars.length > 0 && !calendars.some((c) => c.id === calendarId)) {
      setCalendarId(calendars[0].id)
    }
    onOpenChange(next)
  }

  const runImport = async (dryRun: boolean) => {
    if (!file) return
    setBusy(true)
    setErrorMsg("")
    try {
      const res = await api.importCalendarICS(file, { calendarId, mode, dryRun })
      setResult(res)
      if (dryRun) {
        toast.success(t("calendar.import.previewReady"))
      } else {
        toast.success(t("calendar.import.success"))
        await onImported()
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : t("calendar.import.failed")
      setErrorMsg(msg)
      toast.error(msg)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("calendar.import.title")}</DialogTitle>
          <DialogDescription>{t("calendar.import.description")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-2">
          <div className="space-y-1.5">
            <Label htmlFor="cal-ics-file">{t("calendar.import.fileLabel")}</Label>
            <Input
              id="cal-ics-file"
              type="file"
              accept=".ics,text/calendar"
              onChange={(e) => {
                setFile(e.target.files?.[0] ?? null)
                setResult(null)
                setErrorMsg("")
              }}
            />
          </div>
          {calendars.length > 0 && (
            <div className="space-y-1.5">
              <Label htmlFor="cal-ics-target">{t("calendar.calendar")}</Label>
              <select
                id="cal-ics-target"
                value={calendarId}
                onChange={(e) => setCalendarId(e.target.value)}
                className="w-full h-9 rounded-md border bg-background px-2 text-sm"
              >
                {calendars.map((c) => (
                  <option key={c.id} value={c.id}>{c.name}</option>
                ))}
              </select>
            </div>
          )}
          <div className="space-y-1.5">
            <Label htmlFor="cal-ics-mode">{t("calendar.import.conflictPolicy")}</Label>
            <select
              id="cal-ics-mode"
              value={mode}
              onChange={(e) => setMode(e.target.value as CalendarImportMode)}
              className="w-full h-9 rounded-md border bg-background px-2 text-sm"
            >
              <option value="skip">{t("calendar.import.policySkip")}</option>
              <option value="update">{t("calendar.import.policyUpdate")}</option>
              <option value="duplicate">{t("calendar.import.policyDuplicate")}</option>
            </select>
          </div>
          {errorMsg && <p className="text-sm text-destructive">{errorMsg}</p>}
          {result && (
            <div className="space-y-2 rounded-md border bg-muted/30 p-3 text-sm">
              <div className="flex flex-wrap gap-3 font-medium">
                <span>{t("calendar.import.total")}: {result.total}</span>
                <span className="text-emerald-600">{t("calendar.import.created")}: {result.created}</span>
                <span className="text-blue-600">{t("calendar.import.updated")}: {result.updated}</span>
                <span className="text-muted-foreground">{t("calendar.import.skipped")}: {result.skipped}</span>
              </div>
              {result.items.length > 0 && (
                <ul className="max-h-36 overflow-y-auto space-y-1 text-xs">
                  {result.items.slice(0, 20).map((it, idx) => (
                    <li key={`${it.uid}-${idx}`} className="flex items-center justify-between gap-2">
                      <span className="truncate">{it.summary || it.uid}</span>
                      <span className="shrink-0 uppercase text-muted-foreground">{it.action}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => handleOpenChange(false)} disabled={busy}>
            {t("common.close")}
          </Button>
          <Button variant="outline" onClick={() => void runImport(true)} disabled={!file || busy}>
            {t("calendar.import.preview")}
          </Button>
          <Button onClick={() => void runImport(false)} disabled={!file || busy}>
            <Upload className="mr-1.5 h-4 w-4" />
            {t("calendar.import.submit")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
