import { useCallback, useEffect, useState } from "react"
import { Copy, Globe, RefreshCw, Trash2 } from "lucide-react"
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
import api, { Calendar, CalendarPublicLink } from "@/utils/api"

interface CalendarPublicShareDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  calendars: Calendar[]
}

const RANK: Record<"availability" | "limited" | "full", number> = {
  availability: 0,
  limited: 1,
  full: 2,
}

export function CalendarPublicShareDialog({
  open,
  onOpenChange,
  calendars,
}: CalendarPublicShareDialogProps) {
  const { t } = useI18n()
  const [links, setLinks] = useState<CalendarPublicLink[]>([])
  const [enabledPolicy, setEnabledPolicy] = useState(true)
  const [maxDetail, setMaxDetail] = useState<"availability" | "limited" | "full">("full")
  const [calendarId, setCalendarId] = useState("calendar")
  const [label, setLabel] = useState("")
  const [detailLevel, setDetailLevel] = useState<"availability" | "limited" | "full">("limited")
  const [expiresDate, setExpiresDate] = useState("")
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try {
      const res = await api.listCalendarPublicLinks()
      setLinks(res.links ?? [])
      setEnabledPolicy(res.enabled !== false)
      const cap = res.maxDetailLevel ?? "full"
      setMaxDetail(cap)
      setDetailLevel((cur) => (RANK[cur] > RANK[cap] ? cap : cur))
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common.error"))
    }
  }, [t])

  useEffect(() => {
    if (open) {
      if (calendars.length > 0 && !calendars.some((c) => c.id === calendarId)) {
        setCalendarId(calendars[0].id)
      }
      void load()
    }
  }, [open, calendars, calendarId, load])

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true)
    try {
      const expiresAt = expiresDate ? Math.floor(Date.parse(`${expiresDate}T23:59:59Z`) / 1000) : 0
      await api.createCalendarPublicLink({ calendarId, label: label.trim(), detailLevel, expiresAt })
      setLabel("")
      setExpiresDate("")
      toast.success(t("calendar.publicShare.created"))
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common.error"))
    } finally {
      setBusy(false)
    }
  }

  const copyLink = async (rel: string) => {
    const fullUrl = `${window.location.origin}${rel}`
    await navigator.clipboard.writeText(fullUrl)
    toast.success(t("calendar.publicShare.copied"))
  }

  const handleRotate = async (id: number) => {
    setBusy(true)
    try {
      await api.rotateCalendarPublicLink(id)
      toast.success(t("calendar.publicShare.rotated"))
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common.error"))
    } finally {
      setBusy(false)
    }
  }

  const handleRevoke = async (id: number) => {
    setBusy(true)
    try {
      await api.deleteCalendarPublicLink(id)
      toast.success(t("calendar.publicShare.revoked"))
      await load()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common.error"))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Globe className="h-4 w-4" />
            {t("calendar.publicShare.title")}
          </DialogTitle>
          <DialogDescription>{t("calendar.publicShare.description")}</DialogDescription>
        </DialogHeader>

        {!enabledPolicy ? (
          <p className="rounded-md border p-3 text-sm text-muted-foreground">
            {t("calendar.publicShare.disabledByAdmin")}
          </p>
        ) : (
          <form onSubmit={handleCreate} className="space-y-3 rounded-lg border p-3 bg-muted/20">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div className="space-y-1">
                <Label htmlFor="pub-label">{t("calendar.publicShare.label")}</Label>
                <Input
                  id="pub-label"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder={t("calendar.publicShare.labelPlaceholder")}
                />
              </div>
              <div className="space-y-1">
                <Label htmlFor="pub-detail">{t("calendar.publicShare.detailLevel")}</Label>
                <select
                  id="pub-detail"
                  value={detailLevel}
                  onChange={(e) => setDetailLevel(e.target.value as "availability" | "limited" | "full")}
                  className="w-full h-9 rounded-md border bg-background px-2 text-sm"
                >
                  <option value="availability">{t("calendar.publicShare.detailAvailability")}</option>
                  {RANK[maxDetail] >= 1 && <option value="limited">{t("calendar.publicShare.detailLimited")}</option>}
                  {RANK[maxDetail] >= 2 && <option value="full">{t("calendar.publicShare.detailFull")}</option>}
                </select>
              </div>
              {calendars.length > 0 && (
                <div className="space-y-1">
                  <Label htmlFor="pub-cal">{t("calendar.calendar")}</Label>
                  <select
                    id="pub-cal"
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
              <div className="space-y-1">
                <Label htmlFor="pub-expires">{t("calendar.publicShare.expiresAt")}</Label>
                <Input
                  id="pub-expires"
                  type="date"
                  value={expiresDate}
                  onChange={(e) => setExpiresDate(e.target.value)}
                />
              </div>
            </div>
            <div className="flex justify-end">
              <Button type="submit" size="sm" disabled={busy}>
                {t("calendar.publicShare.createLink")}
              </Button>
            </div>
          </form>
        )}

        <div className="space-y-2">
          {links.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("calendar.publicShare.empty")}</p>
          ) : (
            links.map((lk) => (
              <div key={lk.id} className="rounded-md border p-2.5 text-sm space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <span className="font-medium">{lk.label || t("calendar.publicShare.unnamed")}</span>
                    <span className="ml-2 rounded bg-muted px-1.5 py-0.5 text-[11px]">{lk.detailLevel}</span>
                  </div>
                  <div className="flex items-center gap-1">
                    <Button type="button" variant="outline" size="sm" onClick={() => void copyLink(lk.webUrl)}>
                      <Copy className="mr-1 h-3.5 w-3.5" />
                      {t("calendar.publicShare.copyWeb")}
                    </Button>
                    <Button type="button" variant="outline" size="sm" onClick={() => void copyLink(lk.icsUrl)}>
                      <Copy className="mr-1 h-3.5 w-3.5" />
                      {t("calendar.publicShare.copyICS")}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      title={t("calendar.publicShare.rotate")}
                      onClick={() => void handleRotate(lk.id)}
                      disabled={busy}
                    >
                      <RefreshCw className="h-4 w-4" />
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      className="text-destructive"
                      title={t("common.delete")}
                      onClick={() => void handleRevoke(lk.id)}
                      disabled={busy}
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>{t("common.close")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
