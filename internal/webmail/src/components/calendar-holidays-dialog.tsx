import { useCallback, useEffect, useState } from "react"
import { Copy, Download, Flag } from "lucide-react"
import { toast } from "sonner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Switch } from "@/components/ui/switch"
import { useI18n } from "@/hooks/useI18n"
import api, { HolidayPack } from "@/utils/api"

interface CalendarHolidaysDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onChanged: () => void | Promise<void>
}

export function CalendarHolidaysDialog({
  open,
  onOpenChange,
  onChanged,
}: CalendarHolidaysDialogProps) {
  const { t } = useI18n()
  const [packs, setPacks] = useState<HolidayPack[]>([])
  const [loading, setLoading] = useState(false)
  const [busyCode, setBusyCode] = useState("")

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.listHolidayPacks()
      setPacks(res.packs ?? [])
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common.error"))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    if (open) void load()
  }, [open, load])

  const handleToggle = async (pack: HolidayPack, enabled: boolean) => {
    setBusyCode(pack.code)
    try {
      await api.setHolidaySubscription({ code: pack.code, enabled, color: pack.color })
      await load()
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("calendar.holidays.failed"))
    } finally {
      setBusyCode("")
    }
  }

  const handleColor = async (pack: HolidayPack, color: string) => {
    if (!pack.subscribed) return
    setBusyCode(pack.code)
    try {
      await api.setHolidaySubscription({ code: pack.code, enabled: true, color })
      await load()
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("calendar.holidays.failed"))
    } finally {
      setBusyCode("")
    }
  }

  const handleCopyCalDAV = async (pack: HolidayPack) => {
    const fullURL = `${window.location.origin}${pack.caldavPath}`
    try {
      await navigator.clipboard.writeText(fullURL)
      toast.success(t("calendar.holidays.copied"))
    } catch {
      toast.error(t("common.error"))
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Flag className="h-4 w-4" />
            {t("calendar.holidays.title")}
          </DialogTitle>
          <DialogDescription>{t("calendar.holidays.description")}</DialogDescription>
        </DialogHeader>
        <div className="max-h-[60vh] overflow-y-auto divide-y">
          {loading && <p className="py-6 text-center text-sm text-muted-foreground">{t("common.loading")}</p>}
          {!loading && packs.length === 0 && (
            <p className="py-6 text-center text-sm text-muted-foreground">{t("calendar.holidays.empty")}</p>
          )}
          {!loading &&
            packs.map((pack) => (
              <div key={pack.code} className="flex items-center justify-between gap-3 py-2.5">
                <div className="flex min-w-0 items-center gap-3">
                  <input
                    type="color"
                    aria-label={pack.name}
                    value={pack.color}
                    disabled={busyCode === pack.code || !pack.subscribed}
                    onChange={(e) => void handleColor(pack, e.target.value)}
                    className="h-7 w-7 shrink-0 cursor-pointer rounded border bg-transparent p-0.5 disabled:opacity-40"
                  />
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate text-sm font-medium">{pack.name}</span>
                      <code className="text-xs text-muted-foreground">{pack.code}</code>
                      {pack.isDefault && <Badge variant="secondary">{t("calendar.holidays.defaultBadge")}</Badge>}
                    </div>
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    title={t("calendar.holidays.copyCalDAV")}
                    aria-label={t("calendar.holidays.copyCalDAV")}
                    onClick={() => void handleCopyCalDAV(pack)}
                  >
                    <Copy className="h-4 w-4" />
                  </Button>
                  <Button asChild variant="ghost" size="icon" title={t("calendar.holidays.downloadICS")}>
                    <a href={api.holidayPackICSUrl(pack.code)} aria-label={t("calendar.holidays.downloadICS")}>
                      <Download className="h-4 w-4" />
                    </a>
                  </Button>
                  <Switch
                    checked={pack.subscribed}
                    disabled={busyCode === pack.code}
                    aria-label={pack.name}
                    onCheckedChange={(checked) => void handleToggle(pack, checked)}
                  />
                </div>
              </div>
            ))}
        </div>
      </DialogContent>
    </Dialog>
  )
}
