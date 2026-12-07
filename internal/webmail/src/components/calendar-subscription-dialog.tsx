import { useCallback, useEffect, useState } from "react"
import { Plus, RefreshCw, Rss, Trash2 } from "lucide-react"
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
import { Switch } from "@/components/ui/switch"
import { useI18n } from "@/hooks/useI18n"
import api, { CalendarSubscription } from "@/utils/api"

interface CalendarSubscriptionDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onChanged: () => void | Promise<void>
}

export function CalendarSubscriptionDialog({
  open,
  onOpenChange,
  onChanged,
}: CalendarSubscriptionDialogProps) {
  const { t } = useI18n()
  const [subs, setSubs] = useState<CalendarSubscription[]>([])
  const [enabledPolicy, setEnabledPolicy] = useState(true)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [name, setName] = useState("")
  const [url, setUrl] = useState("")
  const [color, setColor] = useState("#0ea5e9")

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await api.listCalendarSubscriptions()
      setSubs(res.subscriptions ?? [])
      setEnabledPolicy(res.enabled !== false)
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common.error"))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    if (open) void load()
  }, [open, load])

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!name.trim() || !url.trim()) return
    setBusy(true)
    try {
      await api.createCalendarSubscription({ name: name.trim(), url: url.trim(), color })
      setName("")
      setUrl("")
      toast.success(t("calendar.subscriptions.added"))
      await load()
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("calendar.subscriptions.failed"))
    } finally {
      setBusy(false)
    }
  }

  const handleToggle = async (sub: CalendarSubscription, enabled: boolean) => {
    setBusy(true)
    try {
      await api.updateCalendarSubscription(sub.id, { enabled })
      await load()
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common.error"))
    } finally {
      setBusy(false)
    }
  }

  const handleSync = async (id: number) => {
    setBusy(true)
    try {
      await api.syncCalendarSubscription(id)
      toast.success(t("calendar.subscriptions.synced"))
      await load()
      await onChanged()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common.error"))
    } finally {
      setBusy(false)
    }
  }

  const handleDelete = async (id: number) => {
    setBusy(true)
    try {
      await api.deleteCalendarSubscription(id)
      toast.success(t("calendar.subscriptions.deleted"))
      await load()
      await onChanged()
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
            <Rss className="h-4 w-4" />
            {t("calendar.subscriptions.title")}
          </DialogTitle>
          <DialogDescription>{t("calendar.subscriptions.description")}</DialogDescription>
        </DialogHeader>

        {!enabledPolicy ? (
          <p className="rounded-md border p-3 text-sm text-muted-foreground">
            {t("calendar.subscriptions.disabledByAdmin")}
          </p>
        ) : (
          <form onSubmit={handleAdd} className="space-y-3 rounded-lg border p-3 bg-muted/20">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
              <div className="space-y-1">
                <Label htmlFor="sub-name">{t("calendar.calendarName")}</Label>
                <Input
                  id="sub-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("calendar.subscriptions.namePlaceholder")}
                  required
                />
              </div>
              <div className="sm:col-span-2 space-y-1">
                <Label htmlFor="sub-url">{t("calendar.subscriptions.urlLabel")}</Label>
                <Input
                  id="sub-url"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="webcal://example.com/holidays.ics"
                  required
                />
              </div>
            </div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Label htmlFor="sub-color">{t("calendar.color")}</Label>
                <input
                  id="sub-color"
                  type="color"
                  value={color}
                  onChange={(e) => setColor(e.target.value)}
                  className="h-8 w-10 rounded border p-0.5 cursor-pointer"
                />
              </div>
              <Button type="submit" size="sm" disabled={busy}>
                <Plus className="mr-1.5 h-4 w-4" />
                {t("calendar.subscriptions.subscribe")}
              </Button>
            </div>
          </form>
        )}

        <div className="space-y-2">
          {loading ? (
            <p className="text-sm text-muted-foreground">{t("common.loading")}</p>
          ) : subs.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("calendar.subscriptions.empty")}</p>
          ) : (
            subs.map((sub) => (
              <div key={sub.id} className="flex items-center justify-between gap-2 rounded-md border p-2.5 text-sm">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="h-2.5 w-2.5 rounded-full shrink-0" style={{ backgroundColor: sub.color }} />
                    <span className="font-medium truncate">{sub.name}</span>
                    <span className="rounded bg-muted px-1.5 py-0.5 text-[11px]">{sub.lastStatus}</span>
                    <span className="text-xs text-muted-foreground">({sub.eventCount})</span>
                  </div>
                  <p className="text-xs text-muted-foreground truncate">{sub.url}</p>
                  {sub.lastError && <p className="text-xs text-destructive truncate">{sub.lastError}</p>}
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <Switch
                    checked={sub.enabled}
                    onCheckedChange={(v) => void handleToggle(sub, v)}
                    disabled={busy}
                  />
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon"
                    title={t("calendar.subscriptions.syncNow")}
                    onClick={() => void handleSync(sub.id)}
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
                    onClick={() => void handleDelete(sub.id)}
                    disabled={busy}
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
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
