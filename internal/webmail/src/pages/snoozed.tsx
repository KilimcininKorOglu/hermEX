import { useState, useEffect, useCallback } from "react"
import { useNavigate } from "react-router-dom"
import { AlarmClock, RefreshCw, Undo2 } from "lucide-react"
import { toast } from "sonner"
import { cn } from "@/lib/utils"
import { useI18n } from "@/hooks/useI18n"
import { formatAbsolute } from "@/utils/date"
import { useMailEvents } from "@/utils/mailEvents"
import { slugLabel, useUserFolders } from "@/hooks/useFolderLabels"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { SnoozePopover } from "@/components/snooze-popover"
import api, { type SnoozedMailItem } from "@/utils/api"

export function SnoozedPage() {
  const { t } = useI18n()
  const navigate = useNavigate()
  const userFolders = useUserFolders()
  const [items, setItems] = useState<SnoozedMailItem[]>([])
  const [loading, setLoading] = useState(true)

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const res = await api.listSnoozed()
      setItems(res.snoozed ?? [])
    } catch {
      setItems([])
    } finally {
      if (!silent) setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  useMailEvents(() => {
    load(true).catch(() => undefined)
  })

  const handleUnsnooze = async (id: string) => {
    try {
      await api.unsnoozeMail(id)
      setItems((prev) => prev.filter((m) => m.id !== id))
      toast.success(t("snoozed.unsnoozed"))
    } catch {
      toast.error(t("snoozed.unsnoozeFailed"))
    }
  }

  const handleReschedule = async (id: string, untilIso: string) => {
    try {
      const res = await api.snoozeMail(id, untilIso)
      setItems((prev) => prev.map((m) => (m.id === id ? { ...m, snoozeUntil: res.snoozeUntil } : m)))
      toast.success(t("snoozed.rescheduled"))
    } catch {
      toast.error(t("snoozed.snoozeFailed"))
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <h2 className="text-lg font-semibold">{t("nav.snoozed")}</h2>
          {items.length > 0 && <Badge variant="secondary">{items.length}</Badge>}
        </div>
        <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => void load()} title={t("common.refresh")}>
          <RefreshCw className={cn("h-4 w-4", loading && "animate-spin")} />
        </Button>
      </div>

      <div className="rounded-lg border bg-card">
        {loading ? (
          <div className="divide-y">
            {[1, 2].map((i) => (
              <div key={i} className="flex items-center gap-4 p-4">
                <Skeleton className="h-4 w-4" />
                <div className="flex-1 space-y-2">
                  <Skeleton className="h-4 w-32" />
                  <Skeleton className="h-3 w-full" />
                </div>
              </div>
            ))}
          </div>
        ) : items.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-16 text-center">
            <div className="rounded-full bg-muted p-4">
              <AlarmClock className="h-8 w-8 text-muted-foreground" />
            </div>
            <h3 className="mt-4 text-lg font-semibold">{t("snoozed.empty")}</h3>
            <p className="text-sm text-muted-foreground">{t("snoozed.emptyHint")}</p>
          </div>
        ) : (
          <div className="divide-y">
            {items.map((m) => (
              <div
                key={m.id}
                onClick={() => navigate(`/email/${encodeURIComponent(m.id)}`)}
                className="group flex cursor-pointer items-center gap-3 p-4 transition-colors hover:bg-accent/50"
              >
                <AlarmClock className="h-4 w-4 text-amber-500 shrink-0" />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate font-medium">{m.fromName || m.from}</span>
                    <Badge variant="outline" className="text-[10px]">
                      {slugLabel(m.origFolder || "inbox", userFolders, t)}
                    </Badge>
                  </div>
                  <div className="truncate text-sm">
                    <span className="font-medium">{m.subject || t("common.noSubject")}</span>
                    {m.preview && <span className="text-muted-foreground"> - {m.preview}</span>}
                  </div>
                </div>
                {m.snoozeUntil && (
                  <Badge variant="secondary" className="whitespace-nowrap">
                    {t("snoozed.until", { when: formatAbsolute(m.snoozeUntil) })}
                  </Badge>
                )}
                <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                  <SnoozePopover
                    onSnooze={(iso) => handleReschedule(m.id, iso)}
                    trigger={
                      <Button variant="ghost" size="sm" title={t("snoozed.reschedule")}>
                        <AlarmClock className="h-4 w-4" />
                      </Button>
                    }
                  />
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void handleUnsnooze(m.id)}
                    title={t("snoozed.unsnooze")}
                  >
                    <Undo2 className="h-4 w-4 mr-1" />
                    {t("snoozed.unsnooze")}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
