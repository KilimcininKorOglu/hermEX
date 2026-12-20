import { useEffect, useState } from "react"
import { AlertTriangle, Globe } from "lucide-react"
import { useI18n } from "@/hooks/useI18n"
import api, { type TimezonePreviewResponse } from "@/utils/api"
import { zonedInputToISOInZone } from "@/utils/date"

interface TimezoneDSTPreviewProps {
  start: string
  end: string
  allDay: boolean
  recurrence: string
  timezone: string
  exDates: string[]
  participants: string[]
}

export function TimezoneDSTPreview({
  start,
  end,
  allDay,
  recurrence,
  timezone,
  exDates,
  participants,
}: TimezoneDSTPreviewProps) {
  const { t } = useI18n()
  const [preview, setPreview] = useState<TimezonePreviewResponse | null>(null)
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (allDay || !start || !recurrence || participants.length === 0) {
      setPreview(null)
      return
    }
    const isoStart = zonedInputToISOInZone(start, timezone)
    const isoEnd = end ? zonedInputToISOInZone(end, timezone) : undefined
    if (!isoStart) return
    let active = true
    setLoading(true)
    api.previewTimezoneDST({
      start: isoStart,
      end: isoEnd || undefined,
      allDay,
      recurrence: `FREQ=${recurrence}`,
      timezone,
      exDates: exDates.length > 0 ? exDates : undefined,
      participants,
      horizonDays: 180,
    })
      .then((res) => {
        if (active) setPreview(res)
      })
      .catch(() => {
        if (active) setPreview(null)
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [allDay, start, end, recurrence, timezone, exDates, participants])

  if (allDay || !recurrence || participants.length === 0) return null
  if (loading && !preview) {
    return <p className="text-xs text-muted-foreground">{t("calendar.dstPreviewLoading")}</p>
  }
  if (!preview || preview.occurrences.length === 0) return null

  const shifted = preview.occurrences.filter((o) => o.hasDstShift)
  if (shifted.length === 0) {
    return (
      <div className="flex items-center gap-2 rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">
        <Globe className="h-3.5 w-3.5 shrink-0" />
        <span>{t("calendar.dstPreviewStable", { count: String(preview.occurrences.length) })}</span>
      </div>
    )
  }

  return (
    <div className="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
      <div className="flex items-center gap-1.5 font-medium text-amber-900 dark:text-amber-200">
        <AlertTriangle className="h-4 w-4 shrink-0" />
        <span>{t("calendar.dstPreviewShiftTitle", { count: String(shifted.length) })}</span>
      </div>
      <div className="max-h-36 space-y-1 overflow-y-auto">
        {shifted.slice(0, 6).map((occ) => (
          <div key={occ.startUtc} className="rounded bg-background/80 px-2 py-1">
            <span className="font-mono text-[11px]">{occ.startUtc.slice(0, 10)}</span>
            <span className="ml-2 text-muted-foreground">
              {occ.participants
                .filter((p) => p.shiftMinutes && p.shiftMinutes !== 0)
                .map((p) => `${p.timezone} ${p.localStart.slice(11, 16)} (${p.shiftMinutes && p.shiftMinutes > 0 ? "+" : ""}${p.shiftMinutes ?? 0}m)`)
                .join(", ")}
            </span>
          </div>
        ))}
      </div>
    </div>
  )
}
