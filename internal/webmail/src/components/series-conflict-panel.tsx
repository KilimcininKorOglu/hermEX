import { useEffect, useState } from "react"
import { AlertCircle, CheckCircle2, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { useI18n } from "@/hooks/useI18n"
import api, { type SeriesTargetConflict } from "@/utils/api"
import { zonedInputToISOInZone } from "@/utils/date"

interface SeriesConflictPanelProps {
  start: string
  end: string
  allDay: boolean
  recurrence: string
  timezone: string
  exDates: string[]
  targets: string[]
  excludeUid?: string
  onExcludeDates: (dates: string[]) => void
}

function seriesConflictEndISO(end: string, allDay: boolean, timezone: string): string | undefined {
  if (!end) return undefined
  return (allDay ? end.slice(0, 10) : zonedInputToISOInZone(end, timezone)) || undefined
}

function summarizeSeriesConflicts(results: SeriesTargetConflict[]) {
  const withConflicts = results.filter((r) => r.status === "ok" && r.conflictCount > 0)
  const denied = results.filter((r) => r.status === "denied")
  const allConflicts = Array.from(new Set(withConflicts.flatMap((r) => r.conflicts.map((c) => c.start))))
  return { withConflicts, denied, allConflicts }
}

function SeriesNoConflictNotice({ show }: { show: boolean }) {
  const { t } = useI18n()
  if (!show) return null
  return (
    <div className="flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-900 dark:text-emerald-200">
      <CheckCircle2 className="h-4 w-4 shrink-0" />
      <span>{t("calendar.seriesConflictNone")}</span>
    </div>
  )
}

function SeriesExcludedDatesList({
  exDates,
  onExcludeDates,
}: {
  exDates: string[]
  onExcludeDates: (dates: string[]) => void
}) {
  const { t } = useI18n()
  if (exDates.length === 0) return null
  return (
    <div className="flex flex-wrap gap-1.5">
      {exDates.map((d) => (
        <span key={d} className="inline-flex items-center gap-1 rounded bg-secondary px-2 py-0.5 text-[11px]">
          {t("calendar.excludedDateLabel")}: {d.slice(0, 10)}
          <button
            type="button"
            aria-label={`${t("common.remove")} ${d}`}
            onClick={() => onExcludeDates(exDates.filter((x) => x !== d))}
          >
            <X className="h-3 w-3" />
          </button>
        </span>
      ))}
    </div>
  )
}

export function SeriesConflictPanel({
  start,
  end,
  allDay,
  recurrence,
  timezone,
  exDates,
  targets,
  excludeUid,
  onExcludeDates,
}: SeriesConflictPanelProps) {
  const { t } = useI18n()
  const [results, setResults] = useState<SeriesTargetConflict[]>([])
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (!start || !recurrence || targets.length === 0) {
      setResults([])
      return
    }
    const isoStart = allDay ? start.slice(0, 10) : zonedInputToISOInZone(start, timezone)
    if (!isoStart) return
    let active = true
    setLoading(true)
    api.checkSeriesConflicts({
      start: isoStart,
      end: seriesConflictEndISO(end, allDay, timezone),
      allDay,
      recurrence: `FREQ=${recurrence}`,
      timezone,
      exDates: exDates.length > 0 ? exDates : undefined,
      targets,
      horizonDays: 180,
      excludeUid,
    })
      .then((res) => { if (active) setResults(res.results ?? []) })
      .catch(() => { if (active) setResults([]) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [start, end, allDay, recurrence, timezone, exDates, targets, excludeUid])

  if (!recurrence || targets.length === 0) return null
  if (loading && results.length === 0) {
    return <p className="text-xs text-muted-foreground">{t("calendar.seriesConflictChecking")}</p>
  }

  const { withConflicts, denied, allConflicts } = summarizeSeriesConflicts(results)
  const noConflicts = results.length > 0 && withConflicts.length === 0 && denied.length === 0

  return (
    <div className="space-y-2">
      <SeriesNoConflictNotice show={noConflicts} />
      {withConflicts.map((res) => (
        <div key={res.target} className="space-y-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 font-medium text-destructive">
              <AlertCircle className="h-4 w-4 shrink-0" />
              {t("calendar.seriesConflictSummary", {
                target: res.target,
                conflicts: String(res.conflictCount),
                total: String(res.totalChecked),
              })}
            </span>
          </div>
          <ul className="space-y-1 pl-5 list-disc text-muted-foreground">
            {res.conflicts.slice(0, 8).map((c) => (
              <li key={c.start} className="font-mono text-[11px]">
                {c.start.slice(0, 16).replace("T", " ")} UTC
              </li>
            ))}
          </ul>
        </div>
      ))}
      {allConflicts.length > 0 && (
        <Button type="button" variant="outline" size="sm" onClick={() => onExcludeDates(allConflicts)}>
          {t("calendar.excludeConflictingDates", { count: String(allConflicts.length) })}
        </Button>
      )}
      <SeriesExcludedDatesList exDates={exDates} onExcludeDates={onExcludeDates} />
      {denied.length > 0 && (
        <p className="text-[11px] text-muted-foreground">
          {t("calendar.seriesConflictDenied", { targets: denied.map((d) => d.target).join(", ") })}
        </p>
      )}
    </div>
  )
}
