import { useCallback, useEffect, useMemo, useState } from "react"
import { CalendarClock, CheckCircle2, Sparkles, Users } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { TimeSuggestion, UserFreeBusy, WorkingHoursInfo } from "@/utils/api"

interface SchedulingAssistantProps {
  attendees: string[]
  date: string
  durationMinutes?: number
  selectedStartTime?: string
  selectedEndTime?: string
  onDateChange?: (date: string) => void
  onSelectSlot?: (startISO: string, endISO: string) => void
  onAttendeesChange?: (emails: string[]) => void
}

const SLOTS_PER_DAY = 48

function buildDayWindow(dateStr: string): { start: Date; end: Date } {
  const safe = /^\d{4}-\d{2}-\d{2}$/.test(dateStr) ? dateStr : new Date().toISOString().slice(0, 10)
  const start = new Date(`${safe}T00:00:00Z`)
  const end = new Date(start.getTime() + 24 * 60 * 60 * 1000)
  return { start, end }
}

function intervalOverlapsSlot(startRaw: string, endRaw: string, slotStartMs: number, slotEndMs: number): boolean {
  const bs = Date.parse(startRaw)
  const be = Date.parse(endRaw)
  return Number.isFinite(bs) && Number.isFinite(be) && bs < slotEndMs && be > slotStartMs
}

function stateFromRank(rank: number): "free" | "tentative" | "busy" | "oof" {
  switch (rank) {
    case 3:
      return "oof"
    case 2:
      return "busy"
    case 1:
      return "tentative"
    default:
      return "free"
  }
}

function slotStateFor(
  row: UserFreeBusy,
  slotStartMs: number,
  slotEndMs: number,
): "free" | "tentative" | "busy" | "oof" | "nodata" {
  if (row.status && row.status !== "ok") return "nodata"
  let best = 0
  for (const b of row.busy) {
    if (!intervalOverlapsSlot(b.start, b.end, slotStartMs, slotEndMs)) continue
    const rank = statusRank(b.busyType, b.status)
    if (rank > best) best = rank
  }
  return stateFromRank(best)
}

function statusRank(busyType?: string, num?: number): number {
  if (busyType === "oof" || num === 3) return 3
  if (busyType === "busy" || num === 2) return 2
  if (busyType === "tentative" || num === 1) return 1
  return 0
}

const WEEKDAY_INDEX: Record<string, number> = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 }

function partValue(parts: Intl.DateTimeFormatPart[], type: Intl.DateTimeFormatPartTypes, fallback: string): string {
  return parts.find((p) => p.type === type)?.value ?? fallback
}

function isOutsideWorkingHours(wh: WorkingHoursInfo | undefined, slotStartMs: number): boolean {
  if (!wh) return false
  try {
    const fmt = new Intl.DateTimeFormat("en-US", {
      timeZone: wh.timezone || "UTC",
      weekday: "short",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    })
    const parts = fmt.formatToParts(new Date(slotStartMs))
    const wd = WEEKDAY_INDEX[partValue(parts, "weekday", "Mon")] ?? 1
    if (!wh.workDays.includes(wd)) return true
    const mins = (Number(partValue(parts, "hour", "0")) % 24) * 60 + Number(partValue(parts, "minute", "0"))
    return mins < wh.startMinute || mins >= wh.endMinute
  } catch {
    return false
  }
}

function formatBusyLabel(subject?: string, location?: string): string | undefined {
  if (subject && location) return `${subject} (${location})`
  return subject || location || undefined
}

function slotDetailFor(row: UserFreeBusy, slotStartMs: number, slotEndMs: number): string | undefined {
  for (const b of row.busy) {
    if (!intervalOverlapsSlot(b.start, b.end, slotStartMs, slotEndMs)) continue
    const label = formatBusyLabel(b.subject, b.location)
    if (label) return label
  }
  return undefined
}

function cellClass(state: "free" | "tentative" | "busy" | "oof" | "nodata", offWork: boolean, selected: boolean): string {
  const base = "h-7 w-4 shrink-0 border-r border-border/30 transition-colors"
  const ring = selected ? " ring-2 ring-primary ring-inset z-10" : ""
  if (state === "busy") return `${base} bg-destructive/75${ring}`
  if (state === "oof") return `${base} bg-purple-600/75${ring}`
  if (state === "tentative") return `${base} bg-amber-400/70${ring}`
  if (state === "nodata") return `${base} bg-muted-foreground/30${ring}`
  return `${base} ${offWork ? "bg-muted/70" : "bg-emerald-500/20 hover:bg-emerald-500/40"}${ring}`
}

export function SchedulingAssistant({
  attendees,
  date,
  durationMinutes = 30,
  selectedStartTime,
  selectedEndTime,
  onDateChange,
  onSelectSlot,
}: SchedulingAssistantProps) {
  const { t } = useI18n()
  const [localDate, setLocalDate] = useState(date)
  const [duration, setDuration] = useState(durationMinutes)
  const [rows, setRows] = useState<UserFreeBusy[]>([])
  const [suggestions, setSuggestions] = useState<TimeSuggestion[]>([])
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState("")

  useEffect(() => {
    setLocalDate(date)
  }, [date])

  const uniqueUsers = useMemo(
    () => Array.from(new Set(attendees.map((a) => a.trim()).filter(Boolean))),
    [attendees],
  )

  const refresh = useCallback(async () => {
    if (uniqueUsers.length === 0) {
      setRows([])
      setSuggestions([])
      return
    }
    const { start, end } = buildDayWindow(localDate)
    setLoading(true)
    setErrorMsg("")
    try {
      const [fbRes, ftRes] = await Promise.all([
        api.getFreeBusy(uniqueUsers, start.toISOString(), end.toISOString()),
        api.findMeetingTime({
          users: uniqueUsers,
          start: start.toISOString(),
          end: end.toISOString(),
          duration,
          step: 30,
          limit: 6,
        }),
      ])
      setRows(fbRes.freeBusy ?? [])
      setSuggestions(ftRes.suggestions ?? [])
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : t("common.error"))
    } finally {
      setLoading(false)
    }
  }, [uniqueUsers, localDate, duration, t])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const { start } = useMemo(() => buildDayWindow(localDate), [localDate])
  const selectedStartMs = selectedStartTime ? Date.parse(`${localDate}T${selectedStartTime}:00Z`) : NaN
  const selectedEndMs = selectedEndTime ? Date.parse(`${localDate}T${selectedEndTime}:00Z`) : NaN

  const handleSlotClick = (slotIdx: number) => {
    if (!onSelectSlot) return
    const s = new Date(start.getTime() + slotIdx * 30 * 60 * 1000)
    const e = new Date(s.getTime() + duration * 60 * 1000)
    onSelectSlot(s.toISOString(), e.toISOString())
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1">
          <Label htmlFor="sa-date">{t("common.date")}</Label>
          <Input
            id="sa-date"
            type="date"
            value={localDate}
            onChange={(e) => {
              setLocalDate(e.target.value)
              onDateChange?.(e.target.value)
            }}
            className="w-40"
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="sa-duration">{t("calendar.scheduling.durationMin")}</Label>
          <select
            id="sa-duration"
            value={duration}
            onChange={(e) => setDuration(Number(e.target.value))}
            className="h-9 rounded-md border bg-background px-2 text-sm"
          >
            <option value={15}>15m</option>
            <option value={30}>30m</option>
            <option value={60}>60m</option>
            <option value={90}>90m</option>
            <option value={120}>120m</option>
          </select>
        </div>
        <Button type="button" variant="outline" size="sm" onClick={() => void refresh()} disabled={loading}>
          <CalendarClock className="mr-1.5 h-4 w-4" />
          {loading ? t("calendar.checking") : t("calendar.check")}
        </Button>
      </div>

      {errorMsg && <p className="text-sm text-destructive">{errorMsg}</p>}

      {uniqueUsers.length === 0 ? (
        <div className="rounded-lg border border-dashed p-6 text-center text-sm text-muted-foreground">
          <Users className="mx-auto mb-2 h-6 w-6 opacity-50" />
          {t("calendar.scheduling.addAttendeesHint")}
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1"><span className="h-3 w-3 rounded bg-emerald-500/30 border" /> {t("calendar.busyFree")}</span>
            <span className="inline-flex items-center gap-1"><span className="h-3 w-3 rounded bg-amber-400/70" /> {t("calendar.busyTentative")}</span>
            <span className="inline-flex items-center gap-1"><span className="h-3 w-3 rounded bg-destructive/75" /> {t("calendar.busyBusy")}</span>
            <span className="inline-flex items-center gap-1"><span className="h-3 w-3 rounded bg-purple-600/75" /> {t("calendar.busyOof")}</span>
            <span className="inline-flex items-center gap-1"><span className="h-3 w-3 rounded bg-muted/70 border" /> {t("calendar.scheduling.outsideWorkHours")}</span>
            <span className="inline-flex items-center gap-1"><span className="h-3 w-3 rounded bg-muted-foreground/30" /> {t("calendar.scheduling.noData")}</span>
          </div>

          <div className="overflow-x-auto rounded-lg border bg-card">
            <div className="min-w-max">
              <div className="flex border-b bg-muted/40 text-[10px] font-medium text-muted-foreground">
                <div className="w-44 shrink-0 px-2 py-1.5 border-r">{t("calendar.people")}</div>
                {Array.from({ length: 24 }, (_, h) => (
                  <div key={h} className="w-8 shrink-0 border-r text-center py-1.5">
                    {String(h).padStart(2, "0")}
                  </div>
                ))}
              </div>
              {rows.map((row) => (
                <div key={row.user} className="flex items-center border-b last:border-b-0">
                  <div className="w-44 shrink-0 px-2 py-1 text-xs truncate border-r" title={row.user}>
                    <div className="flex items-center gap-1 min-w-0">
                      <span className="font-medium truncate">{row.user}</span>
                      {row.federated && (
                        <span className="shrink-0 rounded bg-primary/10 px-1 py-0.5 text-[9px] font-medium text-primary">
                          {t("calendar.scheduling.federated")}
                        </span>
                      )}
                    </div>
                    {row.workingHours && (
                      <div className="text-[10px] text-muted-foreground truncate">
                        {row.workingHours.timezone}
                      </div>
                    )}
                  </div>
                  <div className="flex">
                    {Array.from({ length: SLOTS_PER_DAY }, (_, slotIdx) => {
                      const slotStart = start.getTime() + slotIdx * 30 * 60 * 1000
                      const slotEnd = slotStart + 30 * 60 * 1000
                      const st = slotStateFor(row, slotStart, slotEnd)
                      const detail = slotDetailFor(row, slotStart, slotEnd)
                      const offWork = isOutsideWorkingHours(row.workingHours, slotStart)
                      const isSel =
                        Number.isFinite(selectedStartMs) &&
                        Number.isFinite(selectedEndMs) &&
                        slotStart >= selectedStartMs &&
                        slotStart < selectedEndMs
                      return (
                        <button
                          key={slotIdx}
                          type="button"
                          title={detail}
                          aria-label={`${row.user} ${String(Math.floor(slotIdx / 2)).padStart(2, "0")}:${slotIdx % 2 === 0 ? "00" : "30"} ${st}`}
                          onClick={() => handleSlotClick(slotIdx)}
                          className={cellClass(st, offWork, isSel)}
                        />
                      )
                    })}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {suggestions.length > 0 && (
            <div className="space-y-2">
              <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                <Sparkles className="h-3.5 w-3.5 text-primary" />
                {t("calendar.scheduling.suggestedTimes")}
              </div>
              <div className="flex flex-wrap gap-2">
                {suggestions.map((sg) => (
                  <Button
                    key={sg.start}
                    type="button"
                    variant={sg.allFree && sg.withinWorkHours ? "secondary" : "outline"}
                    size="sm"
                    className="h-auto py-1 px-2.5 text-xs"
                    onClick={() => onSelectSlot?.(sg.start, sg.end)}
                  >
                    <CheckCircle2 className="mr-1.5 h-3.5 w-3.5 text-emerald-600" />
                    <span>
                      {sg.start.slice(11, 16)}–{sg.end.slice(11, 16)} UTC
                    </span>
                    <span className="ml-1.5 opacity-70">
                      ({sg.availableCount}/{sg.totalCount})
                    </span>
                  </Button>
                ))}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  )
}
