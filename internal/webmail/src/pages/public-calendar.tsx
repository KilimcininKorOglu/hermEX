import { useEffect, useState } from "react"
import { useParams } from "react-router-dom"
import { CalendarDays, Download, Lock, MapPin } from "lucide-react"
import { Button } from "@/components/ui/button"
import { useI18n } from "@/hooks/useI18n"
import api, { PublicCalendarResponse } from "@/utils/api"

export function PublicCalendarPage() {
  const { token } = useParams<{ token: string }>()
  const { t } = useI18n()
  const [data, setData] = useState<PublicCalendarResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [errorMsg, setErrorMsg] = useState("")
  const [tz, setTz] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC")

  useEffect(() => {
    if (!token) {
      setErrorMsg(t("calendar.publicView.notFound"))
      setLoading(false)
      return
    }
    let active = true
    setLoading(true)
    setErrorMsg("")
    api
      .getPublicCalendar(token)
      .then((res) => {
        if (!active) return
        setData(res)
        if (res.timezone) setTz(res.timezone)
      })
      .catch(() => {
        if (!active) return
        setErrorMsg(t("calendar.publicView.notFound"))
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [token, t])

  const formatTime = (iso: string, allDay: boolean) => {
    try {
      const d = new Date(iso)
      if (allDay) {
        return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: tz }).format(d)
      }
      return new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "short",
        timeZone: tz,
      }).format(d)
    } catch {
      return iso
    }
  }

  return (
    <div className="min-h-screen bg-background text-foreground p-6">
      <div className="mx-auto max-w-3xl space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b pb-4">
          <div className="flex items-center gap-2.5">
            <CalendarDays className="h-6 w-6 text-primary" />
            <div>
              <h1 className="text-xl font-semibold">
                {data ? (data.label || data.calendarName) : t("nav.calendar")}
              </h1>
              {data && (
                <p className="text-xs text-muted-foreground">
                  {data.calendarName} · {data.detailLevel} · {tz}
                </p>
              )}
            </div>
          </div>
          {data && (
            <Button asChild variant="outline" size="sm">
              <a href={data.icsUrl} download>
                <Download className="mr-1.5 h-4 w-4" />
                {t("calendar.publicView.downloadICS")}
              </a>
            </Button>
          )}
        </header>

        {loading && <p className="text-sm text-muted-foreground">{t("common.loading")}</p>}
        {!loading && errorMsg && (
          <div className="rounded-lg border p-6 text-center text-sm text-muted-foreground">
            {errorMsg}
          </div>
        )}
        {!loading && data && data.events.length === 0 && (
          <div className="rounded-lg border p-6 text-center text-sm text-muted-foreground">
            {t("calendar.noEvents")}
          </div>
        )}
        {!loading && data && data.events.length > 0 && (
          <div className="space-y-2.5">
            {data.events.map((ev, idx) => (
              <div key={`${ev.uid ?? "ev"}-${idx}`} className="rounded-lg border bg-card p-3.5 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-medium flex items-center gap-1.5">
                    {ev.isPrivate && <Lock className="h-3.5 w-3.5 text-muted-foreground" />}
                    <span>
                      {ev.isPrivate
                        ? t("calendar.sensitivityPrivate")
                        : (ev.subject || t("calendar.busyBusy"))}
                    </span>
                  </div>
                  <span className="rounded bg-muted px-2 py-0.5 text-xs uppercase text-muted-foreground">
                    {ev.busyStatus}
                  </span>
                </div>
                <div className="text-xs text-muted-foreground">
                  {formatTime(ev.start, ev.allDay)} - {formatTime(ev.end, ev.allDay)}
                </div>
                {!ev.isPrivate && ev.location && (
                  <div className="flex items-center gap-1 text-xs text-muted-foreground">
                    <MapPin className="h-3.5 w-3.5" />
                    <span>{ev.location}</span>
                  </div>
                )}
                {!ev.isPrivate && ev.description && (
                  <p className="pt-1 text-xs whitespace-pre-wrap text-muted-foreground">{ev.description}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  )
}
