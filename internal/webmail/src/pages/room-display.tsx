import { useCallback, useEffect, useState } from "react"
import { useParams, useSearchParams } from "react-router-dom"
import { CheckCircle2, Clock, Coffee, DoorOpen, Lock, LogOut, Plus, Users } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { type CateringCatalogItem, type RoomDisplayMeeting, type RoomDisplayState } from "@/utils/api"

const POLL_INTERVAL_MS = 15_000

function formatTime(iso: string, tz: string): string {
  try {
    return new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", timeZone: tz || "UTC" }).format(new Date(iso))
  } catch {
    return iso
  }
}

function formatCountdown(deadlineIso: string, nowMs: number): string {
  const diffSec = Math.max(0, Math.floor((new Date(deadlineIso).getTime() - nowMs) / 1000))
  const mm = String(Math.floor(diffSec / 60)).padStart(2, "0")
  const ss = String(diffSec % 60).padStart(2, "0")
  return `${mm}:${ss}`
}

function statusTheme(status: RoomDisplayState["status"]): string {
  if (status === "busy") return "from-rose-950 via-rose-900 to-slate-950 border-rose-500/40"
  if (status === "checkin_open") return "from-amber-950 via-amber-900 to-slate-950 border-amber-400/50"
  return "from-emerald-950 via-emerald-900 to-slate-950 border-emerald-400/40"
}

function statusBadgeVariant(status: RoomDisplayState["status"]): "default" | "secondary" | "destructive" {
  if (status === "busy") return "destructive"
  if (status === "checkin_open") return "default"
  return "secondary"
}

function meetingTitle(meeting: RoomDisplayMeeting, privateLabel: string): string {
  return meeting.isPrivate || !meeting.subject ? privateLabel : meeting.subject
}

export function RoomDisplayPage() {
  const { slug } = useParams<{ slug: string }>()
  const [searchParams] = useSearchParams()
  const { t } = useI18n()
  const [display, setDisplay] = useState<RoomDisplayState | null>(null)
  const [catalog, setCatalog] = useState<CateringCatalogItem[]>([])
  const [loading, setLoading] = useState(true)
  const [errorMsg, setErrorMsg] = useState("")
  const [feedback, setFeedback] = useState("")
  const [nowMs, setNowMs] = useState(() => Date.now())
  const [pin, setPin] = useState("")
  const [subject, setSubject] = useState("")
  const [organizerName, setOrganizerName] = useState("")
  const [showServiceForm, setShowServiceForm] = useState(false)
  const [serviceItemId, setServiceItemId] = useState("")
  const [serviceEquip, setServiceEquip] = useState("")
  const [serviceQty, setServiceQty] = useState("1")
  const [serviceNotes, setServiceNotes] = useState("")
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    if (!slug) return
    try {
      const res = await api.getRoomKioskDisplay(slug)
      setDisplay(res.display)
      setCatalog(res.cateringItems ?? [])
      setErrorMsg("")
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : t("roomKiosk.loadFailed"))
    } finally {
      setLoading(false)
    }
  }, [slug, t])

  useEffect(() => {
    if (!slug) {
      setErrorMsg(t("roomKiosk.notFound"))
      setLoading(false)
      return
    }
    const token = searchParams.get("token")
    const bootstrap = async () => {
      if (token) {
        try {
          await api.createRoomKioskSession(slug, token)
          window.history.replaceState({}, "", `/rooms/${encodeURIComponent(slug)}/display`)
        } catch (err) {
          setErrorMsg(err instanceof Error ? err.message : t("roomKiosk.pairingFailed"))
          setLoading(false)
          return
        }
      }
      await refresh()
    }
    void bootstrap()
  }, [slug, searchParams, refresh, t])

  useEffect(() => {
    const poll = window.setInterval(() => void refresh(), POLL_INTERVAL_MS)
    const tick = window.setInterval(() => setNowMs(Date.now()), 1000)
    return () => {
      window.clearInterval(poll)
      window.clearInterval(tick)
    }
  }, [refresh])

  const runAction = async (fn: () => Promise<void>, okText: string) => {
    setBusy(true)
    setFeedback("")
    setErrorMsg("")
    try {
      await fn()
      setFeedback(okText)
      setPin("")
      await refresh()
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : t("roomKiosk.actionFailed"))
    } finally {
      setBusy(false)
    }
  }

  const handleBookNow = (durationMinutes: number) => {
    if (!slug) return
    void runAction(async () => {
      await api.bookRoomNow(slug, {
        pin: pin || undefined,
        durationMinutes,
        subject: subject.trim() || undefined,
        organizerName: organizerName.trim() || undefined,
      })
      setSubject("")
      setOrganizerName("")
    }, t("roomKiosk.bookedSuccess", { n: String(durationMinutes) }))
  }

  const targetMeeting = display?.current ?? display?.next
  const handleCheckIn = () => {
    if (!slug || !targetMeeting) return
    void runAction(async () => {
      await api.checkInRoomKiosk(slug, {
        pin: pin || undefined,
        icalUid: targetMeeting.icalUid,
        occurrenceStart: targetMeeting.start,
        occurrenceEnd: targetMeeting.end,
      })
    }, t("roomKiosk.checkedInSuccess"))
  }

  const handleEndEarly = () => {
    if (!slug || !display?.current) return
    void runAction(async () => {
      await api.endRoomMeetingEarly(slug, {
        pin: pin || undefined,
        icalUid: display.current!.icalUid,
        occurrenceStart: display.current!.start,
      })
    }, t("roomKiosk.endedEarlySuccess"))
  }

  const handleServiceSubmit = () => {
    if (!slug) return
    const qty = Math.max(1, Number.parseInt(serviceQty, 10) || 1)
    const isEquip = serviceEquip !== ""
    void runAction(async () => {
      await api.createPublicRoomServiceRequest(slug, {
        pin: pin || undefined,
        icalUid: targetMeeting?.icalUid,
        occurrenceStart: targetMeeting?.start,
        occurrenceEnd: targetMeeting?.end,
        requestType: isEquip ? "equipment" : "catering",
        cateringItemId: isEquip ? undefined : Number.parseInt(serviceItemId, 10) || 0,
        equipmentEmail: isEquip ? serviceEquip : undefined,
        itemName: isEquip ? serviceEquip : undefined,
        quantity: qty,
        notes: serviceNotes.trim() || undefined,
      })
      setServiceNotes("")
      setShowServiceForm(false)
    }, t("roomKiosk.serviceRequested"))
  }

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-white">
        <p className="text-lg">{t("common.loading")}</p>
      </div>
    )
  }

  if (!display) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-slate-950 p-6 text-white">
        <DoorOpen className="h-12 w-12 text-rose-400" />
        <h1 className="text-2xl font-semibold">{t("roomKiosk.unavailableTitle")}</h1>
        <p className="text-sm text-slate-300">{errorMsg || t("roomKiosk.notFound")}</p>
      </div>
    )
  }

  const tz = display.timezone || "UTC"
  const clockText = formatTime(new Date(nowMs).toISOString(), tz)
  const privLabel = t("roomKiosk.privateMeeting")

  return (
    <div className={`min-h-screen bg-gradient-to-br p-6 text-white md:p-10 ${statusTheme(display.status)}`}>
      <div className="mx-auto flex max-w-6xl flex-col gap-6">
        <header className="flex flex-wrap items-start justify-between gap-4 border-b border-white/15 pb-5">
          <div>
            <div className="flex items-center gap-3">
              <DoorOpen className="h-8 w-8" />
              <h1 className="text-3xl font-bold md:text-5xl">{display.roomName}</h1>
            </div>
            <p className="mt-2 flex flex-wrap items-center gap-3 text-sm text-white/80">
              {display.capacity > 0 && (
                <span className="inline-flex items-center gap-1">
                  <Users className="h-4 w-4" />
                  {display.capacity}
                </span>
              )}
              {(display.building || display.floor || display.locationLabel) && (
                <span>{[display.building, display.floor, display.locationLabel].filter(Boolean).join(" / ")}</span>
              )}
              {display.amenities.length > 0 && <span>{display.amenities.join(" · ")}</span>}
            </p>
          </div>
          <div className="text-right">
            <div className="font-mono text-4xl font-semibold md:text-6xl">{clockText}</div>
            <Badge className="mt-2" variant={statusBadgeVariant(display.status)}>
              {t(`roomKiosk.status_${display.status}`)}
            </Badge>
          </div>
        </header>

        {errorMsg && <div className="rounded-lg border border-rose-400/50 bg-rose-950/60 p-3 text-sm">{errorMsg}</div>}
        {feedback && <div className="rounded-lg border border-emerald-400/50 bg-emerald-950/60 p-3 text-sm">{feedback}</div>}

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
          <section className="rounded-2xl border border-white/15 bg-black/25 p-6 lg:col-span-2">
            {display.current ? (
              <div className="space-y-4">
                <p className="text-xs uppercase tracking-wider text-white/70">{t("roomKiosk.currentMeeting")}</p>
                <h2 className="flex items-center gap-2 text-2xl font-semibold md:text-4xl">
                  {display.current.isPrivate && <Lock className="h-6 w-6 text-white/70" />}
                  {meetingTitle(display.current, privLabel)}
                </h2>
                <p className="flex items-center gap-2 text-lg text-white/85">
                  <Clock className="h-5 w-5" />
                  {formatTime(display.current.start, tz)} - {formatTime(display.current.end, tz)}
                </p>
                {display.releaseDeadline && display.canCheckIn && (
                  <p className="text-sm text-amber-200">
                    {t("roomKiosk.releaseCountdown", { time: formatCountdown(display.releaseDeadline, nowMs) })}
                  </p>
                )}
              </div>
            ) : (
              <div className="space-y-3">
                <p className="text-xs uppercase tracking-wider text-white/70">{t("roomKiosk.availableNow")}</p>
                <h2 className="text-2xl font-semibold md:text-4xl">{t("roomKiosk.readyToBook")}</h2>
                {display.next && (
                  <p className="text-base text-white/80">
                    {t("roomKiosk.nextLabel")}: {meetingTitle(display.next, privLabel)} ({formatTime(display.next.start, tz)})
                  </p>
                )}
                {display.releaseDeadline && display.canCheckIn && (
                  <p className="text-sm text-amber-200">
                    {t("roomKiosk.releaseCountdown", { time: formatCountdown(display.releaseDeadline, nowMs) })}
                  </p>
                )}
              </div>
            )}

            <div className="mt-6 space-y-4 border-t border-white/15 pt-5">
              {display.pinRequired && (
                <div className="max-w-xs">
                  <Label htmlFor="kiosk-pin" className="text-white/90">{t("roomKiosk.pinLabel")}</Label>
                  <Input
                    id="kiosk-pin"
                    type="password"
                    inputMode="numeric"
                    value={pin}
                    onChange={(e) => setPin(e.target.value)}
                    placeholder="****"
                    className="mt-1 border-white/25 bg-black/30 text-white"
                  />
                </div>
              )}

              <div className="flex flex-wrap gap-3">
                {display.canCheckIn && (
                  <Button size="lg" disabled={busy} onClick={handleCheckIn}>
                    <CheckCircle2 className="mr-2 h-5 w-5" />
                    {t("roomKiosk.checkIn")}
                  </Button>
                )}
                {display.canEndEarly && display.current && (
                  <Button size="lg" variant="secondary" disabled={busy} onClick={handleEndEarly}>
                    <LogOut className="mr-2 h-5 w-5" />
                    {t("roomKiosk.endEarly")}
                  </Button>
                )}
                {display.allowServiceRequests && (catalog.length > 0 || display.linkedEquipment.length > 0) && (
                  <Button size="lg" variant="outline" className="border-white/30 bg-transparent text-white" onClick={() => setShowServiceForm((prev) => !prev)}>
                    <Coffee className="mr-2 h-5 w-5" />
                    {t("roomKiosk.requestService")}
                  </Button>
                )}
              </div>

              {display.bookNowDurations.length > 0 && (
                <div className="space-y-3 rounded-xl border border-white/15 bg-black/20 p-4">
                  <p className="text-sm font-medium">{t("roomKiosk.bookNowTitle")}</p>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <Input
                      value={subject}
                      onChange={(e) => setSubject(e.target.value)}
                      placeholder={t("roomKiosk.subjectPlaceholder")}
                      className="border-white/25 bg-black/30 text-white"
                    />
                    <Input
                      value={organizerName}
                      onChange={(e) => setOrganizerName(e.target.value)}
                      placeholder={t("roomKiosk.organizerPlaceholder")}
                      className="border-white/25 bg-black/30 text-white"
                    />
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {display.bookNowDurations.map((mins) => (
                      <Button key={mins} disabled={busy} onClick={() => handleBookNow(mins)}>
                        <Plus className="mr-1.5 h-4 w-4" />
                        {t("roomKiosk.bookMinutes", { n: String(mins) })}
                      </Button>
                    ))}
                  </div>
                </div>
              )}

              {showServiceForm && (
                <div className="space-y-3 rounded-xl border border-white/15 bg-black/25 p-4">
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {catalog.length > 0 && (
                      <select
                        value={serviceItemId}
                        onChange={(e) => { setServiceItemId(e.target.value); setServiceEquip("") }}
                        className="rounded-md border border-white/25 bg-slate-900 px-3 py-2 text-sm text-white"
                      >
                        <option value="">{t("roomKiosk.selectCatering")}</option>
                        {catalog.map((item) => (
                          <option key={item.id} value={String(item.id)}>{item.name} ({item.unit})</option>
                        ))}
                      </select>
                    )}
                    {display.linkedEquipment.length > 0 && (
                      <select
                        value={serviceEquip}
                        onChange={(e) => { setServiceEquip(e.target.value); setServiceItemId("") }}
                        className="rounded-md border border-white/25 bg-slate-900 px-3 py-2 text-sm text-white"
                      >
                        <option value="">{t("roomKiosk.selectEquipment")}</option>
                        {display.linkedEquipment.map((eq) => (
                          <option key={eq} value={eq}>{eq}</option>
                        ))}
                      </select>
                    )}
                    <Input
                      type="number"
                      min={1}
                      value={serviceQty}
                      onChange={(e) => setServiceQty(e.target.value)}
                      className="border-white/25 bg-black/30 text-white"
                    />
                    <Input
                      value={serviceNotes}
                      onChange={(e) => setServiceNotes(e.target.value)}
                      placeholder={t("roomKiosk.notesPlaceholder")}
                      className="border-white/25 bg-black/30 text-white"
                    />
                  </div>
                  <Button disabled={busy || (!serviceItemId && !serviceEquip)} onClick={handleServiceSubmit}>
                    {t("roomKiosk.submitService")}
                  </Button>
                </div>
              )}
            </div>
          </section>

          <aside className="rounded-2xl border border-white/15 bg-black/25 p-5">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-white/75">{t("roomKiosk.upcomingTitle")}</h3>
            <ul className="mt-4 space-y-3">
              {display.upcoming.length === 0 ? (
                <li className="text-sm text-white/60">{t("roomKiosk.noUpcoming")}</li>
              ) : (
                display.upcoming.map((m) => (
                  <li key={`${m.icalUid}-${m.start}`} className="rounded-lg border border-white/10 bg-black/20 p-3">
                    <div className="text-sm font-medium">{meetingTitle(m, privLabel)}</div>
                    <div className="text-xs text-white/70">
                      {formatTime(m.start, tz)} - {formatTime(m.end, tz)}
                    </div>
                  </li>
                ))
              )}
            </ul>
          </aside>
        </div>
      </div>
    </div>
  )
}
