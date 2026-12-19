import { useEffect, useState } from "react"
import { useParams, useSearchParams } from "react-router-dom"
import { CalendarCheck, Check, MapPin } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { type PollVoteValue, type PublicPollView } from "@/utils/api"

const VOTE_OPTIONS: PollVoteValue[] = ["yes", "if_needed", "no"]

function formatUnix(sec: number, tz: string): string {
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "short",
      timeZone: tz || "UTC",
    }).format(new Date(sec * 1000))
  } catch {
    return new Date(sec * 1000).toISOString()
  }
}

export function PublicPollPage() {
  const { token } = useParams<{ token: string }>()
  const [searchParams] = useSearchParams()
  const voterToken = searchParams.get("p") ?? ""
  const { t } = useI18n()
  const [data, setData] = useState<PublicPollView | null>(null)
  const [loading, setLoading] = useState(true)
  const [errorMsg, setErrorMsg] = useState("")
  const [email, setEmail] = useState("")
  const [name, setName] = useState("")
  const [votes, setVotes] = useState<Record<string, PollVoteValue>>({})
  const [tz, setTz] = useState(() => Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC")
  const [submitting, setSubmitting] = useState(false)
  const [submitted, setSubmitted] = useState(false)
  const [autoScheduled, setAutoScheduled] = useState(false)

  useEffect(() => {
    if (!token) {
      setErrorMsg(t("meetingPolls.publicNotFound"))
      setLoading(false)
      return
    }
    let active = true
    setLoading(true)
    setErrorMsg("")
    api
      .getPublicPoll(token, voterToken || undefined)
      .then((res) => {
        if (!active) return
        setData(res)
        if (res.timezone) setTz(res.timezone)
        const seeded: Record<string, PollVoteValue> = {}
        for (const s of res.slots) {
          if (s.myVote) seeded[String(s.id)] = s.myVote
        }
        setVotes(seeded)
      })
      .catch((err) => {
        if (!active) return
        setErrorMsg(err instanceof Error ? err.message : t("meetingPolls.publicNotFound"))
      })
      .finally(() => {
        if (active) setLoading(false)
      })
    return () => {
      active = false
    }
  }, [token, voterToken, t])

  const handleSubmit = async () => {
    if (!token || !data) return
    if (Object.keys(votes).length === 0) {
      setErrorMsg(t("meetingPolls.pickAtLeastOne"))
      return
    }
    if (data.needsIdentity && !email.trim()) {
      setErrorMsg(t("meetingPolls.emailRequired"))
      return
    }
    setSubmitting(true)
    setErrorMsg("")
    try {
      const res = await api.submitPublicPollVote(token, {
        voterToken: voterToken || undefined,
        email: data.needsIdentity ? email.trim() : undefined,
        name: data.needsIdentity ? name.trim() : undefined,
        votes,
      })
      setSubmitted(true)
      setAutoScheduled(res.autoScheduled)
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : t("meetingPolls.voteFailed"))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="min-h-screen bg-background p-6 text-foreground">
      <div className="mx-auto max-w-2xl space-y-5">
        <header className="flex items-start justify-between gap-3 border-b pb-4">
          <div className="flex items-center gap-2.5">
            <CalendarCheck className="h-6 w-6 text-primary" />
            <div>
              <h1 className="text-xl font-semibold">{data ? data.title : t("nav.meetingPolls")}</h1>
              {data && (
                <p className="text-xs text-muted-foreground">
                  {data.organizerEmail} · {data.durationMinutes} min · {tz}
                </p>
              )}
            </div>
          </div>
          {data && <Badge variant="secondary">{t(`meetingPolls.status_${data.status}`)}</Badge>}
        </header>

        {loading && <p className="text-sm text-muted-foreground">{t("common.loading")}</p>}
        {!loading && errorMsg && (
          <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
            {errorMsg}
          </div>
        )}
        {submitted && (
          <div className="rounded-md border border-emerald-400/50 bg-emerald-50 p-3 text-sm text-emerald-900 dark:bg-emerald-950 dark:text-emerald-100">
            <Check className="mr-1.5 inline h-4 w-4" />
            {autoScheduled ? t("meetingPolls.autoScheduledDone") : t("meetingPolls.voteSaved")}
          </div>
        )}

        {!loading && data && (
          <div className="space-y-4">
            {(data.location || data.description) && (
              <div className="space-y-1 rounded-lg border bg-card p-3.5 text-sm">
                {data.location && (
                  <div className="flex items-center gap-1.5 text-muted-foreground">
                    <MapPin className="h-4 w-4" />
                    <span>{data.location}</span>
                  </div>
                )}
                {data.description && <p className="whitespace-pre-wrap text-xs text-muted-foreground">{data.description}</p>}
              </div>
            )}

            {data.needsIdentity && data.status === "open" && (
              <div className="grid grid-cols-1 gap-3 rounded-lg border bg-card p-4 sm:grid-cols-2">
                <div>
                  <Label htmlFor="vp-name">{t("meetingPolls.voterName")}</Label>
                  <Input id="vp-name" value={name} onChange={(e) => setName(e.target.value)} />
                </div>
                <div>
                  <Label htmlFor="vp-email">{t("meetingPolls.voterEmail")}</Label>
                  <Input id="vp-email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
                </div>
              </div>
            )}

            <div className="space-y-2.5">
              {data.slots.map((slot) => {
                const key = String(slot.id)
                return (
                  <div key={slot.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-card p-3.5">
                    <div>
                      <div className="font-medium">{formatUnix(slot.startAt, tz)}</div>
                      <div className="text-xs text-muted-foreground">
                        ✓ {slot.yesCount} · ? {slot.ifNeededCount} · ✕ {slot.noCount}
                      </div>
                    </div>
                    {data.status === "open" && (
                      <div className="flex gap-1.5">
                        {VOTE_OPTIONS.map((opt) => (
                          <Button
                            key={opt}
                            type="button"
                            size="sm"
                            variant={votes[key] === opt ? "default" : "outline"}
                            onClick={() => setVotes((prev) => ({ ...prev, [key]: opt }))}
                          >
                            {t(`meetingPolls.vote_${opt}`)}
                          </Button>
                        ))}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>

            {data.status === "open" && (
              <Button onClick={() => void handleSubmit()} disabled={submitting} className="w-full">
                {t("meetingPolls.submitVote")}
              </Button>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
