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

function pollErrorText(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback
}

function seedVotesFromPoll(res: PublicPollView): Record<string, PollVoteValue> {
  const seeded: Record<string, PollVoteValue> = {}
  for (const s of res.slots) {
    if (s.myVote) seeded[String(s.id)] = s.myVote
  }
  return seeded
}

function PollMetaCard({ location, description }: { location?: string; description?: string }) {
  if (!location && !description) return null
  return (
    <div className="space-y-1 rounded-lg border bg-card p-3.5 text-sm">
      {location && (
        <div className="flex items-center gap-1.5 text-muted-foreground">
          <MapPin className="h-4 w-4" />
          <span>{location}</span>
        </div>
      )}
      {description && <p className="whitespace-pre-wrap text-xs text-muted-foreground">{description}</p>}
    </div>
  )
}

function PollIdentityFields({ name, email, onNameChange, onEmailChange }: {
  name: string
  email: string
  onNameChange: (v: string) => void
  onEmailChange: (v: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="grid grid-cols-1 gap-3 rounded-lg border bg-card p-4 sm:grid-cols-2">
      <div>
        <Label htmlFor="vp-name">{t("meetingPolls.voterName")}</Label>
        <Input id="vp-name" value={name} onChange={(e) => onNameChange(e.target.value)} />
      </div>
      <div>
        <Label htmlFor="vp-email">{t("meetingPolls.voterEmail")}</Label>
        <Input id="vp-email" type="email" value={email} onChange={(e) => onEmailChange(e.target.value)} />
      </div>
    </div>
  )
}

function PublicPollHeader({ data, tz }: { data: PublicPollView | null; tz: string }) {
  const { t } = useI18n()
  return (
    <header className="flex items-start justify-between gap-3 border-b pb-4">
      <div className="flex items-center gap-2.5">
        <CalendarCheck className="h-6 w-6 text-primary" />
        <div>
          <h1 className="text-xl font-semibold">{data ? data.title : t("nav.meetingPolls")}</h1>
          {data && <p className="text-xs text-muted-foreground">{data.organizerEmail} · {data.durationMinutes} min · {tz}</p>}
        </div>
      </div>
      {data && <Badge variant="secondary">{t(`meetingPolls.status_${data.status}`)}</Badge>}
    </header>
  )
}

function PublicPollSlotRow({
  slot,
  tz,
  isOpen,
  selectedVote,
  onVote,
}: {
  slot: PublicPollView["slots"][number]
  tz: string
  isOpen: boolean
  selectedVote: PollVoteValue | undefined
  onVote: (slotKey: string, val: PollVoteValue) => void
}) {
  const { t } = useI18n()
  const key = String(slot.id)
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-card p-3.5">
      <div>
        <div className="font-medium">{formatUnix(slot.startAt, tz)}</div>
        <div className="text-xs text-muted-foreground">
          ✓ {slot.yesCount} · ? {slot.ifNeededCount} · ✕ {slot.noCount}
        </div>
      </div>
      {isOpen && (
        <div className="flex gap-1.5">
          {VOTE_OPTIONS.map((opt) => (
            <Button
              key={opt}
              type="button"
              size="sm"
              variant={selectedVote === opt ? "default" : "outline"}
              onClick={() => onVote(key, opt)}
            >
              {t(`meetingPolls.vote_${opt}`)}
            </Button>
          ))}
        </div>
      )}
    </div>
  )
}

function PublicPollNotices({
  loading,
  errorMsg,
  submitted,
  autoScheduled,
}: {
  loading: boolean
  errorMsg: string
  submitted: boolean
  autoScheduled: boolean
}) {
  const { t } = useI18n()
  return (
    <>
      {loading && <p className="text-sm text-muted-foreground">{t("common.loading")}</p>}
      {!loading && errorMsg && <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">{errorMsg}</div>}
      {submitted && (
        <div className="rounded-md border border-emerald-400/50 bg-emerald-50 p-3 text-sm text-emerald-900 dark:bg-emerald-950 dark:text-emerald-100">
          <Check className="mr-1.5 inline h-4 w-4" />
          {autoScheduled ? t("meetingPolls.autoScheduledDone") : t("meetingPolls.voteSaved")}
        </div>
      )}
    </>
  )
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
    api.getPublicPoll(token, voterToken || undefined)
      .then((res) => {
        if (!active) return
        setData(res)
        if (res.timezone) setTz(res.timezone)
        setVotes(seedVotesFromPoll(res))
      })
      .catch((err) => { if (active) setErrorMsg(pollErrorText(err, t("meetingPolls.publicNotFound"))) })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [token, voterToken, t])

  const validateVoteSubmit = (): string | null => {
    if (Object.keys(votes).length === 0) return t("meetingPolls.pickAtLeastOne")
    if (data?.needsIdentity && !email.trim()) return t("meetingPolls.emailRequired")
    return null
  }

  const handleSubmit = async () => {
    if (!token || !data) return
    const validationErr = validateVoteSubmit()
    if (validationErr) {
      setErrorMsg(validationErr)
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
      setErrorMsg(pollErrorText(err, t("meetingPolls.voteFailed")))
    } finally {
      setSubmitting(false)
    }
  }

  const handleVote = (slotKey: string, val: PollVoteValue) => {
    setVotes((prev) => ({ ...prev, [slotKey]: val }))
  }

  return (
    <div className="min-h-screen bg-background p-6 text-foreground">
      <div className="mx-auto max-w-2xl space-y-5">
        <PublicPollHeader data={data} tz={tz} />
        <PublicPollNotices loading={loading} errorMsg={errorMsg} submitted={submitted} autoScheduled={autoScheduled} />

        {!loading && data && (
          <div className="space-y-4">
            <PollMetaCard location={data.location} description={data.description} />
            {data.needsIdentity && data.status === "open" && (
              <PollIdentityFields name={name} email={email} onNameChange={setName} onEmailChange={setEmail} />
            )}

            <div className="space-y-2.5">
              {data.slots.map((slot) => (
                <PublicPollSlotRow
                  key={slot.id}
                  slot={slot}
                  tz={tz}
                  isOpen={data.status === "open"}
                  selectedVote={votes[String(slot.id)]}
                  onVote={handleVote}
                />
              ))}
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
