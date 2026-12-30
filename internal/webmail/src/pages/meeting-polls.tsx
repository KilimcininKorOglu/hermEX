import { useCallback, useEffect, useState } from "react"
import { CalendarCheck, Check, Copy, Plus, Sparkles, Trash2, XCircle } from "lucide-react"
import { toast } from "sonner"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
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
import { Textarea } from "@/components/ui/textarea"
import { useI18n } from "@/hooks/useI18n"
import api, {
  type MeetingPoll,
  type MeetingPollListResponse,
  type MeetingPollSlot,
  type MeetingPollVote,
  type TimeSuggestion,
} from "@/utils/api"

function fmtSlot(unixSec: number, tz: string): string {
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "short",
      timeZone: tz || "UTC",
    }).format(new Date(unixSec * 1000))
  } catch {
    return new Date(unixSec * 1000).toISOString()
  }
}

function voteFor(votes: MeetingPollVote[], slotId: number, participantId: number): string {
  const row = votes.find((v) => v.slot_id === slotId && v.participant_id === participantId)
  return row?.vote ?? ""
}

function tallySlot(votes: MeetingPollVote[], slotId: number): { yes: number; maybe: number; no: number } {
  let yes = 0
  let maybe = 0
  let no = 0
  for (const v of votes) {
    if (v.slot_id !== slotId) continue
    if (v.vote === "yes") yes++
    else if (v.vote === "if_needed") maybe++
    else if (v.vote === "no") no++
  }
  return { yes, maybe, no }
}

function parseParticipantLines(raw: string): { email: string; name?: string; required: boolean }[] {
  return raw
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((email) => ({ email, required: true }))
}

function toDatetimeLocalValue(iso: string): string {
  const d = new Date(iso)
  const pad = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function PollCard({
  poll,
  onFinalize,
  onCancel,
  onDelete,
  onCopyLink,
}: {
  poll: MeetingPoll
  onFinalize: (pollId: string, slotId: number) => Promise<void>
  onCancel: (pollId: string) => Promise<void>
  onDelete: (pollId: string) => Promise<void>
  onCopyLink: (url: string) => Promise<void>
}) {
  const { t } = useI18n()
  return (
    <div className="rounded-lg border bg-card p-4 space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h3 className="truncate font-semibold">{poll.title}</h3>
            <Badge variant={poll.status === "open" ? "default" : "secondary"}>
              {t(`meetingPolls.status_${poll.status}`)}
            </Badge>
          </div>
          <p className="text-xs text-muted-foreground">
            {poll.duration_minutes} min · {poll.timezone}
            {poll.location ? ` · ${poll.location}` : ""}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {poll.allow_open_voting && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => void onCopyLink(`${window.location.origin}/poll/${poll.token}`)}
              className="gap-1.5"
            >
              <Copy className="h-3.5 w-3.5" />
              {t("meetingPolls.copyOpenLink")}
            </Button>
          )}
          {poll.status === "open" && (
            <Button variant="outline" size="sm" onClick={() => void onCancel(poll.id)} className="gap-1.5">
              <XCircle className="h-3.5 w-3.5" />
              {t("meetingPolls.cancel")}
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={() => void onDelete(poll.id)} className="text-destructive">
            <Trash2 className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-xs">
          <thead>
            <tr className="border-b text-left text-muted-foreground">
              <th className="py-1.5 pr-3">{t("meetingPolls.colParticipant")}</th>
              {poll.slots.map((slot: MeetingPollSlot) => {
                const c = tallySlot(poll.votes, slot.id)
                const isWinner = poll.winning_slot_id === slot.id
                return (
                  <th key={slot.id} className="min-w-36 px-2 py-1.5 align-top">
                    <div className="font-medium text-foreground">{fmtSlot(slot.start_at, poll.timezone)}</div>
                    <div className="mt-0.5 text-[11px] font-normal">
                      ✓ {c.yes} · ? {c.maybe} · ✕ {c.no}
                    </div>
                    {poll.status === "open" && (
                      <Button
                        size="sm"
                        variant={isWinner ? "default" : "outline"}
                        className="mt-1.5 h-6 px-2 text-[11px]"
                        onClick={() => void onFinalize(poll.id, slot.id)}
                      >
                        {t("meetingPolls.scheduleHere")}
                      </Button>
                    )}
                    {isWinner && (
                      <Badge variant="outline" className="mt-1 border-emerald-500 text-emerald-700 dark:text-emerald-300">
                        <Check className="mr-1 h-3 w-3" />
                        {t("meetingPolls.winner")}
                      </Badge>
                    )}
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {poll.participants.map((pt) => (
              <tr key={pt.id} className="border-b last:border-b-0">
                <td className="py-2 pr-3">
                  <div className="flex items-center gap-1.5">
                    <span className="truncate font-medium">{pt.name || pt.email}</span>
                    {pt.voter_token && (
                      <button
                        type="button"
                        className="text-muted-foreground hover:text-foreground"
                        title={t("meetingPolls.copyVoterLink")}
                        onClick={() =>
                          void onCopyLink(`${window.location.origin}/poll/${poll.token}?p=${pt.voter_token}`)
                        }
                      >
                        <Copy className="h-3 w-3" />
                      </button>
                    )}
                  </div>
                  {pt.name && <div className="text-[11px] text-muted-foreground">{pt.email}</div>}
                </td>
                {poll.slots.map((slot) => {
                  const v = voteFor(poll.votes, slot.id, pt.id)
                  return (
                    <td key={slot.id} className="px-2 py-2 text-center">
                      {v === "yes" ? "✓" : v === "if_needed" ? "?" : v === "no" ? "✕" : "-"}
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function PollOptionsCheckboxes({
  policy,
  holdSlots,
  setHoldSlots,
  autoSchedule,
  setAutoSchedule,
  allowOpen,
  setAllowOpen,
  sendEmails,
  setSendEmails,
}: {
  policy: MeetingPollListResponse | null | undefined
  holdSlots: boolean
  setHoldSlots: (v: boolean) => void
  autoSchedule: boolean
  setAutoSchedule: (v: boolean) => void
  allowOpen: boolean
  setAllowOpen: (v: boolean) => void
  sendEmails: boolean
  setSendEmails: (v: boolean) => void
}) {
  const { t } = useI18n()
  return (
    <div className="grid grid-cols-1 gap-2 pt-1 sm:grid-cols-2">
      {policy?.allowCalendarHolds && (
        <label className="flex items-center gap-2 text-xs">
          <Checkbox checked={holdSlots} onCheckedChange={(v) => setHoldSlots(v === true)} />
          <span>{t("meetingPolls.optHoldSlots")}</span>
        </label>
      )}
      {policy?.allowAutoSchedule && (
        <label className="flex items-center gap-2 text-xs">
          <Checkbox checked={autoSchedule} onCheckedChange={(v) => setAutoSchedule(v === true)} />
          <span>{t("meetingPolls.optAutoSchedule")}</span>
        </label>
      )}
      {policy?.allowOpenVoting && (
        <label className="flex items-center gap-2 text-xs">
          <Checkbox checked={allowOpen} onCheckedChange={(v) => setAllowOpen(v === true)} />
          <span>{t("meetingPolls.optOpenVoting")}</span>
        </label>
      )}
      <label className="flex items-center gap-2 text-xs">
        <Checkbox checked={sendEmails} onCheckedChange={(v) => setSendEmails(v === true)} />
        <span>{t("meetingPolls.optSendEmails")}</span>
      </label>
    </div>
  )
}

function buildPollSlots(slots: string[], duration: number) {
  return slots.map((raw) => {
    const start = new Date(raw)
    const end = new Date(start.getTime() + duration * 60 * 1000)
    return { start: start.toISOString(), end: end.toISOString() }
  })
}

function buildCreatePollPayload(
  fields: {
    title: string
    description: string
    location: string
    duration: number
    tz: string
    holdSlots: boolean
    autoSchedule: boolean
    allowOpen: boolean
    sendEmails: boolean
    slots: string[]
    participantsRaw: string
  },
  policy: MeetingPollListResponse | null,
) {
  return {
    title: fields.title.trim(),
    description: fields.description.trim(),
    location: fields.location.trim(),
    durationMinutes: fields.duration,
    timezone: fields.tz,
    holdSlots: fields.holdSlots && Boolean(policy?.allowCalendarHolds),
    autoSchedule: fields.autoSchedule && Boolean(policy?.allowAutoSchedule),
    allowOpenVoting: fields.allowOpen && Boolean(policy?.allowOpenVoting),
    sendEmails: fields.sendEmails,
    slots: buildPollSlots(fields.slots, fields.duration),
    participants: parseParticipantLines(fields.participantsRaw),
  }
}

function CreatePollDialog({
  open,
  onOpenChange,
  policy,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  policy: MeetingPollListResponse | null
  onCreated: () => Promise<void>
}) {
  const { t } = useI18n()
  const [title, setTitle] = useState("")
  const [location, setLocation] = useState("")
  const [description, setDescription] = useState("")
  const [duration, setDuration] = useState(30)
  const [participantsRaw, setParticipantsRaw] = useState("")
  const [slotDraft, setSlotDraft] = useState("")
  const [slots, setSlots] = useState<string[]>([])
  const [suggestions, setSuggestions] = useState<TimeSuggestion[]>([])
  const [holdSlots, setHoldSlots] = useState(true)
  const [autoSchedule, setAutoSchedule] = useState(false)
  const [allowOpen, setAllowOpen] = useState(false)
  const [sendEmails, setSendEmails] = useState(true)
  const [busy, setBusy] = useState(false)
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"

  const addSlot = (val: string) => {
    const clean = val.trim()
    if (!clean || slots.includes(clean)) return
    setSlots((prev) => [...prev, clean])
    setSlotDraft("")
  }

  const handleFindTime = async () => {
    const users = parseParticipantLines(participantsRaw).map((p) => p.email)
    if (users.length === 0) {
      toast.error(t("meetingPolls.needParticipants"))
      return
    }
    try {
      const start = new Date()
      const end = new Date(start.getTime() + 7 * 86400 * 1000)
      const res = await api.findMeetingTime({
        users,
        start: start.toISOString(),
        end: end.toISOString(),
        duration,
        limit: 5,
      })
      setSuggestions(res.suggestions ?? [])
    } catch {
      toast.error(t("meetingPolls.findTimeFailed"))
    }
  }

  const handleCreate = async () => {
    if (!title.trim() || slots.length < 2) {
      toast.error(t("meetingPolls.validationError"))
      return
    }
    setBusy(true)
    try {
      await api.createMeetingPoll(
        buildCreatePollPayload(
          { title, description, location, duration, tz, holdSlots, autoSchedule, allowOpen, sendEmails, slots, participantsRaw },
          policy,
        ),
      )
      toast.success(t("meetingPolls.created"))
      setTitle("")
      setLocation("")
      setDescription("")
      setParticipantsRaw("")
      setSlots([])
      setSuggestions([])
      onOpenChange(false)
      await onCreated()
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("meetingPolls.createFailed"))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{t("meetingPolls.newPoll")}</DialogTitle>
          <DialogDescription>{t("meetingPolls.newPollDesc")}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 text-sm">
          <div>
            <Label htmlFor="mp-title">{t("meetingPolls.fieldTitle")}</Label>
            <Input id="mp-title" value={title} onChange={(e) => setTitle(e.target.value)} />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <Label htmlFor="mp-location">{t("meetingPolls.fieldLocation")}</Label>
              <Input id="mp-location" value={location} onChange={(e) => setLocation(e.target.value)} />
            </div>
            <div>
              <Label htmlFor="mp-dur">{t("meetingPolls.fieldDuration")}</Label>
              <Input
                id="mp-dur"
                type="number"
                min={5}
                max={480}
                value={duration}
                onChange={(e) => setDuration(Number(e.target.value) || 30)}
              />
            </div>
          </div>
          <div>
            <Label htmlFor="mp-desc">{t("meetingPolls.fieldDescription")}</Label>
            <Textarea id="mp-desc" rows={2} value={description} onChange={(e) => setDescription(e.target.value)} />
          </div>
          <div>
            <div className="flex items-center justify-between">
              <Label htmlFor="mp-parts">{t("meetingPolls.fieldParticipants")}</Label>
              <Button type="button" variant="ghost" size="sm" onClick={() => void handleFindTime()} className="gap-1">
                <Sparkles className="h-3.5 w-3.5" />
                {t("meetingPolls.suggestTimes")}
              </Button>
            </div>
            <Textarea
              id="mp-parts"
              rows={2}
              placeholder="bob@example.com, guest@partner.com"
              value={participantsRaw}
              onChange={(e) => setParticipantsRaw(e.target.value)}
            />
          </div>
          {suggestions.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {suggestions.map((sg) => (
                <Button
                  key={sg.start}
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() => addSlot(toDatetimeLocalValue(sg.start))}
                >
                  + {fmtSlot(Math.floor(new Date(sg.start).getTime() / 1000), tz)}
                </Button>
              ))}
            </div>
          )}
          <div>
            <Label htmlFor="mp-slot">{t("meetingPolls.fieldSlots")}</Label>
            <div className="flex gap-2">
              <Input
                id="mp-slot"
                type="datetime-local"
                value={slotDraft}
                onChange={(e) => setSlotDraft(e.target.value)}
              />
              <Button type="button" variant="outline" onClick={() => addSlot(slotDraft)}>
                <Plus className="h-4 w-4" />
              </Button>
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              {slots.map((s) => (
                <Badge key={s} variant="secondary" className="gap-1">
                  {s.replace("T", " ")}
                  <button type="button" onClick={() => setSlots((prev) => prev.filter((x) => x !== s))}>
                    ×
                  </button>
                </Badge>
              ))}
            </div>
          </div>
          <PollOptionsCheckboxes
            policy={policy}
            holdSlots={holdSlots}
            setHoldSlots={setHoldSlots}
            autoSchedule={autoSchedule}
            setAutoSchedule={setAutoSchedule}
            allowOpen={allowOpen}
            setAllowOpen={setAllowOpen}
            sendEmails={sendEmails}
            setSendEmails={setSendEmails}
          />
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("common.cancel")}
          </Button>
          <Button onClick={() => void handleCreate()} disabled={busy}>
            {t("meetingPolls.createButton")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function MeetingPollsContent({
  loading,
  enabled,
  polls,
  onFinalize,
  onCancel,
  onDelete,
  onCopyLink,
}: {
  loading: boolean
  enabled: boolean
  polls: MeetingPoll[]
  onFinalize: (pollId: string, slotId: number) => Promise<void>
  onCancel: (pollId: string) => Promise<void>
  onDelete: (pollId: string) => Promise<void>
  onCopyLink: (url: string) => Promise<void>
}) {
  const { t } = useI18n()
  if (loading) return <p className="text-sm text-muted-foreground">{t("common.loading")}</p>
  if (!enabled) {
    return (
      <div className="rounded-lg border p-6 text-center text-sm text-muted-foreground">
        {t("meetingPolls.disabledByPolicy")}
      </div>
    )
  }
  if (polls.length === 0) {
    return (
      <div className="rounded-lg border p-8 text-center text-sm text-muted-foreground">
        {t("meetingPolls.empty")}
      </div>
    )
  }
  return (
    <div className="space-y-4">
      {polls.map((poll) => (
        <PollCard
          key={poll.id}
          poll={poll}
          onFinalize={onFinalize}
          onCancel={onCancel}
          onDelete={onDelete}
          onCopyLink={onCopyLink}
        />
      ))}
    </div>
  )
}

export function MeetingPollsPage() {
  const { t } = useI18n()
  const [data, setData] = useState<MeetingPollListResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [dialogOpen, setDialogOpen] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      setData(await api.listMeetingPolls())
    } catch {
      toast.error(t("meetingPolls.loadFailed"))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    void load()
  }, [load])

  const handleFinalize = async (pollId: string, slotId: number) => {
    try {
      await api.finalizeMeetingPoll(pollId, slotId)
      toast.success(t("meetingPolls.finalized"))
      await load()
    } catch {
      toast.error(t("meetingPolls.finalizeFailed"))
    }
  }

  const handleCancel = async (pollId: string) => {
    try {
      await api.cancelMeetingPoll(pollId)
      toast.success(t("meetingPolls.canceled"))
      await load()
    } catch {
      toast.error(t("meetingPolls.cancelFailed"))
    }
  }

  const handleDelete = async (pollId: string) => {
    try {
      await api.deleteMeetingPoll(pollId)
      toast.success(t("meetingPolls.deleted"))
      await load()
    } catch {
      toast.error(t("meetingPolls.deleteFailed"))
    }
  }

  const handleCopyLink = async (url: string) => {
    try {
      await navigator.clipboard.writeText(url)
      toast.success(t("meetingPolls.linkCopied"))
    } catch {
      toast.error(t("meetingPolls.copyFailed"))
    }
  }

  const polls = data?.polls ?? []

  return (
    <div className="space-y-4">
      <PageHeader
        icon={CalendarCheck}
        title={t("nav.meetingPolls")}
        actions={
          <Button onClick={() => setDialogOpen(true)} disabled={data?.enabled === false}>
            <Plus className="mr-1.5 h-4 w-4" />
            {t("meetingPolls.newPoll")}
          </Button>
        }
      />
      <p className="text-sm text-muted-foreground">{t("meetingPolls.subtitle")}</p>

      <MeetingPollsContent
        loading={loading}
        enabled={data?.enabled !== false}
        polls={polls}
        onFinalize={handleFinalize}
        onCancel={handleCancel}
        onDelete={handleDelete}
        onCopyLink={handleCopyLink}
      />
      <CreatePollDialog open={dialogOpen} onOpenChange={setDialogOpen} policy={data} onCreated={load} />
    </div>
  )
}
