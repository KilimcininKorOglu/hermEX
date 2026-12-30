import { useState, useEffect, useCallback, useMemo } from "react"
import { useSearchParams } from "react-router-dom"
import {
  CalendarOff,
  ChevronLeft,
  ChevronRight,
  Plus,
  Check,
  X,
  Ban,
} from "lucide-react"
import { useI18n } from "@/hooks/useI18n"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Input } from "@/components/ui/input"
import { PageHeader } from "@/components/page-header"
import { Skeleton } from "@/components/ui/skeleton"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { toast } from "sonner"
import api, {
  type LeaveRequestItem,
  type TeamOOOBoard,
  type TeamOOOEntry,
  type TeamOOOSettings,
  type TeamOOOSources,
} from "@/utils/api"

const DEFAULT_OOO_SETTINGS: TeamOOOSettings = {
  enabled: true,
  requireManagerApproval: true,
  autoCreateCalendarEvent: true,
  autoEnableOof: false,
  showWorkingElsewhere: true,
  maxWindowDays: 92,
  maxMembers: 50,
  maxLeaveDays: 60,
}

type SourceType = "department" | "group" | "workspace"
type RangeDays = 14 | 30 | 90
type LeaveType = "vacation" | "sick" | "personal" | "remote" | "holiday"

function formatISODate(d: Date): string {
  const y = d.getUTCFullYear()
  const m = String(d.getUTCMonth() + 1).padStart(2, "0")
  const day = String(d.getUTCDate()).padStart(2, "0")
  return `${y}-${m}-${day}`
}

function parseISODate(raw: string): Date {
  const parts = raw.split("-").map((p) => Number.parseInt(p, 10))
  return new Date(Date.UTC(parts[0] || 2026, (parts[1] || 1) - 1, parts[2] || 1))
}

function addDays(raw: string, delta: number): string {
  const d = parseISODate(raw)
  d.setUTCDate(d.getUTCDate() + delta)
  return formatISODate(d)
}

function listDates(startISO: string, days: number): string[] {
  const out: string[] = []
  const d = parseISODate(startISO)
  for (let i = 0; i < days; i++) {
    out.push(formatISODate(d))
    d.setUTCDate(d.getUTCDate() + 1)
  }
  return out
}

function isWeekend(iso: string): boolean {
  const day = parseISODate(iso).getUTCDay()
  return day === 0 || day === 6
}

function entryColorClass(entry: TeamOOOEntry): string {
  if (entry.status === "pending") return "bg-amber-200/80 text-amber-950 dark:bg-amber-900/70 dark:text-amber-100"
  if (entry.source === "working_elsewhere" || entry.leaveType === "remote") {
    return "bg-sky-200 text-sky-950 dark:bg-sky-900 dark:text-sky-100"
  }
  if (entry.leaveType === "sick") return "bg-rose-200 text-rose-950 dark:bg-rose-900 dark:text-rose-100"
  if (entry.leaveType === "holiday") return "bg-emerald-200 text-emerald-950 dark:bg-emerald-900 dark:text-emerald-100"
  if (entry.leaveType === "personal") return "bg-violet-200 text-violet-950 dark:bg-violet-900 dark:text-violet-100"
  return "bg-indigo-200 text-indigo-950 dark:bg-indigo-900 dark:text-indigo-100"
}

function pickFirstSource(src: TeamOOOSources): { type: SourceType; id: string } | null {
  if (src.departments.length > 0) return { type: "department", id: src.departments[0].id }
  if (src.groups.length > 0) return { type: "group", id: src.groups[0].id }
  if (src.workspaces.length > 0) return { type: "workspace", id: src.workspaces[0].id }
  return null
}

function errorText(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback
}

function entryLabel(entry: TeamOOOEntry, t: (k: string) => string): string {
  if (entry.title) return entry.title
  if (entry.source === "oof") return t("teamOOO.sourceOOF")
  if (entry.source === "calendar_oof") return t("teamOOO.sourceCalendarOOF")
  if (entry.source === "working_elsewhere") return t("teamOOO.sourceRemote")
  if (entry.leaveType) return t(`teamOOO.type.${entry.leaveType}`)
  return t("teamOOO.statusOOO")
}

function TeamOOOBoardControls({
  sources,
  sourceType,
  sourceId,
  startDate,
  rangeDays,
  todayISO,
  onUpdate,
}: {
  sources: TeamOOOSources
  sourceType: SourceType
  sourceId: string
  startDate: string
  rangeDays: RangeDays
  todayISO: string
  onUpdate: (patch: Record<string, string>) => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center gap-2">
      <select
        aria-label={t("teamOOO.sourceLabel")}
        className="h-9 rounded-md border bg-background px-3 text-sm"
        value={sourceId ? `${sourceType}:${sourceId}` : ""}
        onChange={(e) => {
          const idx = e.target.value.indexOf(":")
          if (idx > 0) onUpdate({ sourceType: e.target.value.slice(0, idx), sourceId: e.target.value.slice(idx + 1) })
        }}
      >
        {sources.departments.length > 0 && (
          <optgroup label={t("teamOOO.groupDepartments")}>
            {sources.departments.map((s) => (<option key={`department:${s.id}`} value={`department:${s.id}`}>{s.label}</option>))}
          </optgroup>
        )}
        {sources.groups.length > 0 && (
          <optgroup label={t("teamOOO.groupLists")}>
            {sources.groups.map((s) => (<option key={`group:${s.id}`} value={`group:${s.id}`}>{s.label}</option>))}
          </optgroup>
        )}
        {sources.workspaces.length > 0 && (
          <optgroup label={t("teamOOO.groupWorkspaces")}>
            {sources.workspaces.map((s) => (<option key={`workspace:${s.id}`} value={`workspace:${s.id}`}>{s.label}</option>))}
          </optgroup>
        )}
      </select>
      <div className="flex items-center gap-1">
        <Button variant="outline" size="icon" className="h-9 w-9" aria-label={t("teamOOO.prev")} onClick={() => onUpdate({ start: addDays(startDate, -rangeDays) })}>
          <ChevronLeft className="h-4 w-4" />
        </Button>
        <Button variant="outline" size="sm" onClick={() => onUpdate({ start: todayISO })}>{t("teamOOO.today")}</Button>
        <Button variant="outline" size="icon" className="h-9 w-9" aria-label={t("teamOOO.next")} onClick={() => onUpdate({ start: addDays(startDate, rangeDays) })}>
          <ChevronRight className="h-4 w-4" />
        </Button>
      </div>
      <select aria-label={t("teamOOO.rangeLabel")} className="h-9 rounded-md border bg-background px-3 text-sm" value={String(rangeDays)} onChange={(e) => onUpdate({ range: e.target.value })}>
        <option value="14">{t("teamOOO.range14")}</option>
        <option value="30">{t("teamOOO.range30")}</option>
        <option value="90">{t("teamOOO.range90")}</option>
      </select>
    </div>
  )
}

function parseTeamOOORange(raw: string | null): RangeDays {
  const parsed = Number.parseInt(raw || "14", 10)
  return parsed === 30 || parsed === 90 ? parsed : 14
}

function TeamOOOContent({
  loading,
  tab,
  board,
  days,
  todayISO,
  myRequests,
  approvals,
  onDecide,
  onCancel,
}: {
  loading: boolean
  tab: "board" | "requests"
  board: TeamOOOBoard | null
  days: string[]
  todayISO: string
  myRequests: LeaveRequestItem[]
  approvals: LeaveRequestItem[]
  onDecide: (id: number, decision: "approved" | "rejected") => Promise<void>
  onCancel: (id: number) => Promise<void>
}) {
  const { t } = useI18n()
  if (loading) {
    return (
      <div className="rounded-lg border bg-card p-4 space-y-3">
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
      </div>
    )
  }
  if (tab === "board") {
    return <TimelineBoard board={board} days={days} todayISO={todayISO} t={t} />
  }
  return (
    <RequestsView
      myRequests={myRequests}
      approvals={approvals}
      onDecide={onDecide}
      onCancel={onCancel}
      t={t}
    />
  )
}

function TeamOOOTabButtons({
  tab,
  pendingApprovalCount,
  onChange,
}: {
  tab: "board" | "requests"
  pendingApprovalCount: number
  onChange: (next: "board" | "requests") => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex items-center gap-2">
      <Button
        variant={tab === "board" ? "secondary" : "ghost"}
        size="sm"
        onClick={() => onChange("board")}
      >
        {t("teamOOO.tabTimeline")}
      </Button>
      <Button
        variant={tab === "requests" ? "secondary" : "ghost"}
        size="sm"
        onClick={() => onChange("requests")}
      >
        {t("teamOOO.tabRequests")}
        {pendingApprovalCount > 0 && (
          <Badge variant="destructive" className="ml-2">{pendingApprovalCount}</Badge>
        )}
      </Button>
    </div>
  )
}

export function TeamOOOPage() {
  const { t } = useI18n()
  const [params, setParams] = useSearchParams()
  const todayISO = useMemo(() => formatISODate(new Date()), [])

  const tab = params.get("tab") === "requests" ? "requests" : "board"
  const rangeDays = parseTeamOOORange(params.get("range"))
  const startDate = params.get("start") || todayISO
  const sourceType = (params.get("sourceType") as SourceType | null) || "department"
  const sourceId = params.get("sourceId") || ""

  const [settings, setSettings] = useState<TeamOOOSettings>(DEFAULT_OOO_SETTINGS)
  const [sources, setSources] = useState<TeamOOOSources>({ departments: [], groups: [], workspaces: [] })
  const [board, setBoard] = useState<TeamOOOBoard | null>(null)
  const [myRequests, setMyRequests] = useState<LeaveRequestItem[]>([])
  const [approvals, setApprovals] = useState<LeaveRequestItem[]>([])
  const [loading, setLoading] = useState(true)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [formType, setFormType] = useState<LeaveType>("vacation")
  const [formStart, setFormStart] = useState(todayISO)
  const [formEnd, setFormEnd] = useState(todayISO)
  const [formReason, setFormReason] = useState("")
  const [submitting, setSubmitting] = useState(false)

  const updateParam = useCallback((patch: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v)
      else next.delete(k)
    }
    setParams(next, { replace: true })
  }, [params, setParams])

  const loadBootstrap = useCallback(async () => {
    try {
      const [st, src] = await Promise.all([api.getTeamOOOSettings(), api.getTeamOOOSources()])
      setSettings(st)
      setSources(src)
      if (!sourceId) {
        const first = pickFirstSource(src)
        if (first) {
          updateParam({ sourceType: first.type, sourceId: first.id })
        }
      }
    } catch {
      toast.error(t("teamOOO.loadFailed"))
    }
  }, [sourceId, updateParam, t])

  const loadBoard = useCallback(async () => {
    if (!sourceId || !settings.enabled) {
      setBoard(null)
      return
    }
    const endISO = addDays(startDate, rangeDays - 1)
    try {
      const res = await api.getTeamOOOBoard({
        sourceType,
        sourceId,
        start: startDate,
        end: endISO,
      })
      setBoard(res)
    } catch (err) {
      setBoard(null)
      toast.error(errorText(err, t("teamOOO.loadFailed")))
    }
  }, [sourceType, sourceId, startDate, rangeDays, settings.enabled, t])

  const loadRequests = useCallback(async () => {
    try {
      const [mine, pending] = await Promise.all([
        api.listLeaveRequests("mine"),
        api.listLeaveRequests("approvals"),
      ])
      setMyRequests(mine.requests ?? [])
      setApprovals(pending.requests ?? [])
    } catch {
      toast.error(t("teamOOO.loadFailed"))
    }
  }, [t])

  useEffect(() => {
    setLoading(true)
    loadBootstrap()
      .then(() => Promise.all([loadBoard(), loadRequests()]))
      .finally(() => setLoading(false))
  }, [loadBootstrap, loadBoard, loadRequests])

  const handleSubmitLeave = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    try {
      await api.createLeaveRequest({
        leaveType: formType,
        startDate: formStart,
        endDate: formEnd,
        reason: formReason.trim(),
      })
      setDialogOpen(false)
      setFormReason("")
      toast.success(t("teamOOO.requestCreated"))
      await Promise.all([loadRequests(), loadBoard()])
    } catch (err) {
      toast.error(errorText(err, t("teamOOO.requestFailed")))
    } finally {
      setSubmitting(false)
    }
  }

  const handleDecide = async (id: number, decision: "approved" | "rejected") => {
    try {
      await api.decideLeaveRequest(id, decision)
      toast.success(t("teamOOO.decisionSaved"))
      await Promise.all([loadRequests(), loadBoard()])
    } catch (err) {
      toast.error(errorText(err, t("teamOOO.decisionFailed")))
    }
  }

  const handleCancel = async (id: number) => {
    try {
      await api.cancelLeaveRequest(id)
      toast.success(t("teamOOO.requestCancelled"))
      await Promise.all([loadRequests(), loadBoard()])
    } catch (err) {
      toast.error(errorText(err, t("teamOOO.requestFailed")))
    }
  }

  const days = useMemo(() => listDates(startDate, rangeDays), [startDate, rangeDays])
  const pendingApprovalCount = approvals.filter((r) => r.status === "pending").length

  return (
    <div className="space-y-6">
      <PageHeader
        icon={CalendarOff}
        title={t("teamOOO.title")}
        actions={
          settings.enabled ? (
            <Button onClick={() => setDialogOpen(true)}>
              <Plus className="mr-2 h-4 w-4" />
              {t("teamOOO.requestLeave")}
            </Button>
          ) : undefined
        }
      />

      {!settings.enabled && (
        <div className="rounded-lg bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:bg-amber-950/60 dark:text-amber-100">
          {t("teamOOO.disabledNotice")}
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <TeamOOOTabButtons
          tab={tab}
          pendingApprovalCount={pendingApprovalCount}
          onChange={(next) => updateParam({ tab: next })}
        />

        {tab === "board" && settings.enabled && (
          <TeamOOOBoardControls
            sources={sources}
            sourceType={sourceType}
            sourceId={sourceId}
            startDate={startDate}
            rangeDays={rangeDays}
            todayISO={todayISO}
            onUpdate={updateParam}
          />
        )}
      </div>

      <TeamOOOContent
        loading={loading}
        tab={tab}
        board={board}
        days={days}
        todayISO={todayISO}
        myRequests={myRequests}
        approvals={approvals}
        onDecide={handleDecide}
        onCancel={handleCancel}
      />

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("teamOOO.requestLeave")}</DialogTitle>
            <DialogDescription>{t("teamOOO.requestDialogDesc")}</DialogDescription>
          </DialogHeader>
          <form onSubmit={(e) => void handleSubmitLeave(e)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="leave-type" className="text-sm font-medium">{t("teamOOO.typeLabel")}</label>
              <select
                id="leave-type"
                className="h-9 w-full rounded-md border bg-background px-3 text-sm"
                value={formType}
                onChange={(e) => setFormType(e.target.value as LeaveType)}
              >
                <option value="vacation">{t("teamOOO.type.vacation")}</option>
                <option value="sick">{t("teamOOO.type.sick")}</option>
                <option value="personal">{t("teamOOO.type.personal")}</option>
                <option value="remote">{t("teamOOO.type.remote")}</option>
                <option value="holiday">{t("teamOOO.type.holiday")}</option>
              </select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <label htmlFor="leave-start" className="text-sm font-medium">{t("teamOOO.startDate")}</label>
                <Input id="leave-start" type="date" value={formStart} onChange={(e) => setFormStart(e.target.value)} required />
              </div>
              <div className="space-y-1.5">
                <label htmlFor="leave-end" className="text-sm font-medium">{t("teamOOO.endDate")}</label>
                <Input id="leave-end" type="date" value={formEnd} min={formStart} onChange={(e) => setFormEnd(e.target.value)} required />
              </div>
            </div>
            <div className="space-y-1.5">
              <label htmlFor="leave-reason" className="text-sm font-medium">{t("teamOOO.reasonLabel")}</label>
              <Input id="leave-reason" value={formReason} onChange={(e) => setFormReason(e.target.value)} maxLength={500} />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setDialogOpen(false)} disabled={submitting}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={submitting}>
                {t("teamOOO.submitRequest")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  )
}

function TimelineBoard({
  board,
  days,
  todayISO,
  t,
}: {
  board: TeamOOOBoard | null
  days: string[]
  todayISO: string
  t: (k: string) => string
}) {
  if (!board || board.members.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center rounded-lg border bg-card px-6 py-16 text-center">
        <CalendarOff className="h-9 w-9 text-muted-foreground" />
        <h2 className="mt-4 text-base font-semibold">{t("teamOOO.emptyBoardTitle")}</h2>
        <p className="mt-1 text-sm text-muted-foreground">{t("teamOOO.emptyBoardDesc")}</p>
      </div>
    )
  }

  return (
    <div className="overflow-x-auto rounded-lg border bg-card">
      <table className="w-full border-collapse text-xs">
        <thead>
          <tr className="border-b bg-muted/40">
            <th className="sticky left-0 z-10 min-w-[200px] bg-muted/40 px-3 py-2 text-left font-medium">
              {t("teamOOO.colMember")}
            </th>
            {days.map((iso) => {
              const weekend = isWeekend(iso)
              const isToday = iso === todayISO
              return (
                <th
                  key={iso}
                  className={`min-w-[34px] px-1 py-2 text-center font-normal ${weekend ? "bg-muted/70 text-muted-foreground" : ""} ${isToday ? "bg-primary/15 text-primary font-semibold" : ""}`}
                >
                  {Number.parseInt(iso.slice(8, 10), 10)}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody className="divide-y">
          {board.members.map((member) => (
            <tr key={member.email}>
              <td className="sticky left-0 z-10 bg-card px-3 py-2.5">
                <div className="font-medium truncate max-w-[190px]">{member.displayName}</div>
                <div className="text-[11px] text-muted-foreground truncate max-w-[190px]">{member.email}</div>
              </td>
              {days.map((iso) => {
                const match = member.entries.find((en) => en.startDate <= iso && en.endDate >= iso)
                const weekend = isWeekend(iso)
                const isToday = iso === todayISO
                return (
                  <td
                    key={iso}
                    className={`p-0.5 text-center ${weekend ? "bg-muted/35" : ""} ${isToday ? "bg-primary/10" : ""}`}
                    title={match ? `${entryLabel(match, t)}${match.detail ? `: ${match.detail}` : ""}` : undefined}
                  >
                    {match && (
                      <div className={`h-6 rounded-sm text-[10px] leading-6 truncate px-0.5 ${entryColorClass(match)}`}>
                        {match.startDate === iso ? entryLabel(match, t).slice(0, 1) : ""}
                      </div>
                    )}
                  </td>
                )
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function RequestsView({
  myRequests,
  approvals,
  onDecide,
  onCancel,
  t,
}: {
  myRequests: LeaveRequestItem[]
  approvals: LeaveRequestItem[]
  onDecide: (id: number, decision: "approved" | "rejected") => Promise<void>
  onCancel: (id: number) => Promise<void>
  t: (k: string) => string
}) {
  return (
    <div className="space-y-6">
      {approvals.length > 0 && (
        <section className="space-y-2">
          <h2 className="text-sm font-semibold">{t("teamOOO.approvalsTitle")}</h2>
          <div className="rounded-lg border bg-card divide-y">
            {approvals.map((req) => (
              <div key={req.id} className="flex flex-wrap items-center justify-between gap-3 p-4 text-sm">
                <div className="space-y-0.5">
                  <div className="font-medium">{req.userEmail}</div>
                  <div className="text-xs text-muted-foreground">
                    {t(`teamOOO.type.${req.leaveType}`)} ({req.startDate} to {req.endDate})
                  </div>
                  {req.reason && <div className="text-xs text-muted-foreground">{req.reason}</div>}
                </div>
                <div className="flex items-center gap-2">
                  {req.status === "pending" ? (
                    <>
                      <Button variant="outline" size="sm" onClick={() => void onDecide(req.id, "approved")}>
                        <Check className="mr-1 h-4 w-4" />
                        {t("teamOOO.approve")}
                      </Button>
                      <Button variant="outline" size="sm" className="text-destructive" onClick={() => void onDecide(req.id, "rejected")}>
                        <X className="mr-1 h-4 w-4" />
                        {t("teamOOO.reject")}
                      </Button>
                    </>
                  ) : (
                    <Badge variant="secondary">{t(`teamOOO.status.${req.status}`)}</Badge>
                  )}
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      <section className="space-y-2">
        <h2 className="text-sm font-semibold">{t("teamOOO.myRequestsTitle")}</h2>
        {myRequests.length === 0 ? (
          <div className="rounded-lg border bg-card px-6 py-12 text-center text-sm text-muted-foreground">
            {t("teamOOO.emptyRequests")}
          </div>
        ) : (
          <div className="rounded-lg border bg-card divide-y">
            {myRequests.map((req) => (
              <div key={req.id} className="flex flex-wrap items-center justify-between gap-3 p-4 text-sm">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className="font-medium">{t(`teamOOO.type.${req.leaveType}`)}</span>
                    <Badge variant={req.status === "approved" ? "secondary" : req.status === "rejected" ? "destructive" : "outline"}>
                      {t(`teamOOO.status.${req.status}`)}
                    </Badge>
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {req.startDate} to {req.endDate}
                  </div>
                  {req.reason && <div className="text-xs text-muted-foreground">{req.reason}</div>}
                </div>
                {(req.status === "pending" || req.status === "approved") && (
                  <Button variant="ghost" size="sm" className="text-destructive" onClick={() => void onCancel(req.id)}>
                    <Ban className="mr-1 h-4 w-4" />
                    {t("teamOOO.cancelRequest")}
                  </Button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}
