import { useEffect, useState } from "react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Textarea } from "@/components/ui/textarea"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { useI18n } from "@/hooks/useI18n"
import { formatAbsolute } from "@/utils/date"
import api from "@/utils/api"
import type { RecurringMailInput, RecurringMailRule, RecurringScheduleKind } from "@/utils/api"

const PLACEHOLDERS = ["{date}", "{week}", "{month}", "{year}", "{run_number}"] as const

export interface RecurringDraftSeed {
  from?: string
  to?: string[]
  cc?: string[]
  subject?: string
  body?: string
  isHtml?: boolean
}

function splitAddresses(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
}

function joinSeedList(items: string[] | undefined): string {
  return items ? items.join(", ") : ""
}

function seedAddresses(seed: RecurringDraftSeed) {
  return {
    from: seed.from ?? "",
    toRaw: joinSeedList(seed.to),
    ccRaw: joinSeedList(seed.cc),
  }
}

function seedText(seed: RecurringDraftSeed) {
  return {
    subject: seed.subject ?? "",
    body: seed.body ?? "",
    isHtml: seed.isHtml ?? true,
  }
}

function seedContentFields(seed?: RecurringDraftSeed | null) {
  if (!seed) return { from: "", toRaw: "", ccRaw: "", subject: "", body: "", isHtml: true }
  return { ...seedAddresses(seed), ...seedText(seed) }
}
function defaultTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC"
  } catch {
    return "UTC"
  }
}

export function RecurringMailDialog({
  open,
  onOpenChange,
  editing,
  seed,
  onSaved,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  editing?: RecurringMailRule | null
  seed?: RecurringDraftSeed | null
  onSaved: () => void
}) {
  const { t } = useI18n()
  const [name, setName] = useState("")
  const [from, setFrom] = useState("")
  const [toRaw, setToRaw] = useState("")
  const [ccRaw, setCcRaw] = useState("")
  const [subject, setSubject] = useState("")
  const [body, setBody] = useState("")
  const [isHtml, setIsHtml] = useState(true)
  const [saveSentCopy, setSaveSentCopy] = useState(true)
  const [kind, setKind] = useState<RecurringScheduleKind>("weekly")
  const [cronExpr, setCronExpr] = useState("0 9 * * 1")
  const [hour, setHour] = useState(9)
  const [minute, setMinute] = useState(0)
  const [weekday, setWeekday] = useState(1)
  const [monthDay, setMonthDay] = useState(1)
  const [month, setMonth] = useState(1)
  const [timezone, setTimezone] = useState(defaultTimezone())
  const [maxOccurrences, setMaxOccurrences] = useState(0)
  const [requireApproval, setRequireApproval] = useState(true)
  const [leadMinutes, setLeadMinutes] = useState(60)
  const [timeoutMinutes, setTimeoutMinutes] = useState(1440)
  const [previewRuns, setPreviewRuns] = useState<string[]>([])
  const [busy, setBusy] = useState(false)

  const applyEditingRule = (rule: RecurringMailRule) => {
    setName(rule.name)
    setFrom(rule.from_addr)
    setToRaw(rule.to.join(", "))
    setCcRaw((rule.cc ?? []).join(", "))
    setSubject(rule.subject_template)
    setBody(rule.body_template)
    setIsHtml(rule.is_html)
    setSaveSentCopy(rule.save_sent_copy)
    setKind(rule.schedule_kind)
    setCronExpr(rule.cron_expr)
    setTimezone(rule.timezone || defaultTimezone())
    setMaxOccurrences(rule.max_occurrences)
    setRequireApproval(rule.require_approval)
    setLeadMinutes(rule.approval_lead_minutes)
    setTimeoutMinutes(rule.approval_timeout_minutes)
  }

  const applyNewRuleSeed = () => {
    const content = seedContentFields(seed)
    setName("")
    setFrom(content.from)
    setToRaw(content.toRaw)
    setCcRaw(content.ccRaw)
    setSubject(content.subject)
    setBody(content.body)
    setIsHtml(content.isHtml)
    setSaveSentCopy(true)
    setKind("weekly")
    setCronExpr("0 9 * * 1")
    setHour(9)
    setMinute(0)
    setWeekday(1)
    setMonthDay(1)
    setMonth(1)
    setTimezone(defaultTimezone())
    setMaxOccurrences(0)
    setRequireApproval(true)
    setLeadMinutes(60)
    setTimeoutMinutes(1440)
  }

  useEffect(() => {
    if (!open) return
    setPreviewRuns([])
    if (editing) {
      applyEditingRule(editing)
      return
    }
    applyNewRuleSeed()
  }, [open, editing, seed])

  const buildPayload = (): RecurringMailInput => ({
    name: name.trim(),
    from: from.trim() || undefined,
    to: splitAddresses(toRaw),
    cc: splitAddresses(ccRaw),
    subjectTemplate: subject,
    bodyTemplate: body,
    isHtml,
    saveSentCopy,
    scheduleKind: kind,
    cronExpr: kind === "cron" ? cronExpr.trim() : undefined,
    hour,
    minute,
    weekday,
    monthDay,
    month,
    timezone: timezone.trim() || "UTC",
    maxOccurrences: Math.max(0, maxOccurrences),
    requireApproval,
    approvalLeadMinutes: requireApproval ? Math.max(0, leadMinutes) : 0,
    approvalTimeoutMinutes: Math.max(15, timeoutMinutes),
  })

  const handlePreview = async () => {
    try {
      const res = await api.previewRecurringMail(buildPayload())
      setPreviewRuns(res.nextRuns ?? [])
    } catch {
      toast.error(t("recurring.actionFailed"))
    }
  }

  const handleSave = async () => {
    setBusy(true)
    try {
      const payload = buildPayload()
      if (editing) {
        await api.updateRecurringMailRule(editing.id, payload)
      } else {
        await api.createRecurringMailRule(payload)
      }
      toast.success(t("recurring.saved"))
      onOpenChange(false)
      onSaved()
    } catch {
      toast.error(t("recurring.actionFailed"))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[88vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{editing ? t("recurring.editRule") : t("recurring.newRule")}</DialogTitle>
          <DialogDescription>{t("recurring.dialogDesc")}</DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label>{t("recurring.name")}</Label>
              <Input value={name} onChange={(e) => setName(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label>{t("recurring.from")}</Label>
              <Input value={from} onChange={(e) => setFrom(e.target.value)} />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label>{t("recurring.to")}</Label>
              <Input value={toRaw} onChange={(e) => setToRaw(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label>{t("recurring.cc")}</Label>
              <Input value={ccRaw} onChange={(e) => setCcRaw(e.target.value)} />
            </div>
          </div>

          <div className="space-y-1">
            <Label>{t("recurring.subject")}</Label>
            <Input value={subject} onChange={(e) => setSubject(e.target.value)} />
          </div>

          <div className="space-y-1">
            <Label>{t("recurring.body")}</Label>
            <Textarea rows={4} value={body} onChange={(e) => setBody(e.target.value)} />
            <div className="flex flex-wrap items-center gap-1 pt-1 text-xs text-muted-foreground">
              <span>{t("recurring.placeholders")}</span>
              {PLACEHOLDERS.map((tok) => (
                <button
                  key={tok}
                  type="button"
                  onClick={() => setBody((prev) => `${prev}${prev && !prev.endsWith(" ") ? " " : ""}${tok}`)}
                >
                  <Badge variant="outline" className="cursor-pointer font-mono text-[10px] hover:bg-accent">
                    {tok}
                  </Badge>
                </button>
              ))}
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1">
              <Label>{t("recurring.scheduleKind")}</Label>
              <select
                value={kind}
                onChange={(e) => setKind(e.target.value as RecurringScheduleKind)}
                className="flex h-9 w-full rounded-md border bg-background px-3 text-sm"
              >
                <option value="daily">{t("recurring.kindDaily")}</option>
                <option value="weekdays">{t("recurring.kindWeekdays")}</option>
                <option value="weekly">{t("recurring.kindWeekly")}</option>
                <option value="monthly">{t("recurring.kindMonthly")}</option>
                <option value="yearly">{t("recurring.kindYearly")}</option>
                <option value="cron">{t("recurring.kindCron")}</option>
              </select>
            </div>
            <div className="space-y-1">
              <Label>{t("recurring.timezone")}</Label>
              <Input value={timezone} onChange={(e) => setTimezone(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label>{t("recurring.maxOccurrences")}</Label>
              <Input
                type="number"
                min={0}
                value={maxOccurrences}
                onChange={(e) => setMaxOccurrences(Number(e.target.value) || 0)}
              />
            </div>
          </div>

          {kind === "cron" ? (
            <div className="space-y-1">
              <Label>{t("recurring.cronExpr")}</Label>
              <Input value={cronExpr} onChange={(e) => setCronExpr(e.target.value)} className="font-mono" />
            </div>
          ) : (
            <div className="grid gap-3 sm:grid-cols-4">
              <div className="space-y-1">
                <Label>{t("recurring.hour")}</Label>
                <Input type="number" min={0} max={23} value={hour} onChange={(e) => setHour(Number(e.target.value) || 0)} />
              </div>
              <div className="space-y-1">
                <Label>{t("recurring.minute")}</Label>
                <Input type="number" min={0} max={59} value={minute} onChange={(e) => setMinute(Number(e.target.value) || 0)} />
              </div>
              {kind === "weekly" && (
                <div className="space-y-1">
                  <Label>{t("recurring.weekday")}</Label>
                  <Input type="number" min={0} max={6} value={weekday} onChange={(e) => setWeekday(Number(e.target.value) || 0)} />
                </div>
              )}
              {(kind === "monthly" || kind === "yearly") && (
                <div className="space-y-1">
                  <Label>{t("recurring.monthDay")}</Label>
                  <Input type="number" min={1} max={31} value={monthDay} onChange={(e) => setMonthDay(Number(e.target.value) || 1)} />
                </div>
              )}
              {kind === "yearly" && (
                <div className="space-y-1">
                  <Label>{t("recurring.month")}</Label>
                  <Input type="number" min={1} max={12} value={month} onChange={(e) => setMonth(Number(e.target.value) || 1)} />
                </div>
              )}
            </div>
          )}

          <div className="flex flex-wrap gap-4 pt-1">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={isHtml} onCheckedChange={(v) => setIsHtml(Boolean(v))} />
              {t("recurring.isHtml")}
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={saveSentCopy} onCheckedChange={(v) => setSaveSentCopy(Boolean(v))} />
              {t("recurring.saveSentCopy")}
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={requireApproval} onCheckedChange={(v) => setRequireApproval(Boolean(v))} />
              {t("recurring.requireApproval")}
            </label>
          </div>

          {requireApproval && (
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label>{t("recurring.approvalLeadMinutes")}</Label>
                <Input
                  type="number"
                  min={0}
                  max={10080}
                  value={leadMinutes}
                  onChange={(e) => setLeadMinutes(Number(e.target.value) || 0)}
                />
              </div>
              <div className="space-y-1">
                <Label>{t("recurring.approvalTimeoutMinutes")}</Label>
                <Input
                  type="number"
                  min={15}
                  max={10080}
                  value={timeoutMinutes}
                  onChange={(e) => setTimeoutMinutes(Number(e.target.value) || 1440)}
                />
              </div>
            </div>
          )}

          {previewRuns.length > 0 && (
            <div className="rounded-md border bg-muted/30 p-3 text-xs">
              <div className="mb-1 font-medium">{t("recurring.nextRuns")}</div>
              <ul className="space-y-0.5 text-muted-foreground">
                {previewRuns.map((iso) => (
                  <li key={iso}>{formatAbsolute(iso)}</li>
                ))}
              </ul>
            </div>
          )}
        </div>

        <DialogFooter className="gap-2">
          <Button type="button" variant="outline" onClick={() => void handlePreview()}>
            {t("recurring.preview")}
          </Button>
          <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>
            {t("recurring.cancel")}
          </Button>
          <Button type="button" disabled={busy} onClick={() => void handleSave()}>
            {t("recurring.save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
