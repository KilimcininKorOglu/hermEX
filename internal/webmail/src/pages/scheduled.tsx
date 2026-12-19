import { useState, useEffect, useCallback, type MouseEvent } from "react"
import { useNavigate } from "react-router-dom"
import {
  Clock,
  Trash2,
  RefreshCw,
  AlertTriangle,
  Repeat,
  Plus,
  Play,
  Pause,
  Check,
  Pencil,
  SkipForward,
} from "lucide-react"
import { cn } from "@/lib/utils"
import { useI18n } from "@/hooks/useI18n"
import { formatAbsolute } from "@/utils/date"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { Badge } from "@/components/ui/badge"
import { RecurringMailDialog } from "@/components/recurring-mail-dialog"
import { toast } from "sonner"
import api from "@/utils/api"
import type { ScheduledMailItem, RecurringMailRule, RecurringMailRun } from "@/utils/api"

function ruleStatusLabel(status: string, t: (k: string) => string): string {
  if (status === "paused") return t("recurring.statusPaused")
  if (status === "completed") return t("recurring.statusCompleted")
  return t("recurring.statusActive")
}

function runStatusLabel(status: string, t: (k: string) => string): string {
  switch (status) {
    case "awaiting_approval":
      return t("recurring.statusAwaiting")
    case "sent":
      return t("recurring.statusSent")
    case "skipped":
      return t("recurring.statusSkipped")
    case "expired":
      return t("recurring.statusExpired")
    default:
      return t("recurring.statusFailed")
  }
}

export function ScheduledPage() {
  const navigate = useNavigate()
  const { t } = useI18n()
  const [tab, setTab] = useState<"one-time" | "recurring">("one-time")
  const [items, setItems] = useState<ScheduledMailItem[]>([])
  const [rules, setRules] = useState<RecurringMailRule[]>([])
  const [runs, setRuns] = useState<RecurringMailRun[]>([])
  const [loading, setLoading] = useState(true)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [editingRule, setEditingRule] = useState<RecurringMailRule | null>(null)

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true)
    try {
      const [sched, recRules, recRuns] = await Promise.all([
        api.listScheduled(),
        api.listRecurringMailRules().catch(() => []),
        api.listRecurringMailRuns().catch(() => []),
      ])
      setItems(sched)
      setRules(recRules)
      setRuns(recRuns)
    } catch {
      setItems([])
    } finally {
      if (!silent) setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const awaiting = runs.filter((r) => r.status === "awaiting_approval")

  const handleCancel = async (id: string, e: MouseEvent) => {
    e.stopPropagation()
    try {
      await api.cancelScheduled(id)
      setItems((prev) => prev.filter((m) => m.id !== id))
      toast.success(t("scheduled.canceled"))
    } catch {
      toast.error(t("scheduled.cancelFailed"))
    }
  }

  const handleApprove = async (runId: number) => {
    try {
      await api.approveRecurringMailRun(runId)
      toast.success(t("recurring.approved"))
      await load(true)
    } catch {
      toast.error(t("recurring.actionFailed"))
    }
  }

  const handleSkip = async (runId: number) => {
    try {
      await api.skipRecurringMailRun(runId)
      toast.success(t("recurring.skipped"))
      await load(true)
    } catch {
      toast.error(t("recurring.actionFailed"))
    }
  }

  const handleToggleRule = async (rule: RecurringMailRule) => {
    try {
      if (rule.status === "active") {
        await api.pauseRecurringMailRule(rule.id)
      } else {
        await api.resumeRecurringMailRule(rule.id)
      }
      await load(true)
    } catch {
      toast.error(t("recurring.actionFailed"))
    }
  }

  const handleRunNow = async (ruleId: string) => {
    try {
      await api.runRecurringMailRuleNow(ruleId)
      toast.success(t("recurring.triggered"))
      await load(true)
    } catch {
      toast.error(t("recurring.actionFailed"))
    }
  }

  const handleDeleteRule = async (ruleId: string) => {
    try {
      await api.deleteRecurringMailRule(ruleId)
      toast.success(t("recurring.deleted"))
      await load(true)
    } catch {
      toast.error(t("recurring.actionFailed"))
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h2 className="text-lg font-semibold">{t("nav.scheduled")}</h2>
          <div className="flex items-center gap-1 rounded-md border bg-muted/40 p-0.5">
            <Button
              type="button"
              variant={tab === "one-time" ? "default" : "ghost"}
              size="sm"
              className="h-7 px-3 text-xs"
              onClick={() => setTab("one-time")}
            >
              {t("recurring.tabOneTime")}
            </Button>
            <Button
              type="button"
              variant={tab === "recurring" ? "default" : "ghost"}
              size="sm"
              className="h-7 gap-1.5 px-3 text-xs"
              onClick={() => setTab("recurring")}
            >
              <Repeat className="h-3.5 w-3.5" />
              {t("recurring.tabRecurring")}
              {awaiting.length > 0 && (
                <Badge variant="secondary" className="h-4 px-1 text-[10px]">
                  {awaiting.length}
                </Badge>
              )}
            </Button>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {tab === "recurring" && (
            <Button
              type="button"
              size="sm"
              onClick={() => {
                setEditingRule(null)
                setDialogOpen(true)
              }}
            >
              <Plus className="mr-1.5 h-3.5 w-3.5" />
              {t("recurring.newRule")}
            </Button>
          )}
          <Button variant="ghost" size="icon" className="h-8 w-8" onClick={() => void load()}>
            <RefreshCw className={cn("h-4 w-4", loading && "animate-spin")} />
          </Button>
        </div>
      </div>

      {tab === "one-time" ? (
        <div className="rounded-lg border bg-card">
          {loading ? (
            <div className="divide-y">
              {[1].map((i) => (
                <div key={i} className="flex items-center gap-4 p-4">
                  <Skeleton className="h-4 w-4" />
                  <div className="flex-1 space-y-2">
                    <Skeleton className="h-4 w-32" />
                    <Skeleton className="h-3 w-full" />
                  </div>
                </div>
              ))}
            </div>
          ) : items.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-16 text-center">
              <div className="rounded-full bg-muted p-4">
                <Clock className="h-8 w-8 text-muted-foreground" />
              </div>
              <h3 className="mt-4 text-lg font-semibold">{t("scheduled.empty")}</h3>
              <p className="text-sm text-muted-foreground">{t("scheduled.emptyHint")}</p>
            </div>
          ) : (
            <div className="divide-y">
              {items.map((m) => (
                <div key={m.id} className="group flex items-center gap-3 p-4 transition-colors hover:bg-accent/50">
                  <Clock className="h-4 w-4 text-muted-foreground" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-medium">{m.subject || t("scheduled.noSubject")}</span>
                      {m.status === "failed" && (
                        <Badge variant="destructive" className="gap-1">
                          <AlertTriangle className="h-3 w-3" />
                          {t("scheduled.statusFailed")}
                        </Badge>
                      )}
                    </div>
                    <div className="flex items-center gap-2 text-sm text-muted-foreground">
                      <span className="truncate">
                        {t("common.to")}: {m.to.join(", ") || "-"}
                      </span>
                    </div>
                    {m.status === "failed" && m.error && (
                      <div className="truncate text-xs text-destructive">{m.error}</div>
                    )}
                  </div>
                  <span className="whitespace-nowrap text-sm text-muted-foreground" title={t("scheduled.sendAt")}>
                    {formatAbsolute(m.sendAt)}
                  </span>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-8 w-8 text-destructive opacity-0 group-hover:opacity-100"
                    onClick={(e) => void handleCancel(m.id, e)}
                    title={t("scheduled.cancel")}
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              ))}
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          <section className="rounded-lg border bg-card">
            <div className="border-b px-4 py-3 text-sm font-semibold">{t("recurring.awaitingTitle")}</div>
            {awaiting.length === 0 ? (
              <p className="px-4 py-6 text-sm text-muted-foreground">{t("recurring.awaitingEmpty")}</p>
            ) : (
              <div className="divide-y">
                {awaiting.map((run) => (
                  <div key={run.id} className="flex flex-wrap items-center gap-3 p-4">
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium">{run.rendered_subject}</div>
                      <div className="text-xs text-muted-foreground">
                        #{run.run_number}
                        {run.approval_expires_at
                          ? ` · ${t("recurring.expiresAt")}: ${formatAbsolute(new Date(run.approval_expires_at * 1000).toISOString())}`
                          : ""}
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5">
                      <Button type="button" size="sm" onClick={() => void handleApprove(run.id)}>
                        <Check className="mr-1 h-3.5 w-3.5" />
                        {t("recurring.approveAndSend")}
                      </Button>
                      {run.draft_uid ? (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => navigate(`/compose?draft=drafts:${run.draft_uid}`)}
                        >
                          <Pencil className="mr-1 h-3.5 w-3.5" />
                          {t("recurring.editDraft")}
                        </Button>
                      ) : null}
                      <Button type="button" variant="ghost" size="sm" onClick={() => void handleSkip(run.id)}>
                        <SkipForward className="mr-1 h-3.5 w-3.5" />
                        {t("recurring.skip")}
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="rounded-lg border bg-card">
            <div className="border-b px-4 py-3 text-sm font-semibold">{t("recurring.rulesTitle")}</div>
            {rules.length === 0 ? (
              <p className="px-4 py-6 text-sm text-muted-foreground">{t("recurring.rulesEmpty")}</p>
            ) : (
              <div className="divide-y">
                {rules.map((rule) => (
                  <div key={rule.id} className="flex flex-wrap items-center gap-3 p-4">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="truncate font-medium">{rule.name}</span>
                        <Badge variant={rule.status === "active" ? "default" : "secondary"} className="text-[10px]">
                          {ruleStatusLabel(rule.status, t)}
                        </Badge>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {rule.cron_expr}
                        </Badge>
                      </div>
                      <p className="truncate text-xs text-muted-foreground">
                        {rule.to.join(", ")} · {rule.timezone}
                        {rule.next_run_at > 0
                          ? ` · ${formatAbsolute(new Date(rule.next_run_at * 1000).toISOString())}`
                          : ""}
                      </p>
                    </div>
                    <div className="flex items-center gap-1">
                      <Button type="button" variant="outline" size="sm" onClick={() => void handleRunNow(rule.id)} title={t("recurring.runNow")}>
                        <Play className="h-3.5 w-3.5" />
                      </Button>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => void handleToggleRule(rule)}
                        title={rule.status === "active" ? t("recurring.pause") : t("recurring.resume")}
                      >
                        {rule.status === "active" ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          setEditingRule(rule)
                          setDialogOpen(true)
                        }}
                        title={t("recurring.edit")}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </Button>
                      <Button type="button" variant="ghost" size="sm" onClick={() => void handleDeleteRule(rule.id)} title={t("recurring.delete")}>
                        <Trash2 className="h-3.5 w-3.5 text-destructive" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>

          {runs.length > 0 && (
            <section className="rounded-lg border bg-card">
              <div className="border-b px-4 py-3 text-sm font-semibold">{t("recurring.historyTitle")}</div>
              <div className="divide-y">
                {runs.slice(0, 20).map((run) => (
                  <div key={run.id} className="flex items-center justify-between gap-2 px-4 py-2.5 text-sm">
                    <span className="truncate">{run.rendered_subject}</span>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge variant={run.status === "sent" ? "default" : "outline"} className="text-[10px]">
                        {runStatusLabel(run.status, t)}
                      </Badge>
                      <span className="text-xs text-muted-foreground">
                        {formatAbsolute(new Date(run.created_at * 1000).toISOString())}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}

      <RecurringMailDialog
        open={dialogOpen}
        onOpenChange={setDialogOpen}
        editing={editingRule}
        onSaved={() => void load(true)}
      />
    </div>
  )
}
