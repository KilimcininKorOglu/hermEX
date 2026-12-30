import { useState } from "react"
import { CheckCircle2, RefreshCw, Vote } from "lucide-react"
import { toast } from "sonner"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Textarea } from "@/components/ui/textarea"
import { useI18n } from "@/hooks/useI18n"
import api, { type MailVotingInfo, type VotingOption, type VotingSummary } from "@/utils/api"

export interface VotingBannerProps {
  messageId: string
  voting?: MailVotingInfo
  onUpdated?: (next: MailVotingInfo) => void
}

function formatUnix(ts: number): string {
  if (!ts) return ""
  return new Date(ts * 1000).toLocaleString()
}

function SummaryPanel({
  summary,
  refreshing,
  onRefresh,
}: {
  summary: VotingSummary
  refreshing: boolean
  onRefresh: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="mb-4 rounded-lg border bg-muted/30 p-4 space-y-3" data-testid="voting-summary">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 font-medium text-sm">
          <Vote className="h-4 w-4 text-primary" />
          <span>{t("voting.summaryTitle")}</span>
          <Badge variant="outline">
            {t("voting.summaryCounts", {
              responded: String(summary.respondedCount),
              total: String(summary.totalRecipients),
            })}
          </Badge>
        </div>
        <Button type="button" variant="outline" size="sm" onClick={onRefresh} disabled={refreshing}>
          <RefreshCw className={refreshing ? "mr-1.5 h-3.5 w-3.5 animate-spin" : "mr-1.5 h-3.5 w-3.5"} />
          {t("voting.refresh")}
        </Button>
      </div>
      <div className="space-y-2">
        {summary.counts.map((c) => (
          <div key={c.id} className="space-y-1">
            <div className="flex justify-between text-xs">
              <span className="font-medium">{c.label}</span>
              <span className="text-muted-foreground">
                {c.count} ({c.percent}%)
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
              <div className="h-full bg-primary transition-all" style={{ width: `${c.percent}%` }} />
            </div>
          </div>
        ))}
      </div>
      {summary.responses.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b text-left text-muted-foreground">
                <th className="py-1.5 pr-3 font-medium">{t("voting.colRecipient")}</th>
                <th className="py-1.5 pr-3 font-medium">{t("voting.colChoice")}</th>
                <th className="py-1.5 pr-3 font-medium">{t("voting.colComment")}</th>
                <th className="py-1.5 font-medium">{t("voting.colTime")}</th>
              </tr>
            </thead>
            <tbody>
              {summary.responses.map((r) => (
                <tr key={r.voterEmail} className="border-b last:border-b-0">
                  <td className="py-1.5 pr-3">{r.voterEmail}</td>
                  <td className="py-1.5 pr-3">
                    <Badge variant="secondary">{r.optionLabel}</Badge>
                  </td>
                  <td className="py-1.5 pr-3 text-muted-foreground">{r.comment || ""}</td>
                  <td className="py-1.5 text-muted-foreground">{formatUnix(r.respondedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {summary.pending.length > 0 && (
        <p className="text-xs text-muted-foreground">
          {t("voting.pendingList", { list: summary.pending.join(", ") })}
        </p>
      )}
    </div>
  )
}

function VoteConfirmDialog({
  pendingOpt,
  allowComment,
  maxCommentLength,
  comment,
  submitting,
  onCommentChange,
  onClose,
  onSend,
}: {
  pendingOpt: VotingOption | null
  allowComment: boolean
  maxCommentLength: number
  comment: string
  submitting: boolean
  onCommentChange: (v: string) => void
  onClose: () => void
  onSend: (opt: VotingOption) => void
}) {
  const { t } = useI18n()
  return (
    <Dialog open={pendingOpt !== null} onOpenChange={(open) => { if (!open) onClose() }}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("voting.confirmTitle", { option: pendingOpt?.label ?? "" })}</DialogTitle>
          <DialogDescription>{t("voting.confirmDesc")}</DialogDescription>
        </DialogHeader>
        {allowComment && (
          <Textarea value={comment} onChange={(e) => onCommentChange(e.target.value)} maxLength={maxCommentLength || 500} placeholder={t("voting.commentPlaceholder")} rows={3} />
        )}
        <DialogFooter className="gap-2">
          <Button type="button" variant="outline" onClick={onClose}>{t("common.cancel")}</Button>
          <Button type="button" disabled={submitting || !pendingOpt} onClick={() => { if (pendingOpt) onSend(pendingOpt) }}>
            {t("voting.sendNow")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function VoteOptionBar({
  voting,
  submitting,
  onSelect,
}: {
  voting: NonNullable<VotingBannerProps["voting"]>
  submitting: boolean
  onSelect: (opt: VotingOption) => void
}) {
  const { t } = useI18n()
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-medium">
          <Vote className="h-4 w-4 text-primary" />
          <span>{t("voting.actionTitle")}</span>
        </div>
        {voting.myVote && (
          <Badge variant="default" data-testid="voting-my-vote">
            <CheckCircle2 className="mr-1 h-3.5 w-3.5" />
            {t("voting.yourVote", { option: voting.myVote.optionLabel })}
          </Badge>
        )}
      </div>
      {voting.canVote && (
        <div className="flex flex-wrap gap-2">
          {(voting.options ?? []).map((opt) => (
            <Button key={opt.id} type="button" size="sm" variant={voting.myVote?.optionId === opt.id ? "default" : "outline"} disabled={submitting} onClick={() => onSelect(opt)}>
              {opt.label}
            </Button>
          ))}
        </div>
      )}
    </>
  )
}

export function VotingBanner({ messageId, voting, onUpdated }: VotingBannerProps) {
  const { t } = useI18n()
  const [submitting, setSubmitting] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [pendingOpt, setPendingOpt] = useState<VotingOption | null>(null)
  const [comment, setComment] = useState("")

  if (!voting) return null
  const options = voting.options ?? []

  if (voting.response && options.length === 0) {
    return (
      <div className="mb-4 flex items-center gap-2 rounded-lg border bg-muted/30 px-4 py-2.5 text-sm" data-testid="voting-response-badge">
        <CheckCircle2 className="h-4 w-4 text-primary" />
        <span>{t("voting.receivedResponse", { response: voting.response })}</span>
      </div>
    )
  }

  if (voting.isOrganizer && voting.summary) {
    const refreshSummary = async () => {
      setRefreshing(true)
      try {
        const next = await api.getVotingSummary(messageId)
        onUpdated?.(next)
      } catch {
        toast.error(t("voting.refreshFailed"))
      } finally {
        setRefreshing(false)
      }
    }
    return <SummaryPanel summary={voting.summary} refreshing={refreshing} onRefresh={() => void refreshSummary()} />
  }

  if (options.length === 0) return null

  const castVote = async (opt: VotingOption, note: string) => {
    setSubmitting(true)
    try {
      const res = await api.submitMailVote({ messageId, optionId: opt.id, optionLabel: opt.label, comment: note.trim() || undefined })
      onUpdated?.({
        ...voting,
        myVote: { voterEmail: "", optionId: res.optionId, optionLabel: res.optionLabel, comment: res.comment, respondedAt: res.respondedAt },
      })
      toast.success(t("voting.voteSent", { option: res.optionLabel }))
      setPendingOpt(null)
      setComment("")
    } catch {
      toast.error(t("voting.voteFailed"))
    } finally {
      setSubmitting(false)
    }
  }

  const handleOptionClick = (opt: VotingOption) => {
    if (voting.sendBehavior === "auto" && !voting.allowComment) {
      void castVote(opt, "")
      return
    }
    setPendingOpt(opt)
  }

  return (
    <div className="mb-4 rounded-lg border bg-muted/30 p-4 space-y-2.5" data-testid="voting-action-bar">
      <VoteOptionBar voting={voting} submitting={submitting} onSelect={handleOptionClick} />
      <VoteConfirmDialog
        pendingOpt={pendingOpt}
        allowComment={Boolean(voting.allowComment)}
        maxCommentLength={voting.maxCommentLength ?? 500}
        comment={comment}
        submitting={submitting}
        onCommentChange={setComment}
        onClose={() => setPendingOpt(null)}
        onSend={(opt) => void castVote(opt, comment)}
      />
    </div>
  )
}
