import { useEffect, useMemo, useState } from "react"
import { AlertCircle, AlertTriangle, Info, ShieldAlert, Users, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { useI18n } from "@/hooks/useI18n"
import api, { type MailTipItem } from "@/utils/api"
import { cn } from "@/lib/utils"

const DEBOUNCE_MS = 300

export type TipSeverity = "error" | "warning" | "info"

export interface RenderedMailTip {
  key: string
  severity: TipSeverity
  address: string
  text: string
  detail?: string
}

function formatBytesMB(bytes: number): string {
  const mb = bytes / (1024 * 1024)
  return mb >= 1 ? `${mb.toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`
}

function normalizeTipRecipients(recipients: string[]): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const raw of recipients) {
    const clean = raw.trim()
    const key = clean.toLowerCase()
    if (!clean || seen.has(key)) continue
    seen.add(key)
    out.push(clean)
  }
  return out
}

export function useMailTips(sendingAs: string, recipients: string[]): {
  items: MailTipItem[]
  signature: string
} {
  const normalized = useMemo(() => normalizeTipRecipients(recipients), [recipients])
  const signature = useMemo(() => `${sendingAs.toLowerCase()}|${normalized.join(",")}`, [sendingAs, normalized])
  const [items, setItems] = useState<MailTipItem[]>([])

  useEffect(() => {
    if (normalized.length === 0) {
      setItems([])
      return
    }
    let cancelled = false
    const timer = window.setTimeout(() => {
      api.getMailTips(sendingAs, normalized)
        .then((res) => {
          if (!cancelled) setItems(res.items ?? [])
        })
        .catch(() => {
          if (!cancelled) setItems([])
        })
    }, DEBOUNCE_MS)
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [sendingAs, normalized, signature])

  return { items, signature }
}

function pushDeliveryAndSizeTips(
  out: RenderedMailTip[],
  item: MailTipItem,
  attachmentBytes: number,
  t: (key: string, params?: Record<string, string>) => string,
) {
  const addr = item.email_address
  if (item.delivery_restricted) {
    out.push({ key: `${addr}:restricted`, severity: "error", address: addr, text: t("compose.mailTips.deliveryRestricted", { address: addr }) })
  }
  if (item.mailbox_full) {
    out.push({ key: `${addr}:full`, severity: "error", address: addr, text: t("compose.mailTips.mailboxFull", { address: addr }) })
  }
  if (item.max_message_size && attachmentBytes > item.max_message_size) {
    out.push({
      key: `${addr}:size`,
      severity: "error",
      address: addr,
      text: t("compose.mailTips.maxMessageSize", {
        address: addr,
        limit: formatBytesMB(item.max_message_size),
      }),
    })
  }
}

function pushContextAndGroupTips(
  out: RenderedMailTip[],
  item: MailTipItem,
  t: (key: string, params?: Record<string, string>) => string,
) {
  const addr = item.email_address
  if (item.out_of_office?.message) {
    out.push({ key: `${addr}:oof`, severity: "info", address: addr, text: t("compose.mailTips.outOfOffice", { address: addr }), detail: item.out_of_office.message })
  }
  if (item.is_moderated) {
    out.push({ key: `${addr}:mod`, severity: "warning", address: addr, text: t("compose.mailTips.moderated", { address: addr }) })
  }
  if (item.custom_mail_tip) {
    out.push({ key: `${addr}:custom`, severity: "info", address: addr, text: t("compose.mailTips.customTip", { address: addr }), detail: item.custom_mail_tip })
  }
  const totalMembers = item.total_member_count ?? 0
  if (totalMembers > 1) {
    out.push({ key: `${addr}:members`, severity: "info", address: addr, text: t("compose.mailTips.memberCount", { address: addr, count: String(totalMembers) }) })
  }
  const extMembers = item.external_member_count ?? 0
  if (extMembers > 0 && item.scope === 2) {
    out.push({ key: `${addr}:extmembers`, severity: "warning", address: addr, text: t("compose.mailTips.externalMemberCount", { address: addr, count: String(extMembers) }) })
  }
}

function buildItemTips(
  item: MailTipItem,
  attachmentBytes: number,
  t: (key: string, params?: Record<string, string>) => string,
): RenderedMailTip[] {
  const out: RenderedMailTip[] = []
  const addr = item.email_address
  if (item.invalid_recipient) {
    out.push({ key: `${addr}:invalid`, severity: "error", address: addr, text: t("compose.mailTips.invalidRecipient", { address: addr }) })
    return out
  }
  pushDeliveryAndSizeTips(out, item, attachmentBytes, t)
  pushContextAndGroupTips(out, item, t)
  return out
}

function severityIcon(severity: TipSeverity) {
  if (severity === "error") return <AlertCircle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
  if (severity === "warning") return <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
  return <Info className="h-3.5 w-3.5 mt-0.5 shrink-0" />
}

export function MailTipsBanner({
  items,
  signature,
  attachmentBytes,
}: {
  items: MailTipItem[]
  signature: string
  attachmentBytes: number
}) {
  const { t } = useI18n()
  const [dismissedSig, setDismissedSig] = useState<string | null>(null)

  const tips = useMemo(() => {
    const out: RenderedMailTip[] = []
    for (const item of items) {
      out.push(...buildItemTips(item, attachmentBytes, t))
    }
    return out
  }, [items, attachmentBytes, t])

  if (tips.length === 0 || dismissedSig === signature) return null

  const hasError = tips.some((tip) => tip.severity === "error")
  const hasWarn = tips.some((tip) => tip.severity === "warning")
  const tone = hasError
    ? "border-destructive/40 bg-destructive/10 text-destructive"
    : hasWarn
      ? "border-amber-500/40 bg-amber-50 text-amber-900 dark:bg-amber-950/40 dark:text-amber-200"
      : "border-sky-500/30 bg-sky-50 text-sky-900 dark:bg-sky-950/40 dark:text-sky-200"

  return (
    <div
      role="status"
      aria-label={t("compose.mailTips.ariaLabel")}
      className={cn("rounded-md border px-3 py-2 text-xs space-y-1.5", tone)}
    >
      <div className="flex items-start justify-between gap-2">
        <div className="space-y-1 flex-1 min-w-0">
          {tips.map((tip) => (
            <div key={tip.key} className="flex items-start gap-1.5">
              {tip.key.endsWith(":members") ? (
                <Users className="h-3.5 w-3.5 mt-0.5 shrink-0" />
              ) : tip.key.endsWith(":mod") ? (
                <ShieldAlert className="h-3.5 w-3.5 mt-0.5 shrink-0" />
              ) : (
                severityIcon(tip.severity)
              )}
              <div className="min-w-0 break-words">
                <span className="font-medium">{tip.text}</span>
                {tip.detail && (
                  <span className="ml-1.5 opacity-90 whitespace-pre-wrap">{tip.detail}</span>
                )}
              </div>
            </div>
          ))}
        </div>
        <Button
          type="button"
          variant="ghost"
          size="icon"
          className="h-5 w-5 shrink-0"
          aria-label={t("compose.mailTips.dismiss")}
          onClick={() => setDismissedSig(signature)}
        >
          <X className="h-3.5 w-3.5" />
        </Button>
      </div>
    </div>
  )
}
