import { useState } from "react"
import {
  Building2,
  CalendarPlus,
  Check,
  Copy,
  ExternalLink,
  EyeOff,
  Package,
  Plane,
  Receipt,
  ShieldAlert,
  ShieldCheck,
  Ticket,
  type LucideIcon,
} from "lucide-react"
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
import { useI18n } from "@/hooks/useI18n"
import api, {
  type MailStructuredCards,
  type StructuredCard,
  type StructuredCardAction,
  type StructuredCardCalendar,
  type StructuredCardType,
} from "@/utils/api"

const CARD_ICONS: Record<StructuredCardType, LucideIcon> = {
  flight: Plane,
  lodging: Building2,
  parcel: Package,
  event: Ticket,
  invoice: Receipt,
}

function defaultActionLabel(t: (key: string) => string, kind: string): string {
  switch (kind) {
    case "checkin":
      return t("emailDetail.cardActionCheckIn")
    case "track":
      return t("emailDetail.cardActionTrack")
    case "pay":
      return t("emailDetail.cardActionPay")
    default:
      return t("emailDetail.cardActionView")
  }
}

function formatCardStatus(status: string): string {
  return status.replace(/([a-z])([A-Z])/g, "$1 $2")
}

function isSafeExternalHTTPS(raw: string): boolean {
  try {
    const u = new URL(raw)
    return u.protocol === "https:" && u.username === "" && u.password === "" && u.hostname !== ""
  } catch {
    return false
  }
}

function CardAuthBadge({ authVerified }: { authVerified: boolean }) {
  const { t } = useI18n()
  if (authVerified) {
    return (
      <Badge variant="outline" className="gap-1 border-emerald-500/40 text-emerald-700 dark:text-emerald-300">
        <ShieldCheck className="h-3 w-3" />
        {t("emailDetail.cardAuthVerified")}
      </Badge>
    )
  }
  return (
    <Badge variant="outline" className="gap-1 border-amber-500/50 text-amber-800 dark:text-amber-300">
      <ShieldAlert className="h-3 w-3" />
      {t("emailDetail.cardAuthUnverified")}
    </Badge>
  )
}

function CardActionButtons({
  card,
  authVerified,
  allowExternalActions,
  copied,
  addingCal,
  addedCal,
  onCopy,
  onAddCalendar,
  onActionClick,
}: {
  card: StructuredCard
  authVerified: boolean
  allowExternalActions: boolean
  copied: boolean
  addingCal: boolean
  addedCal: boolean
  onCopy: () => void
  onAddCalendar: (cal: StructuredCardCalendar) => void
  onActionClick: (action: StructuredCardAction) => void
}) {
  const { t } = useI18n()
  return (
    <div className="mt-3 flex flex-wrap items-center gap-2 border-t pt-3">
      {card.code && (
        <Button variant="outline" size="sm" onClick={onCopy} className="gap-1.5">
          {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
          <span>
            {card.codeKey ? `${t(`emailDetail.cardCode_${card.codeKey}`)}: ` : ""}
            <span className="font-mono">{card.code}</span>
          </span>
        </Button>
      )}
      {card.calendar && (
        <Button variant="outline" size="sm" disabled={addingCal || addedCal} onClick={() => onAddCalendar(card.calendar!)} className="gap-1.5">
          {addedCal ? <Check className="h-3.5 w-3.5" /> : <CalendarPlus className="h-3.5 w-3.5" />}
          <span>{addedCal ? t("emailDetail.cardAddedToCalendar") : t("emailDetail.cardAddToCalendar")}</span>
        </Button>
      )}
      {allowExternalActions && card.actions?.map((act) => (
        <Button key={act.url} variant={authVerified ? "default" : "outline"} size="sm" onClick={() => onActionClick(act)} className="gap-1.5">
          <span>{act.label || defaultActionLabel(t, act.kind)}</span>
          <span className="text-[11px] opacity-80">({act.domain})</span>
          <ExternalLink className="h-3 w-3" />
        </Button>
      ))}
    </div>
  )
}

function StructuredCardItem({
  card,
  authVerified,
  allowExternalActions,
  onConfirmExternal,
}: {
  card: StructuredCard
  authVerified: boolean
  allowExternalActions: boolean
  onConfirmExternal: (action: StructuredCardAction) => void
}) {
  const { t } = useI18n()
  const [copied, setCopied] = useState(false)
  const [addingCal, setAddingCal] = useState(false)
  const [addedCal, setAddedCal] = useState(false)
  const Icon = CARD_ICONS[card.type] ?? Receipt

  const handleCopy = async () => {
    if (!card.code) return
    try {
      await navigator.clipboard.writeText(card.code)
      setCopied(true)
      toast.success(t("emailDetail.cardCopied"))
      setTimeout(() => setCopied(false), 1800)
    } catch {
      toast.error(t("emailDetail.cardCopyFailed"))
    }
  }

  const handleAddCalendar = async (cal: StructuredCardCalendar) => {
    if (addingCal || addedCal) return
    setAddingCal(true)
    try {
      await api.createCalendarEvent({
        summary: cal.summary,
        start: cal.start,
        end: cal.end || undefined,
        location: cal.location || undefined,
        description: cal.description || undefined,
        allDay: cal.allDay,
      })
      setAddedCal(true)
      toast.success(t("emailDetail.cardAddedToCalendar"))
    } catch {
      toast.error(t("emailDetail.cardCalendarFailed"))
    } finally {
      setAddingCal(false)
    }
  }

  const handleActionClick = (action: StructuredCardAction) => {
    if (!isSafeExternalHTTPS(action.url)) return
    if (!authVerified) {
      onConfirmExternal(action)
      return
    }
    window.open(action.url, "_blank", "noopener,noreferrer")
  }

  return (
    <div className="rounded-lg border bg-muted/30 p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-primary/10 text-primary">
            <Icon className="h-4 w-4" />
          </div>
          <div className="min-w-0">
            <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
              {t(`emailDetail.cardType_${card.type}`)}
            </div>
            <div className="truncate font-semibold">{card.title}</div>
            {card.subtitle && <div className="truncate text-xs text-muted-foreground">{card.subtitle}</div>}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {card.status && <Badge variant="secondary" className="text-xs">{formatCardStatus(card.status)}</Badge>}
          <CardAuthBadge authVerified={authVerified} />
        </div>
      </div>

      {card.fields && card.fields.length > 0 && (
        <dl className="mt-3 grid grid-cols-1 gap-x-4 gap-y-2 border-t pt-3 text-xs sm:grid-cols-2 lg:grid-cols-3">
          {card.fields.map((f) => (
            <div key={`${f.key}-${f.value}`} className="min-w-0">
              <dt className="text-muted-foreground">{t(`emailDetail.cardField_${f.key}`)}</dt>
              <dd className="truncate font-medium">{f.value}</dd>
            </div>
          ))}
        </dl>
      )}

      <CardActionButtons
        card={card}
        authVerified={authVerified}
        allowExternalActions={allowExternalActions}
        copied={copied}
        addingCal={addingCal}
        addedCal={addedCal}
        onCopy={() => void handleCopy()}
        onAddCalendar={(cal) => void handleAddCalendar(cal)}
        onActionClick={handleActionClick}
      />
    </div>
  )
}

export function StructuredCards({ info }: { info?: MailStructuredCards }) {
  const { t } = useI18n()
  const [hidden, setHidden] = useState(false)
  const [pendingAction, setPendingAction] = useState<StructuredCardAction | null>(null)

  if (!info || !info.cards || info.cards.length === 0) return null

  if (hidden) {
    return (
      <div className="mb-4">
        <Button variant="ghost" size="sm" onClick={() => setHidden(false)}>
          {t("emailDetail.cardShowSummary")}
        </Button>
      </div>
    )
  }

  return (
    <div className="mb-4 space-y-2.5" data-testid="structured-cards">
      <div className="flex items-center justify-between text-xs text-muted-foreground">
        <span>{t("emailDetail.cardSectionTitle")}</span>
        <Button variant="ghost" size="sm" className="h-7 gap-1 px-2 text-xs" onClick={() => setHidden(true)}>
          <EyeOff className="h-3 w-3" />
          {t("emailDetail.cardHide")}
        </Button>
      </div>
      {!info.authVerified && (
        <div
          role="note"
          className="flex items-start gap-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-100"
        >
          <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{t("emailDetail.cardUnverifiedWarning")}</span>
        </div>
      )}
      <div className="space-y-2.5">
        {info.cards.map((card, idx) => (
          <StructuredCardItem
            key={`${card.type}-${card.code || card.title}-${idx}`}
            card={card}
            authVerified={info.authVerified}
            allowExternalActions={info.allowExternalActions}
            onConfirmExternal={setPendingAction}
          />
        ))}
      </div>
      <Dialog open={pendingAction !== null} onOpenChange={(open) => { if (!open) setPendingAction(null) }}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("emailDetail.cardExternalConfirmTitle")}</DialogTitle>
            <DialogDescription>
              {t("emailDetail.cardExternalConfirmBody", { domain: pendingAction?.domain ?? "" })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setPendingAction(null)}>
              {t("common.cancel")}
            </Button>
            <Button
              onClick={() => {
                if (pendingAction && isSafeExternalHTTPS(pendingAction.url)) {
                  window.open(pendingAction.url, "_blank", "noopener,noreferrer")
                }
                setPendingAction(null)
              }}
            >
              {t("emailDetail.cardExternalConfirmOpen")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
