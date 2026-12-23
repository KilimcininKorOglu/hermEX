import { ShieldAlert, ShieldCheck, Lock } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { useI18n } from "@/hooks/useI18n"
import type { MailIRM, MailSensitivity } from "@/utils/api"

function escapeXML(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;")
}

function clampOpacity(opacity?: number): number {
  if (typeof opacity !== "number" || Number.isNaN(opacity)) {
    return 0.14
  }
  return Math.min(0.5, Math.max(0.05, opacity))
}

export function buildWatermarkSVGDataURL(text: string, opacity?: number): string {
  const safeText = escapeXML(text.trim() || "PROTECTED")
  const alpha = clampOpacity(opacity).toFixed(2)
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="180" viewBox="0 0 320 180">` +
    `<text x="160" y="96" text-anchor="middle" dominant-baseline="middle" ` +
    `transform="rotate(-24 160 96)" font-family="system-ui,sans-serif" font-size="14" ` +
    `font-weight="600" fill="#475569" fill-opacity="${alpha}">${safeText}</text>` +
    `</svg>`
  return `url("data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}")`
}

interface WatermarkOverlayProps {
  irm?: MailIRM | null
}

export function IrmWatermarkOverlay({ irm }: WatermarkOverlayProps) {
  if (!irm?.protected || !irm.watermarkEnabled || !irm.watermarkText) {
    return null
  }
  const bg = buildWatermarkSVGDataURL(irm.watermarkText, irm.watermarkOpacity)
  return (
    <div
      aria-hidden="true"
      data-testid="irm-watermark-overlay"
      className="pointer-events-none fixed-none absolute inset-0 z-10 select-none print:block"
      style={{
        backgroundImage: bg,
        backgroundRepeat: "repeat",
        backgroundSize: "320px 180px",
      }}
    />
  )
}

interface ProtectionBannerProps {
  irm: MailIRM
}

function restrictedBadges(irm: MailIRM, t: (key: string) => string): string[] {
  if (irm.isOwner) {
    return [t("irm.badgeOwner")]
  }
  const out: string[] = []
  if (!irm.forwardAllowed) out.push(t("irm.badgeNoForward"))
  if (!irm.replyAllowed) out.push(t("irm.badgeNoReply"))
  if (!irm.replyAllAllowed) out.push(t("irm.badgeNoReplyAll"))
  if (!irm.printAllowed) out.push(t("irm.badgeNoPrint"))
  if (!irm.extractAllowed) out.push(t("irm.badgeNoCopy"))
  if (!irm.exportAllowed) out.push(t("irm.badgeNoExport"))
  return out
}

export function IrmProtectionBanner({ irm }: ProtectionBannerProps) {
  const { t } = useI18n()
  if (!irm.protected) {
    return null
  }
  const expiredLocked = irm.expired && !irm.isOwner
  const badges = restrictedBadges(irm, t)
  const Icon = expiredLocked ? ShieldAlert : ShieldCheck

  return (
    <div
      data-testid="irm-protection-banner"
      className={
        expiredLocked
          ? "mb-4 flex flex-col gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm"
          : "mb-4 flex flex-col gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm"
      }
    >
      <div className="flex flex-wrap items-center gap-2">
        <Icon className="h-4 w-4 shrink-0" />
        <span className="font-medium">
          {expiredLocked ? t("irm.expiredTitle") : t("irm.protectedTitle")}
        </span>
        <Badge variant="outline">{irm.templateName}</Badge>
        {irm.contentExpiryDate ? (
          <span className="text-xs text-muted-foreground">
            {t("irm.expiresAt")} {irm.contentExpiryDate.slice(0, 10)}
          </span>
        ) : null}
      </div>
      {expiredLocked ? (
        <div className="flex items-center gap-2 text-xs text-destructive">
          <Lock className="h-3.5 w-3.5 shrink-0" />
          <span>{t("irm.expiredBody")}</span>
        </div>
      ) : (
        <div className="flex flex-wrap gap-1.5">
          {badges.map((label) => (
            <Badge key={label} variant="secondary" className="text-xs">
              {label}
            </Badge>
          ))}
        </div>
      )}
    </div>
  )
}

export function SensitivityBanner({ label }: { label: MailSensitivity }) {
  const { t } = useI18n()
  return (
    <div
      data-testid="sensitivity-label-banner"
      className="mb-4 flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-sm"
      style={{ borderColor: label.color }}
    >
      <ShieldCheck className="h-4 w-4 shrink-0" style={{ color: label.color }} />
      <span className="font-medium">{t("sensitivity.bannerTitle")}:</span>
      <Badge variant="outline" style={{ borderColor: label.color, color: label.color }}>
        {label.name}
      </Badge>
      {label.externalPolicy === "warn" && (
        <Badge variant="secondary" className="text-xs">{t("sensitivity.externalWarn")}</Badge>
      )}
      {label.externalPolicy === "block" && (
        <Badge variant="secondary" className="text-xs">{t("sensitivity.externalBlock")}</Badge>
      )}
      {label.autoEncryptMode !== "none" && (
        <Badge variant="secondary" className="text-xs">{t("sensitivity.autoEncrypt")}</Badge>
      )}
    </div>
  )
}

export function SensitivityWatermarkOverlay({ label }: { label?: MailSensitivity | null }) {
  if (!label?.watermarkEnabled || !label.watermarkText) {
    return null
  }
  const bg = buildWatermarkSVGDataURL(label.watermarkText, label.watermarkOpacity)
  return (
    <div
      aria-hidden="true"
      data-testid="sensitivity-watermark-overlay"
      className="pointer-events-none absolute inset-0 z-10 select-none print:block"
      style={{
        backgroundImage: bg,
        backgroundRepeat: "repeat",
        backgroundSize: "320px 180px",
      }}
    />
  )
}
