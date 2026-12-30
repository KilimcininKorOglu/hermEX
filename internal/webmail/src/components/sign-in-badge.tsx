import type { CSSProperties, ReactNode } from "react"
import { useI18n } from "@/hooks/useI18n"
import { LoginPrefs } from "@/components/login-prefs"
import {
  type Branding,
  safeBrandingURL,
  safeHex,
  useBrandingContext,
} from "@/contexts/BrandingContext"
import "@/styles/badge.css"

export type { Branding }

const DARK_INK = "#151413"
const LIGHT_INK = "#ffffff"

function channel(v: number): number {
  const c = v / 255
  return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
}

function luminance(r: number, g: number, b: number): number {
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
}

function contrast(a: number, b: number): number {
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
}

export function inkFor(color: string): string {
  const m = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(color.trim())
  if (!m) return LIGHT_INK
  const hex = m[1].length === 3 ? [...m[1]].map((c) => c + c).join("") : m[1]
  const [r, g, b] = [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16))
  const band = luminance(r, g, b)
  return contrast(band, luminance(0x15, 0x14, 0x13)) > contrast(band, 1) ? DARK_INK : LIGHT_INK
}

function badgeStyle(branding: Branding | null): CSSProperties | undefined {
  if (!branding) return undefined
  const vars: Record<string, string> = {}
  const color = safeHex(branding.primary_color)
  if (color) {
    vars["--badge-brand"] = color
    vars["--badge-brand-ink"] = inkFor(color)
  }
  const bgColor = safeHex(branding.login_bg_color)
  if (bgColor) vars["--badge-panel-bg"] = bgColor
  const bgURL = safeBrandingURL(branding.login_bg_url)
  if (bgURL) vars["--badge-panel-image"] = `url("${bgURL}")`
  return Object.keys(vars).length > 0 ? (vars as CSSProperties) : undefined
}

export function useBranding(): Branding | null {
  return useBrandingContext()
}

export interface LoginFooterLabels {
  legalLinks: string
  privacy: string
  terms: string
  support: string
}

const DEFAULT_FOOTER_LABELS: LoginFooterLabels = {
  legalLinks: "Legal links",
  privacy: "Privacy",
  terms: "Terms",
  support: "Support",
}

function safeLegalLinks(branding: Branding | null) {
  const privacy = safeBrandingURL(branding?.privacy_url)
  const terms = safeBrandingURL(branding?.terms_url)
  const support = safeBrandingURL(branding?.support_url)
  return { privacy, terms, support, hasAny: Boolean(privacy || terms || support) }
}

export function LoginFooter({
  branding,
  appName,
  labels = DEFAULT_FOOTER_LABELS,
}: {
  branding: Branding | null
  appName: string
  labels?: LoginFooterLabels
}) {
  const links = safeLegalLinks(branding)
  return (
    <div className="badge-foot-wrap">
      <p className="badge-foot">{branding?.footer_text || appName}</p>
      {branding?.legal_notice && <p className="badge-legal">{branding.legal_notice}</p>}
      {links.hasAny && (
        <nav className="badge-legal-links" aria-label={labels.legalLinks}>
          {links.privacy && <a href={links.privacy} target="_blank" rel="noopener noreferrer">{labels.privacy}</a>}
          {links.terms && <a href={links.terms} target="_blank" rel="noopener noreferrer">{labels.terms}</a>}
          {links.support && <a href={links.support} target="_blank" rel="noopener noreferrer">{labels.support}</a>}
        </nav>
      )}
    </div>
  )
}

export function SignInBadge({
  branding,
  state,
  children,
}: {
  branding: Branding | null
  state?: "pending" | "refused"
  children: ReactNode
}) {
  const { t } = useI18n()
  const appName = branding?.app_name || "hermEX"
  const logoSrc = safeBrandingURL(branding?.logo_url) || "/favicon.svg"
  return (
    <div className="badge-page" style={badgeStyle(branding)}>
      <div className="badge-prefs">
        <LoginPrefs />
      </div>
      <main className="badge" data-state={state}>
        <div className="badge-band">
          <h1 className="badge-name">{appName}</h1>
          <span className="badge-slot" aria-hidden="true" />
          <span className="badge-door">
            {t("login.badgeRole")}
            <span className="badge-led" aria-hidden="true" />
          </span>
        </div>
        <div className="badge-body">
          <div className="badge-photo" aria-hidden="true">
            <img src={logoSrc} alt="" />
          </div>
          {children}
        </div>
      </main>
      <LoginFooter
        branding={branding}
        appName={appName}
        labels={{
          legalLinks: t("login.legalLinks"),
          privacy: t("login.privacyLink"),
          terms: t("login.termsLink"),
          support: t("login.supportLink"),
        }}
      />
    </div>
  )
}
