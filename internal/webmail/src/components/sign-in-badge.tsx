import type { CSSProperties, ReactNode } from "react"
import { useI18n } from "@/hooks/useI18n"
import { LoginPrefs } from "@/components/login-prefs"
import { useTheme } from "@/components/theme-provider"
import {
  BRANDING_CARD_SHADOW_MAP,
  BRANDING_FONT_MAP,
  BRANDING_RADIUS_MAP,
  type Branding,
  safeBrandingURL,
  safeEnum,
  safeHex,
  safeToken,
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

function pickThemeColor(isDark: boolean, darkVal?: string, lightVal?: string): string | undefined {
  return safeHex(isDark ? darkVal || lightVal : lightVal)
}

function setHexVar(vars: Record<string, string>, name: string, val: string | undefined): void {
  if (val) vars[name] = val
}

function applyBadgeColors(vars: Record<string, string>, branding: Branding, isDark: boolean): void {
  const primary = pickThemeColor(isDark, branding.dark_primary_color, branding.primary_color)
  if (primary) {
    vars["--badge-brand"] = primary
    const btnInk = pickThemeColor(isDark, branding.dark_button_text_color, branding.button_text_color)
    vars["--badge-brand-ink"] = btnInk || inkFor(primary)
  }
  setHexVar(vars, "--badge-panel-bg", safeHex(branding.login_bg_color))
  setHexVar(vars, "--badge-card-bg", pickThemeColor(isDark, branding.dark_login_card_color, branding.login_card_color))
  setHexVar(vars, "--badge-line", pickThemeColor(isDark, branding.dark_border_color, branding.border_color))
  setHexVar(vars, "--badge-input", pickThemeColor(isDark, branding.dark_input_color, branding.input_color))
}

function applyBadgeTokens(vars: Record<string, string>, branding: Branding): void {
  const bgURL = safeBrandingURL(branding.login_bg_url)
  if (bgURL) vars["--badge-panel-image"] = `url("${bgURL}")`
  const cardRadius = safeToken(branding.login_card_radius, BRANDING_RADIUS_MAP)
  if (cardRadius) vars["--badge-card-radius"] = cardRadius
  const fieldRadius = safeToken(branding.border_radius, BRANDING_RADIUS_MAP)
  if (fieldRadius) vars["--badge-radius"] = fieldRadius
  const cardShadow = safeToken(branding.login_card_shadow, BRANDING_CARD_SHADOW_MAP)
  if (cardShadow) vars["--badge-card-shadow"] = cardShadow
  const font = safeToken(branding.font_family, BRANDING_FONT_MAP)
  if (font) vars["--badge-font"] = font
}

function badgeStyle(branding: Branding | null, isDark: boolean): CSSProperties | undefined {
  if (!branding) return undefined
  const vars: Record<string, string> = {}
  applyBadgeColors(vars, branding, isDark)
  applyBadgeTokens(vars, branding)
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

function badgeLayoutAttrs(branding: Branding | null) {
  return {
    layout: safeEnum(branding?.login_layout, ["centered", "split"] as const) ?? "split",
    logoAlign: safeEnum(branding?.logo_align, ["left", "center", "right"] as const) ?? "left",
    logoSize: safeEnum(branding?.logo_size, ["sm", "md", "lg"] as const) ?? "md",
    buttonStyle: safeEnum(branding?.button_style, ["solid", "outline"] as const) ?? "solid",
  }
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
  const { resolvedTheme } = useTheme()
  const appName = branding?.app_name || "hermEX"
  const logoSrc = safeBrandingURL(branding?.logo_url) || "/favicon.svg"
  const attrs = badgeLayoutAttrs(branding)
  return (
    <div
      className="badge-page"
      data-layout={attrs.layout}
      data-logo-align={attrs.logoAlign}
      data-logo-size={attrs.logoSize}
      data-button-style={attrs.buttonStyle}
      style={badgeStyle(branding, resolvedTheme === "dark")}
    >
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
