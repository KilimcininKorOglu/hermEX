import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react"
import { syncThemeColorMeta } from "@/utils/pwa"
import { useTheme } from "@/components/theme-provider"

export interface Branding {
  app_name: string
  logo_url?: string
  favicon_url?: string
  login_bg_url?: string
  login_bg_color?: string
  primary_color?: string
  accent_color?: string
  background_color?: string
  surface_color?: string
  text_color?: string
  sidebar_color?: string
  border_color?: string
  muted_color?: string
  sidebar_text_color?: string
  input_color?: string
  button_text_color?: string
  ring_color?: string
  login_card_color?: string
  dark_primary_color?: string
  dark_background_color?: string
  dark_surface_color?: string
  dark_text_color?: string
  dark_border_color?: string
  dark_muted_color?: string
  dark_sidebar_color?: string
  dark_sidebar_text_color?: string
  dark_input_color?: string
  dark_button_text_color?: string
  dark_ring_color?: string
  dark_login_card_color?: string
  border_radius?: string
  font_family?: string
  login_card_radius?: string
  login_card_shadow?: string
  button_style?: string
  logo_align?: string
  login_layout?: string
  logo_size?: string
  sidebar_logo_mode?: string
  footer_text?: string
  privacy_url?: string
  terms_url?: string
  support_url?: string
  legal_notice?: string
}

export const BRANDING_RADIUS_MAP: Record<string, string> = {
  none: "0px",
  sm: "0.25rem",
  md: "0.5rem",
  lg: "0.75rem",
  xl: "1rem",
}

export const BRANDING_FONT_MAP: Record<string, string> = {
  system: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif",
  inter: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
  "ibm-plex-sans": "'IBM Plex Sans', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
  "source-sans": "'Source Sans 3', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif",
  georgia: "Georgia, Cambria, 'Times New Roman', serif",
  mono: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
}

export const BRANDING_CARD_SHADOW_MAP: Record<string, string> = {
  none: "none",
  flat: "0 0 0 1px var(--badge-line)",
  soft: "0 4px 12px rgba(0, 0, 0, 0.08)",
  elevated: "0 12px 28px rgba(0, 0, 0, 0.14)",
}

export function safeToken(value: string | undefined, allow: Record<string, string>): string | undefined {
  if (!value) return undefined
  const key = value.trim().toLowerCase()
  return Object.prototype.hasOwnProperty.call(allow, key) ? allow[key] : undefined
}

export function safeEnum<T extends string>(value: string | undefined, allowed: readonly T[]): T | undefined {
  if (!value) return undefined
  const key = value.trim().toLowerCase()
  return (allowed as readonly string[]).includes(key) ? (key as T) : undefined
}

const BrandingContext = createContext<Branding | null>(null)
const HEX_COLOR_RE = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i

export function safeHex(value: string | undefined): string | undefined {
  if (!value) return undefined
  const clean = value.trim()
  return HEX_COLOR_RE.test(clean) ? clean.toLowerCase() : undefined
}

export function safeBrandingURL(value: string | undefined): string | undefined {
  if (!value) return undefined
  const clean = value.trim()
  if (clean.startsWith("/api/v1/branding/assets/")) return clean
  try {
    const parsed = new URL(clean)
    return parsed.protocol === "https:" && parsed.host && !parsed.username && !parsed.password ? clean : undefined
  } catch {
    return undefined
  }
}

const BRANDING_COLOR_KEYS = [
  "app_name", "logo_url", "favicon_url", "login_bg_url", "login_bg_color",
  "primary_color", "accent_color", "background_color", "surface_color",
  "text_color", "sidebar_color", "border_color", "muted_color",
  "sidebar_text_color", "input_color", "button_text_color", "ring_color",
  "login_card_color", "dark_primary_color", "dark_background_color",
  "dark_surface_color", "dark_text_color", "dark_border_color", "dark_muted_color",
  "dark_sidebar_color", "dark_sidebar_text_color", "dark_input_color",
  "dark_button_text_color", "dark_ring_color", "dark_login_card_color",
  "border_radius", "font_family", "login_card_radius", "login_card_shadow",
  "button_style", "logo_align", "login_layout", "logo_size", "sidebar_logo_mode",
  "footer_text", "privacy_url", "terms_url", "support_url", "legal_notice",
] as const

function hasAnyBranding(b: Branding | null): boolean {
  if (!b) return false
  return BRANDING_COLOR_KEYS.some((key) => Boolean(b[key]))
}

function syncFaviconLink(faviconURL: string | undefined): void {
  if (typeof document === "undefined") return
  const safe = safeBrandingURL(faviconURL) ?? "/favicon.svg"
  let link = document.querySelector<HTMLLinkElement>('link[rel="icon"]')
  if (!link) {
    link = document.createElement("link")
    link.rel = "icon"
    document.head.appendChild(link)
  }
  link.setAttribute("href", safe)
}

function setTokenIfHex(root: CSSStyleDeclaration, cssVars: string[], raw: string | undefined): void {
  const value = safeHex(raw)
  if (!value) return
  for (const name of cssVars) root.setProperty(name, value)
}

function themePaletteLight(branding: Branding) {
  return {
    primary: branding.primary_color,
    buttonText: branding.button_text_color,
    bg: branding.background_color,
    surface: branding.surface_color,
    fg: branding.text_color,
    border: branding.border_color,
    muted: branding.muted_color,
    sidebar: branding.sidebar_color,
    sidebarText: branding.sidebar_text_color,
    input: branding.input_color,
    ring: branding.ring_color,
  }
}

function themePaletteDark(branding: Branding) {
  return {
    primary: branding.dark_primary_color || branding.primary_color,
    buttonText: branding.dark_button_text_color,
    bg: branding.dark_background_color,
    surface: branding.dark_surface_color,
    fg: branding.dark_text_color,
    border: branding.dark_border_color,
    muted: branding.dark_muted_color,
    sidebar: branding.dark_sidebar_color || branding.sidebar_color,
    sidebarText: branding.dark_sidebar_text_color || branding.sidebar_text_color,
    input: branding.dark_input_color,
    ring: branding.dark_ring_color,
  }
}

function themeBrandingPalette(branding: Branding, resolvedTheme: "dark" | "light") {
  return resolvedTheme === "dark" ? themePaletteDark(branding) : themePaletteLight(branding)
}

function setTokenIfAllowed(root: CSSStyleDeclaration, cssVar: string, raw: string | undefined, allow: Record<string, string>): void {
  const val = safeToken(raw, allow)
  if (val) root.setProperty(cssVar, val)
}

function applyRootTokens(branding: Branding | null, resolvedTheme: "dark" | "light"): void {
  if (typeof document === "undefined") return
  const root = document.documentElement.style
  const keys = [
    "--color-primary", "--color-primary-foreground", "--color-accent",
    "--color-background", "--color-card", "--color-popover",
    "--color-foreground", "--color-card-foreground", "--color-popover-foreground",
    "--color-sidebar", "--color-sidebar-foreground", "--color-border",
    "--color-muted", "--color-input", "--color-ring", "--radius", "--font-sans",
  ]
  for (const key of keys) root.removeProperty(key)
  if (!branding) return
  const palette = themeBrandingPalette(branding, resolvedTheme)
  setTokenIfHex(root, ["--color-primary"], palette.primary)
  setTokenIfHex(root, ["--color-primary-foreground"], palette.buttonText)
  setTokenIfHex(root, ["--color-accent"], branding.accent_color)
  setTokenIfHex(root, ["--color-background"], palette.bg)
  setTokenIfHex(root, ["--color-card", "--color-popover"], palette.surface)
  setTokenIfHex(root, ["--color-foreground", "--color-card-foreground", "--color-popover-foreground"], palette.fg)
  setTokenIfHex(root, ["--color-sidebar"], palette.sidebar)
  setTokenIfHex(root, ["--color-sidebar-foreground"], palette.sidebarText)
  setTokenIfHex(root, ["--color-border"], palette.border)
  setTokenIfHex(root, ["--color-muted"], palette.muted)
  setTokenIfHex(root, ["--color-input"], palette.input)
  setTokenIfHex(root, ["--color-ring"], palette.ring)
  setTokenIfAllowed(root, "--radius", branding.border_radius, BRANDING_RADIUS_MAP)
  setTokenIfAllowed(root, "--font-sans", branding.font_family, BRANDING_FONT_MAP)
}

export function BrandingProvider({ children }: { children: ReactNode }) {
  const [branding, setBranding] = useState<Branding | null>(null)
  const { resolvedTheme } = useTheme()
  const host = typeof window !== "undefined" ? window.location.hostname.toLowerCase() : ""

  useEffect(() => {
    if (typeof window === "undefined") return
    let cancelled = false
    fetch(`${window.location.origin}/api/v1/branding?domain=${encodeURIComponent(host)}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((b: Branding | null) => {
        if (cancelled) return
        const next = hasAnyBranding(b) ? b : null
        setBranding(next)
        syncThemeColorMeta(next?.primary_color)
        syncFaviconLink(next?.favicon_url)
      })
      .catch(() => undefined)
    return () => {
      cancelled = true
    }
  }, [host])

  useEffect(() => {
    applyRootTokens(branding, resolvedTheme)
  }, [branding, resolvedTheme])

  const value = useMemo(() => branding, [branding])
  return <BrandingContext.Provider value={value}>{children}</BrandingContext.Provider>
}

export function useBrandingContext(): Branding | null {
  return useContext(BrandingContext)
}
