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
  dark_primary_color?: string
  dark_background_color?: string
  dark_surface_color?: string
  dark_text_color?: string
  footer_text?: string
  privacy_url?: string
  terms_url?: string
  support_url?: string
  legal_notice?: string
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

function hasAnyBranding(b: Branding | null): boolean {
  if (!b) return false
  return Boolean(
    b.app_name || b.logo_url || b.favicon_url || b.login_bg_url || b.login_bg_color ||
    b.primary_color || b.accent_color || b.background_color || b.surface_color ||
    b.text_color || b.sidebar_color || b.dark_primary_color || b.dark_background_color ||
    b.dark_surface_color || b.dark_text_color || b.footer_text ||
    b.privacy_url || b.terms_url || b.support_url || b.legal_notice
  )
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

function applyRootTokens(branding: Branding | null, resolvedTheme: "dark" | "light"): void {
  if (typeof document === "undefined") return
  const root = document.documentElement.style
  const keys = [
    "--color-primary",
    "--color-accent",
    "--color-background",
    "--color-card",
    "--color-popover",
    "--color-foreground",
    "--color-card-foreground",
    "--color-popover-foreground",
    "--color-sidebar",
  ]
  for (const key of keys) {
    root.removeProperty(key)
  }
  if (!branding) return
  const primary = safeHex(resolvedTheme === "dark" ? branding.dark_primary_color || branding.primary_color : branding.primary_color)
  const bg = safeHex(resolvedTheme === "dark" ? branding.dark_background_color : branding.background_color)
  const surface = safeHex(resolvedTheme === "dark" ? branding.dark_surface_color : branding.surface_color)
  const fg = safeHex(resolvedTheme === "dark" ? branding.dark_text_color : branding.text_color)
  const accent = safeHex(branding.accent_color)
  const sidebar = safeHex(branding.sidebar_color)
  if (primary) root.setProperty("--color-primary", primary)
  if (accent) root.setProperty("--color-accent", accent)
  if (bg) root.setProperty("--color-background", bg)
  if (surface) {
    root.setProperty("--color-card", surface)
    root.setProperty("--color-popover", surface)
  }
  if (fg) {
    root.setProperty("--color-foreground", fg)
    root.setProperty("--color-card-foreground", fg)
    root.setProperty("--color-popover-foreground", fg)
  }
  if (sidebar) root.setProperty("--color-sidebar", sidebar)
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
