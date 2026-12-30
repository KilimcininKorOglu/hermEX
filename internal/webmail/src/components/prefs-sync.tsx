import { useEffect, useRef } from "react"
import { useAuth } from "@/contexts/AuthContext"
import { useI18n } from "@/hooks/useI18n"
import { isTheme, useTheme, type Theme } from "@/components/theme-provider"
import api, { type AppearanceSettings, type UserPrefs } from "@/utils/api"
import { getCookie, setCookie } from "@/utils/cookies"
import { describeError } from "@/utils/errorlog"
import { SUPPORTED_LOCALES } from "@/utils/locale"
import { setShortcutMode, setShortcutProfile, type ShortcutMode, type ShortcutProfile } from "@/utils/shortcutMode"
import { applyIconSet } from "@/utils/iconSet"
import { setMailColumns } from "@/utils/mailListColumns"
import { applyUnreadBorder, applySmartDarkMail } from "@/utils/displayPrefs"

// WELCOME_COOKIE caches a dismissed welcome banner; the users record stores it.
export const WELCOME_COOKIE = "hermex-welcome-dismissed"

// mirrorAppearance applies the appearance record's app-wide parts: the shortcut
// mode, the icon set, the message-list columns and the unread border.
function mirrorAppearance(s: AppearanceSettings) {
  if (s.shortcutMode) setShortcutMode(s.shortcutMode as ShortcutMode)
  if (s.shortcutProfile) setShortcutProfile(s.shortcutProfile as ShortcutProfile)
  if (s.iconSet) applyIconSet(s.iconSet)
  if (s.mailListColumns) setMailColumns(s.mailListColumns)
  applyUnreadBorder(s.unreadBorder)
  applySmartDarkMail(s.smartDarkMail !== false)
}

// StoredPrefs are the preferences /auth/me read from the users record.
export interface StoredPrefs {
  theme?: string
  locale?: string
  showWelcomeBanner?: boolean
  highContrast?: boolean
}

// BrowserChoices are the choices this browser's cookies cached before the users
// record stored them.
export interface BrowserChoices {
  theme: string | null
  locale: string | null
  bannerDismissed: boolean
  highContrast: boolean
}

// readBrowserChoices reads the cookies the preferences were cached in.
function readBrowserChoices(): BrowserChoices {
  return {
    theme: getCookie("webmail-theme"),
    locale: getCookie("hermex-language"),
    bannerDismissed: getCookie(WELCOME_COOKIE) === "1",
    highContrast: getCookie("webmail-contrast") === "high",
  }
}

function adoptThemeIfUnset(stored: StoredPrefs, browser: BrowserChoices, appearanceTheme: string | undefined): Theme | undefined {
  const oldTheme = isTheme(appearanceTheme) ? appearanceTheme : browser.theme
  if (!isTheme(stored.theme) && isTheme(oldTheme)) return oldTheme
  return undefined
}

function adoptLocaleIfUnset(stored: StoredPrefs, browser: BrowserChoices): string | undefined {
  if (!stored.locale && browser.locale && SUPPORTED_LOCALES.includes(browser.locale)) return browser.locale
  return undefined
}

// adoptions lists the choices this browser made before the users record stored
// them: the theme from the old appearance record or the cookie, the language and
// a dismissed banner from their cookies. The record wins wherever it holds one.
export function adoptions(stored: StoredPrefs, browser: BrowserChoices, appearanceTheme: string | undefined): Partial<UserPrefs> {
  const out: Partial<UserPrefs> = {}
  const theme = adoptThemeIfUnset(stored, browser, appearanceTheme)
  const locale = adoptLocaleIfUnset(stored, browser)
  if (theme) out.theme = theme
  if (locale) out.locale = locale
  if (stored.showWelcomeBanner !== false && browser.bannerDismissed) out.show_welcome_banner = false
  if (stored.highContrast !== true && browser.highContrast) out.high_contrast = true
  return out
}

// loadAppearance reads the appearance record and applies its app-wide parts,
// reporting a failed read and answering null for it.
function loadAppearance(): Promise<AppearanceSettings | null> {
  return api.getAppearanceSettings().then(
    (s) => {
      mirrorAppearance(s)
      return s
    },
    (err) => {
      console.error("appearance settings:", describeError(err))
      return null
    },
  )
}

// syncTarget returns the account whose preferences still need applying, or null
// when nobody is fully signed in or this account was already synced.
function syncTarget(isAuthenticated: boolean, user: { email?: string; secondFactorRequired?: boolean } | null | undefined, synced: string | null): string | null {
  if (!isAuthenticated || !user?.email || user.secondFactorRequired) return null
  return synced === user.email ? null : user.email
}

function hasValidStoredLocale(stored: StoredPrefs, browser: BrowserChoices): boolean {
  return Boolean(stored.locale) || !adoptions(stored, browser, undefined).locale
}

// applyStored applies the users record's theme, language and banner state. A
// language this browser chose before the record stored one is left for the
// adoption to write, so the page does not flip to the browser default first.
function applyStored(
  stored: StoredPrefs,
  browser: BrowserChoices,
  applyStoredTheme: (theme: Theme) => void,
  applyStoredLocale: (locale: string) => void,
  applyStoredHighContrast: (on: boolean) => void,
) {
  if (isTheme(stored.theme)) applyStoredTheme(stored.theme)
  if (typeof stored.highContrast === "boolean") applyStoredHighContrast(stored.highContrast)
  if (hasValidStoredLocale(stored, browser)) applyStoredLocale(stored.locale ?? "")
  if (stored.showWelcomeBanner === false) setCookie(WELCOME_COOKIE, "1")
}

// PrefsSync applies the signed-in user's stored preferences once per sign-in:
// the theme, high contrast, and language from the users record the admin panel
// shares, and the app-wide parts of the appearance record. A choice this browser
// made before the record stored it is written to the record once.
export function PrefsSync() {
  const { user, isAuthenticated, updatePrefs } = useAuth()
  const { applyStoredTheme, applyStoredHighContrast } = useTheme()
  const { applyStoredLocale } = useI18n()
  const synced = useRef<string | null>(null)

  useEffect(() => {
    if (!isAuthenticated) synced.current = null
    const email = syncTarget(isAuthenticated, user, synced.current)
    if (!email || !user) return
    synced.current = email
    const stored: StoredPrefs = {
      theme: user.theme,
      locale: user.locale,
      showWelcomeBanner: user.showWelcomeBanner,
      highContrast: user.highContrast,
    }
    // Read the cookies before the stored values overwrite them.
    const browser = readBrowserChoices()
    applyStored(stored, browser, applyStoredTheme, applyStoredLocale, applyStoredHighContrast)
    loadAppearance()
      .then((s) => {
        const adopt = adoptions(stored, browser, s?.theme)
        if (Object.keys(adopt).length === 0) return
        return api.setUserPrefs(adopt).then((p) => {
          if (isTheme(p.theme)) applyStoredTheme(p.theme)
          if (typeof p.high_contrast === "boolean") applyStoredHighContrast(p.high_contrast)
          applyStoredLocale(p.locale)
          updatePrefs({
            theme: p.theme,
            locale: p.locale,
            showWelcomeBanner: p.show_welcome_banner,
            highContrast: p.high_contrast,
          })
        })
      })
      .catch((err) => console.error("adopting the stored preferences:", describeError(err)))
  }, [isAuthenticated, user, applyStoredTheme, applyStoredHighContrast, applyStoredLocale, updatePrefs])

  return null
}
