import { createContext, useContext, useEffect, useRef, useState } from "react"
import { toast } from "sonner"
import { getCookie, setCookie } from "@/utils/cookies"
import { applyHighContrast } from "@/utils/displayPrefs"
import { useI18n } from "@/hooks/useI18n"
import api from "@/utils/api"

export type Theme = "dark" | "light" | "system"

// isTheme reports whether a stored value names a theme.
export function isTheme(value: unknown): value is Theme {
  return value === "dark" || value === "light" || value === "system"
}

type ThemeProviderProps = {
  children: React.ReactNode
  defaultTheme?: Theme
  storageKey?: string
  contrastKey?: string
}

type ThemeProviderState = {
  theme: Theme
  // setTheme applies and stores a theme.
  setTheme: (theme: Theme) => void
  // applyStoredTheme applies the theme read from the users record without storing it again.
  applyStoredTheme: (theme: Theme) => void
  resolvedTheme: "dark" | "light"
  highContrast: boolean
  setHighContrast: (on: boolean) => void
  applyStoredHighContrast: (on: boolean) => void
}

const initialState: ThemeProviderState = {
  theme: "system",
  setTheme: () => null,
  applyStoredTheme: () => null,
  resolvedTheme: "light",
  highContrast: false,
  setHighContrast: () => null,
  applyStoredHighContrast: () => null,
}

const ThemeProviderContext = createContext<ThemeProviderState>(initialState)

export function ThemeProvider({
  children,
  defaultTheme = "system",
  storageKey = "webmail-theme",
  contrastKey = "webmail-contrast",
  ...props
}: ThemeProviderProps) {
  const { t } = useI18n()
  // Cookies cache the first render so the login page never flashes; the shared
  // users record is authoritative once the session loads.
  const [theme, setThemeState] = useState<Theme>(() => {
    const c = getCookie(storageKey)
    return isTheme(c) ? c : defaultTheme
  })
  const [highContrast, setHighContrastState] = useState<boolean>(() => {
    return getCookie(contrastKey) === "high"
  })
  const [resolvedTheme, setResolvedTheme] = useState<"dark" | "light">("light")
  const saves = useRef(0)
  const contrastSaves = useRef(0)

  useEffect(() => {
    const root = window.document.documentElement
    root.classList.remove("light", "dark")

    let resolved: "dark" | "light"
    if (theme === "system") {
      resolved = window.matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light"
    } else {
      resolved = theme
    }

    root.classList.add(resolved)
    setResolvedTheme(resolved)
  }, [theme])

  useEffect(() => {
    applyHighContrast(highContrast)
  }, [highContrast])

  const applyStoredTheme = (next: Theme) => {
    setCookie(storageKey, next)
    setThemeState(next)
  }

  const applyStoredHighContrast = (next: boolean) => {
    setCookie(contrastKey, next ? "high" : "normal")
    setHighContrastState(next)
    applyHighContrast(next)
  }

  const value = {
    theme,
    applyStoredTheme,
    setTheme: (next: Theme) => {
      const prev = theme
      const seq = ++saves.current
      applyStoredTheme(next)
      api.setUserPrefs({ theme: next }).catch(() => {
        if (seq === saves.current) applyStoredTheme(prev)
        toast.error(t("settings.settingSaveFailed"))
      })
    },
    resolvedTheme,
    highContrast,
    applyStoredHighContrast,
    setHighContrast: (next: boolean) => {
      const prev = highContrast
      const seq = ++contrastSaves.current
      applyStoredHighContrast(next)
      api.setUserPrefs({ high_contrast: next }).catch(() => {
        if (seq === contrastSaves.current) applyStoredHighContrast(prev)
        toast.error(t("settings.settingSaveFailed"))
      })
    },
  }

  return (
    <ThemeProviderContext.Provider {...props} value={value}>
      {children}
    </ThemeProviderContext.Provider>
  )
}

export const useTheme = () => {
  const context = useContext(ThemeProviderContext)
  if (context === undefined)
    throw new Error("useTheme must be used within a ThemeProvider")
  return context
}
