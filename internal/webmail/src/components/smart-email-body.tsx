import { useEffect, useMemo, useState } from "react"
import { Moon, Sun } from "lucide-react"
import { useTheme } from "@/components/theme-provider"
import { Button } from "@/components/ui/button"
import { useI18n } from "@/hooks/useI18n"
import api from "@/utils/api"
import { transformEmailHTMLForDarkMode } from "@/utils/darkModeEmail"
import { sanitizeEmailBody } from "@/utils/sanitize"
import { cn } from "@/lib/utils"

interface SmartEmailBodyProps {
  content: string
  blockRemote: boolean
  className?: string
  showBlockedNotice?: boolean
  onShowImages?: () => void
  isPlainText?: boolean
}

// SmartEmailBody sanitizes email HTML and applies WCAG 2.2 AA smart dark-mode
// color adaptation when the UI is dark and smartDarkMail is enabled, while
// letting readers temporarily switch back to original light rendering per email.
export function SmartEmailBody({
  content,
  blockRemote,
  className,
  showBlockedNotice = false,
  onShowImages,
  isPlainText = false,
}: SmartEmailBodyProps) {
  const { t } = useI18n()
  const { resolvedTheme } = useTheme()
  const [smartEnabled, setSmartEnabled] = useState(true)
  const [forceOriginal, setForceOriginal] = useState(false)

  useEffect(() => {
    const sync = () => {
      api.getAppearanceSettings()
        .then((s) => setSmartEnabled(s.smartDarkMail !== false))
        .catch(() => undefined)
    }
    sync()
    document.addEventListener("appearance-changed", sync)
    return () => document.removeEventListener("appearance-changed", sync)
  }, [])

  useEffect(() => {
    setForceOriginal(false)
  }, [content])

  const sanitized = useMemo(() => sanitizeEmailBody(content, blockRemote), [content, blockRemote])
  const darkActive = resolvedTheme === "dark" && smartEnabled && !isPlainText && !forceOriginal
  const adapted = useMemo(() => {
    if (!darkActive) return { html: sanitized.html, transformed: false }
    return transformEmailHTMLForDarkMode(sanitized.html)
  }, [darkActive, sanitized.html])

  const showToggle = resolvedTheme === "dark" && smartEnabled && !isPlainText

  return (
    <div className="space-y-3">
      {showBlockedNotice && sanitized.blockedRemote && blockRemote && onShowImages && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-400 bg-amber-50 px-3 py-2 text-sm text-amber-950 dark:border-amber-600 dark:bg-amber-950 dark:text-amber-100"
        >
          <span>{t("emailDetail.imagesBlocked")}</span>
          <Button type="button" variant="outline" size="sm" onClick={onShowImages}>
            {t("emailDetail.showImages")}
          </Button>
        </div>
      )}
      {showToggle && (
        <div className="flex justify-end">
          <Button
            type="button"
            variant="ghost"
            size="sm"
            aria-pressed={forceOriginal}
            onClick={() => setForceOriginal((v) => !v)}
            className="h-8 gap-1.5 text-xs"
          >
            {forceOriginal ? <Moon className="h-3.5 w-3.5" aria-hidden="true" /> : <Sun className="h-3.5 w-3.5" aria-hidden="true" />}
            {forceOriginal ? t("emailDetail.smartDarkView") : t("emailDetail.originalView")}
          </Button>
        </div>
      )}
      <div
        className={cn(
          "prose max-w-none prose-headings:font-semibold prose-p:leading-relaxed prose-ul:leading-relaxed break-words",
          darkActive && "hermex-mail-dark dark:prose-invert",
          resolvedTheme === "dark" && forceOriginal && "hermex-mail-original rounded-md border bg-white p-4 text-neutral-900",
          resolvedTheme !== "dark" && "dark:prose-invert",
          className,
        )}
        dangerouslySetInnerHTML={{ __html: adapted.html }}
      />
    </div>
  )
}
