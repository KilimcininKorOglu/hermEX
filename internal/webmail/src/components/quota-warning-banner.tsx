import { useCallback, useEffect, useState } from "react"
import { Link, useLocation } from "react-router-dom"
import { AlertTriangle, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { useI18n } from "@/hooks/useI18n"
import { useMailEvents } from "@/utils/mailEvents"
import api, { type StorageOverview } from "@/utils/api"
import { formatStorageBytes } from "@/utils/settingsRecords"

function bannerTone(tier: number): string {
  if (tier >= 95) {
    return "border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/60 dark:text-red-100"
  }
  if (tier >= 90) {
    return "border-orange-300 bg-orange-50 text-orange-900 dark:border-orange-800 dark:bg-orange-950/60 dark:text-orange-100"
  }
  return "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-100"
}

export function QuotaWarningBanner() {
  const { t } = useI18n()
  const location = useLocation()
  const [overview, setOverview] = useState<StorageOverview | null>(null)
  const [dismissedTier, setDismissedTier] = useState<number>(0)

  const refresh = useCallback(() => {
    api.getStorageOverview()
      .then((res) => setOverview(res))
      .catch(() => undefined)
  }, [])

  useEffect(() => {
    refresh()
  }, [refresh])

  useMailEvents(() => {
    refresh()
  })

  if (!overview || overview.effectiveLimitBytes <= 0 || overview.warningTier <= 0) {
    return null
  }
  if (location.pathname === "/storage" || dismissedTier >= overview.warningTier) {
    return null
  }

  return (
    <div
      role="alert"
      className={`mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${bannerTone(overview.warningTier)}`}
    >
      <div className="flex items-center gap-2">
        <AlertTriangle className="h-4 w-4 shrink-0" />
        <span>
          {t("quotaBanner.message", {
            pct: String(overview.percent),
            used: formatStorageBytes(overview.usedBytes),
            limit: formatStorageBytes(overview.effectiveLimitBytes),
          })}
        </span>
      </div>
      <div className="flex items-center gap-2">
        <Button asChild size="sm" variant="outline">
          <Link to="/storage">{t("quotaBanner.action")}</Link>
        </Button>
        <button
          type="button"
          aria-label={t("quotaBanner.dismiss")}
          onClick={() => setDismissedTier(overview.warningTier)}
          className="rounded p-1 hover:bg-black/5 dark:hover:bg-white/10"
        >
          <X className="h-4 w-4" />
        </button>
      </div>
    </div>
  )
}
