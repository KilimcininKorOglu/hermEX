import { useCallback, useEffect, useState } from "react"
import { AlertTriangle, Wrench, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { useI18n } from "@/hooks/useI18n"
import api, { type PublicStatusBanner, type PublicStatusBannerItem } from "@/utils/api"

function bannerKey(item: PublicStatusBannerItem): string {
  return `${item.kind}:${item.id}:${item.status}`
}

function bannerTone(item: PublicStatusBannerItem): string {
  if (item.kind === "maintenance") {
    return "border-blue-300 bg-blue-50 text-blue-900 dark:border-blue-800 dark:bg-blue-950/60 dark:text-blue-100"
  }
  if (item.impact === "critical") {
    return "border-red-300 bg-red-50 text-red-900 dark:border-red-800 dark:bg-red-950/60 dark:text-red-100"
  }
  return "border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-100"
}

export function StatusBanner() {
  const { t } = useI18n()
  const [banner, setBanner] = useState<PublicStatusBanner | null>(null)
  const [dismissedKey, setDismissedKey] = useState("")

  const refresh = useCallback(() => {
    api.getStatusBanner()
      .then((res) => setBanner(res))
      .catch(() => undefined)
  }, [])

  useEffect(() => {
    refresh()
    const timer = window.setInterval(refresh, 120_000)
    return () => window.clearInterval(timer)
  }, [refresh])

  if (!banner || !banner.enabled) {
    return null
  }
  const active = banner.incidents[0] ?? banner.maintenances[0]
  if (!active) {
    return null
  }
  const key = bannerKey(active)
  if (dismissedKey === key) {
    return null
  }
  const isMaint = active.kind === "maintenance"
  const Icon = isMaint ? Wrench : AlertTriangle

  return (
    <div
      role="status"
      className={`mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3 text-sm ${bannerTone(active)}`}
    >
      <div className="flex items-start gap-2">
        <Icon className="mt-0.5 h-4 w-4 shrink-0" />
        <div>
          <strong>{isMaint ? t("statusBanner.maintenance") : t("statusBanner.incident")}:</strong>{" "}
          <span>{active.title}</span>
          {active.latest_message && (
            <span className="ml-1 opacity-85">({active.latest_message})</span>
          )}
        </div>
      </div>
      <div className="flex items-center gap-2">
        <Button asChild size="sm" variant="outline">
          <a href="/status" target="_blank" rel="noopener noreferrer">{t("statusBanner.viewStatus")}</a>
        </Button>
        <button
          type="button"
          aria-label={t("statusBanner.dismiss")}
          onClick={() => setDismissedKey(key)}
          className="rounded p-1 hover:bg-black/5 dark:hover:bg-white/10"
        >
          <X className="h-4 w-4" />
        </button>
      </div>
    </div>
  )
}
