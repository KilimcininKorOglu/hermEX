import { RefreshCw, WifiOff, X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { usePWA } from "@/contexts/PWAContext"
import { useI18n } from "@/hooks/useI18n"

export function PwaStatusBanner() {
  const { isOnline, updateAvailable, applyUpdate, dismissUpdate } = usePWA()
  const { t } = useI18n()

  if (isOnline && !updateAvailable) {
    return null
  }

  return (
    <div
      className="fixed bottom-4 left-4 right-4 sm:left-auto sm:max-w-md z-50 flex flex-col gap-2"
      aria-live="polite"
    >
      {!isOnline && (
        <div
          role="status"
          data-testid="pwa-offline-banner"
          className="flex items-center justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-950 shadow-lg dark:border-amber-800 dark:bg-amber-950 dark:text-amber-100"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <WifiOff className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="leading-snug">{t("pwa.offlineBanner")}</span>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => window.location.reload()}
          >
            {t("pwa.retry")}
          </Button>
        </div>
      )}

      {updateAvailable && (
        <div
          role="region"
          data-testid="pwa-update-banner"
          aria-label={t("pwa.updateAvailable")}
          className="flex items-center justify-between gap-2 rounded-lg border bg-card px-3.5 py-2.5 text-sm text-card-foreground shadow-lg"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <RefreshCw className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
            <span className="leading-snug">{t("pwa.updateAvailable")}</span>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <Button type="button" size="sm" onClick={() => void applyUpdate()}>
              {t("pwa.reloadNow")}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              onClick={dismissUpdate}
              title={t("pwa.dismiss")}
              aria-label={t("pwa.dismiss")}
            >
              <X className="h-4 w-4" />
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}
