import { useEffect, useState } from "react"
import { useLocation } from "react-router-dom"
import { toast } from "sonner"
import { ShieldCheck } from "lucide-react"
import { useI18n } from "@/hooks/useI18n"
import { SignInBadge, useBranding } from "@/components/sign-in-badge"
import api, { type OAuthConsentInfo } from "@/utils/api"

// OAuthConsentPage renders the authorization prompt when an OAuth2 mail client
// redirects to /oauth2/authorize -> /oauth/consent?<query>.
export function OAuthConsentPage() {
  const { search } = useLocation()
  const { t } = useI18n()
  const branding = useBranding()
  const [info, setInfo] = useState<OAuthConsentInfo | null>(null)
  const [error, setError] = useState("")
  const [submitting, setSubmitting] = useState(false)

  useEffect(() => {
    const rawQuery = search.startsWith("?") ? search.slice(1) : search
    if (!rawQuery) {
      setError(t("oauthConsent.invalidRequest"))
      return
    }
    let active = true
    api.getOAuthConsent(rawQuery)
      .then((res) => {
        if (active && res) setInfo(res)
      })
      .catch(() => {
        if (active) setError(t("oauthConsent.invalidRequest"))
      })
    return () => {
      active = false
    }
  }, [search, t])

  const decide = async (decision: "approve" | "deny") => {
    if (submitting) return
    setSubmitting(true)
    try {
      const rawQuery = search.startsWith("?") ? search.slice(1) : search
      const res = await api.submitOAuthConsent(rawQuery, decision)
      if (res?.redirect_url) {
        window.location.assign(res.redirect_url)
      }
    } catch {
      toast.error(t("oauthConsent.submitFailed"))
      setSubmitting(false)
    }
  }

  return (
    <SignInBadge branding={branding} state={submitting ? "pending" : error ? "refused" : undefined}>
      <div className="badge-form">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-primary" />
          <h2 className="badge-title">{t("oauthConsent.title")}</h2>
        </div>
        {error && (
          <p className="badge-error" role="alert">
            {error}
          </p>
        )}
        {!error && !info && <p className="badge-note">{t("common.loading")}</p>}
        {info && (
          <>
            <p className="badge-note">
              {t("oauthConsent.prompt", { client: info.client_name, email: info.email })}
            </p>
            <div className="space-y-1 rounded-md border p-3 text-sm">
              <div className="font-medium">{t("oauthConsent.scopesTitle")}</div>
              <ul className="list-disc pl-5 text-muted-foreground">
                {info.scopes.map((sc) => {
                  const key = `oauthConsent.scopes.${sc}`
                  const label = t(key)
                  return (
                    <li key={sc}>
                      {label !== key ? `${label} (${sc})` : sc}
                    </li>
                  )
                })}
              </ul>
            </div>
            <div className="flex flex-wrap gap-3 pt-1">
              <button
                type="button"
                disabled={submitting}
                onClick={() => void decide("approve")}
                className="badge-submit"
              >
                {t("oauthConsent.approve")}
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={() => void decide("deny")}
                className="badge-link"
              >
                {t("oauthConsent.deny")}
              </button>
            </div>
          </>
        )}
      </div>
    </SignInBadge>
  )
}
