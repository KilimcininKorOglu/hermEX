import { useState } from "react"
import { useNavigate, useSearchParams } from "react-router-dom"
import { safeNextPath, withNextParam } from "@/utils/redirect"
import { toast } from "sonner"
import { useI18n } from "@/hooks/useI18n"
import { useAuth } from "@/contexts/AuthContext"
import { SignInBadge, useBranding } from "@/components/sign-in-badge"
import { getPasskeyAssertion, isWebAuthnSupported } from "@/utils/webauthn"
import api from "@/utils/api"

// SecondFactorPage prompts for a hardware security key / passkey, TOTP code, or
// recovery code after password authentication succeeds.
function secondFactorSubtitleKey(hasWebAuthn: boolean, hasTOTP: boolean): string {
  if (hasWebAuthn && !hasTOTP) return "secondFactor.subtitlePasskey"
  return hasWebAuthn ? "secondFactor.subtitleBoth" : "secondFactor.subtitle"
}

function secondFactorState(verifying: boolean, refused: boolean): "pending" | "refused" | undefined {
  if (verifying) return "pending"
  return refused ? "refused" : undefined
}

export function SecondFactorPage() {
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const nextTarget = safeNextPath(searchParams.get("next"))
  const { t } = useI18n()
  const { user, refresh, logout } = useAuth()
  const branding = useBranding()
  const [code, setCode] = useState("")
  const [verifying, setVerifying] = useState(false)
  const [refused, setRefused] = useState(false)

  const hasWebAuthn = Boolean(user?.hasWebauthn) && isWebAuthnSupported()
  const hasTOTP = user?.hasTotp ?? true

  const submit = async (e: React.SubmitEvent<HTMLFormElement>) => {
    e.preventDefault()
    if (verifying) return
    setVerifying(true)
    setRefused(false)
    try {
      await api.verifySecondFactor(code.trim())
      await refresh()
      navigate(nextTarget, { replace: true })
    } catch {
      toast.error(t("secondFactor.invalid"))
      setCode("")
      setVerifying(false)
      setRefused(true)
    }
  }

  const verifyPasskey = async () => {
    if (verifying) return
    setVerifying(true)
    setRefused(false)
    try {
      const begin = await api.webauthn2FABegin()
      const assertion = await getPasskeyAssertion(begin.publicKey)
      await api.webauthn2FAFinish(begin.challengeId, assertion)
      await refresh()
      navigate(nextTarget, { replace: true })
    } catch {
      toast.error(t("secondFactor.passkeyInvalid"))
      setVerifying(false)
      setRefused(true)
    }
  }

  const cancel = async () => {
    await logout()
    navigate(withNextParam("/login", nextTarget), { replace: true })
  }

  return (
    <SignInBadge branding={branding} state={secondFactorState(verifying, refused)}>
      <form onSubmit={submit} className="badge-form">
        <div>
          <h2 className="badge-title">{t("secondFactor.title")}</h2>
          <p className="badge-note">{t(secondFactorSubtitleKey(hasWebAuthn, hasTOTP))}</p>
        </div>
        {refused && <p className="badge-error" role="alert">{t("secondFactor.invalid")}</p>}
        {hasWebAuthn && (
          <button type="button" onClick={() => void verifyPasskey()} className="badge-submit" disabled={verifying}>
            {t("secondFactor.verifyPasskey")}
          </button>
        )}
        <label className="badge-field" htmlFor="sf-code">
          {hasTOTP ? t("secondFactor.codeLabel") : t("secondFactor.recoveryLabel")}
          <input id="sf-code" className="badge-code" inputMode="text" autoComplete="one-time-code" autoFocus={!hasWebAuthn} value={code} onChange={(e) => setCode(e.target.value)} required />
        </label>
        <p className="badge-note">{t("secondFactor.recoveryHint")}</p>
        <button type="submit" className={hasWebAuthn ? "badge-link" : "badge-submit"} disabled={verifying}>
          {verifying ? t("common.saving") : t("secondFactor.submit")}
        </button>
        <button type="button" onClick={() => void cancel()} className="badge-link">
          {t("secondFactor.cancel")}
        </button>
      </form>
    </SignInBadge>
  )
}
