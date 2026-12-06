import { useState, useEffect, type SubmitEvent } from 'react'
import { Navigate, useSearchParams } from 'react-router-dom'
import { KeyRound } from 'lucide-react'
import api, { type SSOProviderSummary } from '@/utils/api'
import { safeNextPath } from '@/utils/redirect'
import { useAuth } from '../contexts/AuthContext'
import { useI18n } from '@/hooks/useI18n'
import { SignInBadge, useBranding } from '@/components/sign-in-badge'
import { isWebAuthnSupported } from '@/utils/webauthn'

const ssoErrorKeyMap: Record<string, string> = {
  account_not_found: 'login.ssoErrorAccountNotFound',
  webmail_disabled: 'login.ssoErrorWebmailDisabled',
  sso_unavailable: 'login.ssoErrorUnavailable',
  sso_start_failed: 'login.ssoErrorStartFailed',
  sso_failed: 'login.ssoErrorFailed',
}

// LoginPage is the first sign-in step: email/password, passwordless passkey,
// and external OIDC/OAuth2/SAML SSO providers when configured.
export function LoginPage() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [ssoProviders, setSsoProviders] = useState<SSOProviderSummary[]>([])
  const [passwordDisabled, setPasswordDisabled] = useState(false)
  const branding = useBranding()
  const { login, loginWithPasskey, isAuthenticated } = useAuth()
  const { t } = useI18n()
  const [searchParams] = useSearchParams()
  const nextTarget = safeNextPath(searchParams.get('next'))
  const ssoErr = searchParams.get('sso_error')
  const canPasskey = isWebAuthnSupported()

  const appName = branding?.app_name || 'hermEX'
  useEffect(() => {
    document.title = `${appName} ${t('login.webmail')}`
  }, [appName, t])

  useEffect(() => {
    if (ssoErr && ssoErrorKeyMap[ssoErr]) {
      setError(t(ssoErrorKeyMap[ssoErr]))
    }
  }, [ssoErr, t])

  const domainPart = email.includes('@') ? email.slice(email.indexOf('@') + 1).trim() : ''
  useEffect(() => {
    let active = true
    if (typeof api.ssoProviders !== 'function') return
    const timer = window.setTimeout(() => {
      api.ssoProviders(domainPart ? email.trim() : undefined)
        .then((res) => {
          if (!active || !res) return
          setSsoProviders(Array.isArray(res.providers) ? res.providers : [])
          setPasswordDisabled(Boolean(res.password_login_disabled))
        })
        .catch(() => {
          // Leave SSO discovery empty if unavailable.
        })
    }, domainPart ? 250 : 0)
    return () => {
      active = false
      window.clearTimeout(timer)
    }
  }, [domainPart, email])

  if (isAuthenticated) {
    return <Navigate to={nextTarget} replace />
  }

  const handleSubmit = async (e: SubmitEvent<HTMLFormElement>) => {
    e.preventDefault()
    setError('')
    setLoading(true)

    try {
      const success = await login(email, password)
      if (!success) {
        setError(t('login.invalidCredentials'))
      }
    } catch {
      setError(t('login.connectionError'))
    } finally {
      setLoading(false)
    }
  }

  const handlePasskeyLogin = async () => {
    setError('')
    setLoading(true)
    try {
      const success = await loginWithPasskey()
      if (!success) {
        setError(t('login.passkeyFailed'))
      }
    } catch {
      setError(t('login.passkeyFailed'))
    } finally {
      setLoading(false)
    }
  }

  const nextQuery = nextTarget !== '/inbox' ? `?next=${encodeURIComponent(nextTarget)}` : ''

  return (
    <SignInBadge branding={branding} state={loading ? 'pending' : error ? 'refused' : undefined}>
      {error && (
        <p className="badge-error mb-3" role="alert">
          {error}
        </p>
      )}
      {!passwordDisabled ? (
        <form onSubmit={handleSubmit} className="badge-form">
          <label htmlFor="email" className="badge-field">
            {t('login.emailAddress')}
            <input
              id="email"
              type="email"
              autoComplete="username webauthn"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder={t('login.emailPlaceholder')}
              required
              autoFocus
            />
          </label>
          <label htmlFor="password" className="badge-field">
            {t('login.password')}
            <input
              id="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </label>
          <div className="flex flex-wrap items-center gap-3">
            <button type="submit" disabled={loading} className="badge-submit">
              {loading ? t('login.signingIn') : t('login.signIn')}
            </button>
            {canPasskey && (
              <button
                type="button"
                disabled={loading}
                onClick={() => void handlePasskeyLogin()}
                className="badge-link"
              >
                {t('login.signInPasskey')}
              </button>
            )}
          </div>
        </form>
      ) : (
        <p className="text-sm opacity-80 mb-3">{t('login.passwordDisabledBySSO')}</p>
      )}
      {ssoProviders.length > 0 && (
        <div className="mt-4 pt-4 border-t border-black/10 dark:border-white/10 space-y-2">
          {!passwordDisabled && (
            <p className="text-xs uppercase tracking-wider opacity-60">{t('login.orContinueWith')}</p>
          )}
          <div className="flex flex-col gap-2">
            {ssoProviders.map((prov) => (
              <a
                key={prov.slug}
                href={`/api/v1/auth/sso/${encodeURIComponent(prov.slug)}/login${nextQuery}`}
                className={`badge-link inline-flex items-center justify-center gap-2 ${prov.matched ? 'font-semibold ring-1 ring-current' : ''}`}
              >
                <KeyRound className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{t('login.signInWithSSO', { provider: prov.name })}</span>
              </a>
            ))}
          </div>
        </div>
      )}
    </SignInBadge>
  )
}
