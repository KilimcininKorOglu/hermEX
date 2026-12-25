import { createContext, useContext, useState, useCallback, useEffect } from 'react'
import api from '../utils/api'
import { getPasskeyAssertion } from '../utils/webauthn'
import { setDisplayTimeZone } from '../utils/date'
import { getCookie, setCookie, deleteCookie } from '../utils/cookies'
import { forgetIdentity } from '../utils/smimeIdentity'
import { forgetOpenPGPIdentity } from '../utils/openpgpIdentity'

interface UserPrefs {
  onboarded?: boolean
  timezone?: string
  locale?: string
  theme?: string
  showWelcomeBanner?: boolean
  highContrast?: boolean
}

interface AuthUser extends UserPrefs {
  email: string
  hasAvatar?: boolean
  isAdmin?: boolean
  // mustChangePassword is set by an admin password reset; the SPA forces the user
  // through a password-change screen until they clear it by changing it.
  mustChangePassword?: boolean
  // secondFactorRequired marks a session that has cleared the password only. The
  // API answers 403 for everything but the code prompt while it is set, so this
  // flag decides which screen to draw, not whether the data is protected.
  secondFactorRequired?: boolean
  hasTotp?: boolean
  hasWebauthn?: boolean
}

interface AuthContextType {
  user: AuthUser | null
  isAuthenticated: boolean
  isLoading: boolean
  loading: boolean
  error: string | null
  login: (email: string, password: string) => Promise<boolean>
  loginWithPasskey: () => Promise<boolean>
  logout: () => Promise<void>
  // updatePrefs merges presentation prefs into the live user (after onboarding or
  // a settings change) and re-applies the display timezone immediately so dates
  // re-render in the chosen zone without a reload.
  updatePrefs: (prefs: UserPrefs) => void
  // refresh re-reads /auth/me (used after a forced password change clears the
  // must-change flag server-side).
  refresh: () => Promise<void>
}

const AuthContext = createContext<AuthContextType | null>(null)

// Marker cookie set on a successful login and cleared on logout / a stale-session
// probe. Without it, the mount-time `api.me()` probe runs on a fresh or
// logged-out browser and logs a 401 on the login screen before the user has
// done anything. (The JWT itself lives in a separate unreadable HttpOnly cookie;
// this readable marker only gates whether to probe.)
const sessionMarkerKey = 'hermex-webmail-authed'

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [isAuthenticated, setIsAuthenticated] = useState(false)
  // hydrating gates routing until we know whether a valid session cookie exists.
  const [hydrating, setHydrating] = useState(true)

  // applyMe maps a /auth/me payload into the user state and applies the chosen
  // display timezone so every date formatter renders in the user's zone.
  const applyMe = useCallback((me: Awaited<ReturnType<typeof api.me>>) => {
    setUser({
      email: me.email ?? '',
      hasAvatar: me.has_avatar,
      isAdmin: me.isAdmin,
      onboarded: me.onboarded,
      timezone: me.timezone,
      locale: me.locale,
      theme: me.theme,
      showWelcomeBanner: me.show_welcome_banner,
      highContrast: me.high_contrast,
      mustChangePassword: me.must_change_password,
      secondFactorRequired: me.second_factor_required,
      hasTotp: me.has_totp,
      hasWebauthn: me.has_webauthn,
    })
    setIsAuthenticated(true)
    setDisplayTimeZone(me.timezone || '')
  }, [])

  // refresh re-reads /auth/me and re-applies the identity. Used after a forced
  // password change so the must-change gate clears without a full reload.
  const refresh = useCallback(async () => {
    try {
      const me = await api.me()
      if (me?.authenticated && me.email) {
        applyMe(me)
      }
    } catch {
      // Leave the current state untouched on a transient failure.
    }
  }, [applyMe])

  // On mount, ask the server who we are. The JWT lives in an HttpOnly cookie the
  // client cannot read, so this is the only way to restore the session after a
  // page reload instead of bouncing the user to /login.
  useEffect(() => {
    let active = true
    // Only probe for a session if this browser previously logged in; otherwise
    // skip the request so the login screen does not log a 401.
    if (!getCookie(sessionMarkerKey)) {
      setHydrating(false)
      return
    }
    api.me()
      .then((me) => {
        if (!active) return
        if (me?.authenticated && me.email) {
          applyMe(me)
        } else {
          // Soft 200 with authenticated:false, the stored session is no longer
          // valid. Clear the marker so we stop probing on future loads.
          deleteCookie(sessionMarkerKey)
        }
      })
      .catch(() => {
        // Keep the marker when offline so a cold PWA resume does not wipe session
        // intent before connectivity returns; otherwise stop probing on load.
        if (typeof navigator === 'undefined' || navigator.onLine !== false) {
          deleteCookie(sessionMarkerKey)
        }
      })
      .finally(() => {
        if (active) setHydrating(false)
      })
    const onOnline = () => {
      if (!active || !getCookie(sessionMarkerKey)) return
      void refresh()
    }
    window.addEventListener('online', onOnline)
    return () => {
      active = false
      window.removeEventListener('online', onOnline)
    }
  }, [applyMe, refresh])

  const login = useCallback(async (email: string, password: string): Promise<boolean> => {
    setLoading(true)
    setError(null)
    try {
      // Token is now in HttpOnly cookie - no need to store in memory
      const res = await api.post<{
        expiresIn?: number
        secondFactorRequired?: boolean
        hasTotp?: boolean
        hasWebauthn?: boolean
      }>('/auth/login', { email, password })
      setCookie(sessionMarkerKey, '1')
      // The password was right, but the account carries a second factor. Nothing
      // else is readable yet, so the identity stops here and the app routes to
      // the code prompt.
      if (res?.secondFactorRequired) {
        setUser({
          email,
          secondFactorRequired: true,
          hasTotp: res.hasTotp ?? true,
          hasWebauthn: res.hasWebauthn ?? false,
        })
        setIsAuthenticated(true)
        return true
      }
      // Pull the full identity + presentation prefs so the onboarding gate and
      // chosen timezone are known immediately after login.
      try {
        const me = await api.me()
        if (me?.authenticated && me.email) {
          applyMe(me)
        } else {
          setUser({ email })
          setIsAuthenticated(true)
        }
      } catch {
        setUser({ email })
        setIsAuthenticated(true)
      }
      return true
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Login failed')
      return false
    } finally {
      setLoading(false)
    }
  }, [applyMe])

  const loginWithPasskey = useCallback(async (): Promise<boolean> => {
    setLoading(true)
    setError(null)
    try {
      const begin = await api.webauthnLoginBegin()
      const assertion = await getPasskeyAssertion(begin.publicKey)
      await api.webauthnLoginFinish(begin.challengeId, assertion)
      setCookie(sessionMarkerKey, '1')
      const me = await api.me()
      if (me?.authenticated && me.email) {
        applyMe(me)
      }
      return true
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Passkey login failed')
      return false
    } finally {
      setLoading(false)
    }
  }, [applyMe])

  const logout = useCallback(async () => {
    // Invalidate the HttpOnly session cookie server-side; clear local state
    // regardless of the request outcome so the UI never gets stuck signed in.
    let logoutUrl: string | undefined
    try {
      const res = await api.logout()
      logoutUrl = res?.logout_url
    } catch (err) {
      console.error('Logout request failed:', err)
    }
    // Unlocked S/MIME and OpenPGP keys belong to this account; the next sign-in
    // in this page must not sign or decrypt with them.
    forgetIdentity()
    forgetOpenPGPIdentity()
    setUser(null)
    setIsAuthenticated(false)
    api.setToken(null)
    deleteCookie(sessionMarkerKey)
    if (logoutUrl && /^https?:\/\//i.test(logoutUrl)) {
      window.location.assign(logoutUrl)
    }
  }, [])

  const updatePrefs = useCallback((prefs: UserPrefs) => {
    setUser((prev) => (prev ? { ...prev, ...prefs } : prev))
    if (prefs.timezone !== undefined) {
      setDisplayTimeZone(prefs.timezone || '')
    }
  }, [])

  const value: AuthContextType = {
    user,
    isAuthenticated,
    isLoading: hydrating,
    loading,
    error,
    login,
    loginWithPasskey,
    logout,
    updatePrefs,
    refresh,
  }

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const context = useContext(AuthContext)
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider')
  }
  return context
}
