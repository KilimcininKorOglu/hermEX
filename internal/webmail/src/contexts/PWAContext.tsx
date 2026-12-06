import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react"
import {
  isStandaloneDisplayMode,
  registerWebmailServiceWorker,
  type BeforeInstallPromptEvent,
} from "@/utils/pwa"

export interface PWAContextValue {
  isOnline: boolean
  isInstalled: boolean
  canInstall: boolean
  updateAvailable: boolean
  promptInstall: () => Promise<boolean>
  applyUpdate: () => Promise<void>
  dismissUpdate: () => void
}

const defaultValue: PWAContextValue = {
  isOnline: true,
  isInstalled: false,
  canInstall: false,
  updateAvailable: false,
  promptInstall: async () => false,
  applyUpdate: async () => undefined,
  dismissUpdate: () => undefined,
}

const PWAContext = createContext<PWAContextValue>(defaultValue)

function readInitialOnline(): boolean {
  if (typeof navigator === "undefined" || typeof navigator.onLine !== "boolean") {
    return true
  }
  return navigator.onLine
}

export function PWAProvider({ children }: { children: ReactNode }) {
  const [isOnline, setIsOnline] = useState<boolean>(readInitialOnline)
  const [isInstalled, setIsInstalled] = useState<boolean>(isStandaloneDisplayMode)
  const [deferredPrompt, setDeferredPrompt] = useState<BeforeInstallPromptEvent | null>(null)
  const [updateAvailable, setUpdateAvailable] = useState(false)
  const applyUpdateRef = useRef<() => Promise<void>>(async () => undefined)
  const wasOfflineRef = useRef<boolean>(!readInitialOnline())

  useEffect(() => {
    const onOnline = () => {
      setIsOnline(true)
      if (wasOfflineRef.current) {
        wasOfflineRef.current = false
        window.dispatchEvent(new Event("hermex:mail-changed"))
      }
    }
    const onOffline = () => {
      wasOfflineRef.current = true
      setIsOnline(false)
    }
    const onBeforeInstallPrompt = (event: Event) => {
      if (isStandaloneDisplayMode()) return
      event.preventDefault()
      setDeferredPrompt(event as BeforeInstallPromptEvent)
    }
    const onAppInstalled = () => {
      setIsInstalled(true)
      setDeferredPrompt(null)
    }

    window.addEventListener("online", onOnline)
    window.addEventListener("offline", onOffline)
    window.addEventListener("beforeinstallprompt", onBeforeInstallPrompt)
    window.addEventListener("appinstalled", onAppInstalled)

    const unregister = registerWebmailServiceWorker((apply) => {
      applyUpdateRef.current = apply
      setUpdateAvailable(true)
    })

    return () => {
      window.removeEventListener("online", onOnline)
      window.removeEventListener("offline", onOffline)
      window.removeEventListener("beforeinstallprompt", onBeforeInstallPrompt)
      window.removeEventListener("appinstalled", onAppInstalled)
      unregister()
    }
  }, [])

  const promptInstall = useCallback(async (): Promise<boolean> => {
    if (!deferredPrompt) return false
    try {
      await deferredPrompt.prompt()
      const choice = await deferredPrompt.userChoice
      setDeferredPrompt(null)
      if (choice.outcome === "accepted") {
        setIsInstalled(true)
        return true
      }
      return false
    } catch {
      setDeferredPrompt(null)
      return false
    }
  }, [deferredPrompt])

  const applyUpdate = useCallback(async (): Promise<void> => {
    await applyUpdateRef.current()
  }, [])

  const dismissUpdate = useCallback(() => {
    setUpdateAvailable(false)
  }, [])

  const value: PWAContextValue = {
    isOnline,
    isInstalled,
    canInstall: !isInstalled && deferredPrompt !== null,
    updateAvailable,
    promptInstall,
    applyUpdate,
    dismissUpdate,
  }

  return <PWAContext.Provider value={value}>{children}</PWAContext.Provider>
}

export function usePWA(): PWAContextValue {
  return useContext(PWAContext)
}
