export interface BeforeInstallPromptEvent extends Event {
  prompt: () => Promise<void>
  userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>
}

const DEFAULT_THEME_COLOR = "#4f46e5"
const BYPASS_PREFIXES = ["/api/", "/oauth2/", "/.well-known/", "/quarantine/"]

// isCacheableSwPath mirrors public/sw.js bypass rules so unit tests and runtime
// helpers agree on which paths are safe for App-Shell caching.
export function isCacheableSwPath(pathname: string): boolean {
  if (!pathname || pathname === "/sw.js") return false
  for (const prefix of BYPASS_PREFIXES) {
    if (pathname.startsWith(prefix)) return false
  }
  return true
}

// isStandaloneDisplayMode reports whether Webmail is currently running as an
// installed standalone/fullscreen PWA window.
export function isStandaloneDisplayMode(): boolean {
  if (typeof window === "undefined") return false
  const standaloneQuery = window.matchMedia?.("(display-mode: standalone)")?.matches ?? false
  const iosStandalone = Boolean((navigator as { standalone?: boolean }).standalone)
  return standaloneQuery || iosStandalone
}

// syncThemeColorMeta updates <meta name="theme-color"> safely using only valid
// #rgb or #rrggbb hex values.
export function syncThemeColorMeta(color: string | undefined): void {
  if (typeof document === "undefined") return
  const meta = document.querySelector('meta[name="theme-color"]')
  if (!meta) return
  const clean = (color ?? "").trim()
  const safe = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(clean) ? clean.toLowerCase() : DEFAULT_THEME_COLOR
  meta.setAttribute("content", safe)
}

// registerWebmailServiceWorker registers /sw.js with root scope, surfaces waiting
// updates via onUpdate(applyUpdate), and returns a cleanup callback.
export function registerWebmailServiceWorker(
  onUpdate: (apply: () => Promise<void>) => void,
): () => void {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
    return () => undefined
  }
  if (typeof window !== "undefined" && window.isSecureContext === false) {
    return () => undefined
  }

  let disposed = false
  let reloading = false

  const handleControllerChange = () => {
    if (disposed || reloading) return
    reloading = true
    window.location.reload()
  }

  navigator.serviceWorker.addEventListener("controllerchange", handleControllerChange)

  const notifyWaiting = (worker: ServiceWorker | null | undefined) => {
    if (!worker || disposed) return
    onUpdate(async () => {
      worker.postMessage({ type: "SKIP_WAITING" })
    })
  }

  navigator.serviceWorker
    .register("/sw.js", { scope: "/" })
    .then((reg) => {
      if (disposed) return
      if (reg.waiting && navigator.serviceWorker.controller) {
        notifyWaiting(reg.waiting)
      }
      reg.addEventListener("updatefound", () => {
        const installing = reg.installing
        if (!installing) return
        installing.addEventListener("statechange", () => {
          if (installing.state === "installed" && navigator.serviceWorker.controller) {
            notifyWaiting(installing)
          }
        })
      })
    })
    .catch(() => undefined)

  return () => {
    disposed = true
    navigator.serviceWorker.removeEventListener("controllerchange", handleControllerChange)
  }
}
