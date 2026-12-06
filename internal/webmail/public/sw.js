// Service worker for hermEX Webmail: app-shell offline caching and web push.
// Security invariant: never cache /api/, /oauth2/, /.well-known/, or /quarantine/
// responses so mail bodies and HttpOnly-cookie authenticated payloads never hit disk cache.

const CACHE_PREFIX = "hermex-app-shell-"
const CACHE_NAME = "hermex-app-shell-v1"
const PRECACHE_URLS = [
  "/",
  "/offline.html",
  "/favicon.svg",
  "/pwa-192.png",
  "/pwa-512.png",
  "/pwa-maskable-512.png",
]
const BYPASS_PREFIXES = ["/api/", "/oauth2/", "/.well-known/", "/quarantine/"]

function isBypassPath(pathname) {
  if (pathname === "/sw.js") return true
  for (const prefix of BYPASS_PREFIXES) {
    if (pathname.startsWith(prefix)) return true
  }
  return false
}

function isCacheableResponse(response) {
  return Boolean(response && response.ok && response.type === "basic")
}

async function cachePut(request, response) {
  if (!isCacheableResponse(response)) return
  const cache = await caches.open(CACHE_NAME)
  await cache.put(request, response.clone())
}

async function handleAssetRequest(request) {
  const cached = await caches.match(request)
  if (cached) return cached
  const response = await fetch(request)
  await cachePut(request, response)
  return response
}

async function handleNavigationRequest(request) {
  try {
    const response = await fetch(request)
    const ct = response.headers.get("content-type") || ""
    if (isCacheableResponse(response) && ct.includes("text/html")) {
      const cache = await caches.open(CACHE_NAME)
      await cache.put("/", response.clone())
    }
    return response
  } catch {
    return (
      (await caches.match("/")) ||
      (await caches.match("/index.html")) ||
      (await caches.match("/offline.html")) ||
      Response.error()
    )
  }
}

async function handleStaticRequest(request) {
  try {
    const response = await fetch(request)
    await cachePut(request, response)
    return response
  } catch {
    return (await caches.match(request)) || Response.error()
  }
}

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(PRECACHE_URLS))
  )
})

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k.startsWith(CACHE_PREFIX) && k !== CACHE_NAME)
            .map((k) => caches.delete(k))
        )
      )
      .then(() => self.clients.claim())
  )
})

self.addEventListener("message", (event) => {
  if (event.data && event.data.type === "SKIP_WAITING") {
    self.skipWaiting()
  }
})

self.addEventListener("fetch", (event) => {
  const { request } = event
  if (request.method !== "GET") return
  const url = new URL(request.url)
  if (url.origin !== self.location.origin) return
  if (isBypassPath(url.pathname)) return

  if (url.pathname.startsWith("/assets/")) {
    event.respondWith(handleAssetRequest(request))
    return
  }
  if (request.mode === "navigate") {
    event.respondWith(handleNavigationRequest(request))
    return
  }
  event.respondWith(handleStaticRequest(request))
})

self.addEventListener("push", (event) => {
  let data = {}
  try {
    data = event.data ? event.data.json() : {}
  } catch {
    data = { body: event.data ? event.data.text() : "" }
  }
  const title = data.title || "New email"
  const options = {
    body: data.body || "",
    icon: "/favicon.svg",
    badge: "/pwa-192.png",
    data: { url: data.url || "/inbox" },
  }
  event.waitUntil(self.registration.showNotification(title, options))
})

self.addEventListener("notificationclick", (event) => {
  event.notification.close()
  const url = (event.notification.data && event.notification.data.url) || "/inbox"
  event.waitUntil(
    self.clients.matchAll({ type: "window" }).then((list) => {
      for (const client of list) {
        if ("focus" in client) {
          client.navigate(url)
          return client.focus()
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(url)
      }
    })
  )
})
