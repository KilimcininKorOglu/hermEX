import { describe, it, expect, vi, afterEach } from "vitest"
import fs from "node:fs"
import path from "node:path"
import { isCacheableSwPath, registerWebmailServiceWorker, syncThemeColorMeta } from "./pwa"

describe("pwa utilities", () => {
  afterEach(() => {
    vi.restoreAllMocks()
    document.head.innerHTML = ""
  })

  it("never caches API, OAuth, well-known, quarantine, or sw.js paths", () => {
    expect(isCacheableSwPath("/api/v1/mail/inbox")).toBe(false)
    expect(isCacheableSwPath("/oauth2/authorize")).toBe(false)
    expect(isCacheableSwPath("/.well-known/openpgpkey/hu/abc")).toBe(false)
    expect(isCacheableSwPath("/quarantine/release")).toBe(false)
    expect(isCacheableSwPath("/sw.js")).toBe(false)
    expect(isCacheableSwPath("/")).toBe(true)
    expect(isCacheableSwPath("/assets/index-123.js")).toBe(true)
    expect(isCacheableSwPath("/favicon.svg")).toBe(true)
  })

  it("ships public/sw.js without legacy /vite.svg and with API bypass rules", () => {
    const swPath = path.resolve(__dirname, "../../public/sw.js")
    const src = fs.readFileSync(swPath, "utf8")
    expect(src).not.toContain("/vite.svg")
    expect(src).toContain("/favicon.svg")
    expect(src).toContain('"/api/"')
    expect(src).toContain("SKIP_WAITING")
  })

  it("sanitizes theme-color meta values and rejects hostile strings", () => {
    const meta = document.createElement("meta")
    meta.name = "theme-color"
    meta.content = "#000000"
    document.head.appendChild(meta)

    syncThemeColorMeta("#12AB34")
    expect(meta.getAttribute("content")).toBe("#12ab34")

    syncThemeColorMeta("javascript:alert(1)")
    expect(meta.getAttribute("content")).toBe("#4f46e5")
  })

  it("registers /sw.js and triggers update callback when a waiting worker exists", async () => {
    const postMessage = vi.fn()
    const regAdd = vi.fn()
    const register = vi.fn().mockResolvedValue({
      waiting: { postMessage },
      addEventListener: regAdd,
    })
    const swAdd = vi.fn()
    const swRemove = vi.fn()
    Object.defineProperty(navigator, "serviceWorker", {
      configurable: true,
      value: {
        controller: {},
        register,
        addEventListener: swAdd,
        removeEventListener: swRemove,
      },
    })

    let applyFn: (() => Promise<void>) | null = null
    const stop = registerWebmailServiceWorker((apply) => {
      applyFn = apply
    })

    await Promise.resolve()
    await Promise.resolve()

    expect(register).toHaveBeenCalledWith("/sw.js", { scope: "/" })
    expect(applyFn).not.toBeNull()
    await applyFn!()
    expect(postMessage).toHaveBeenCalledWith({ type: "SKIP_WAITING" })

    stop()
    expect(swRemove).toHaveBeenCalled()
  })
})
