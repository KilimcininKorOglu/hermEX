import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { AuthProvider, useAuth } from "./AuthContext"
import api from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function AuthObserver() {
  useAuth()
  return null
}

describe("AuthContext offline resilience", () => {
  afterEach(() => {
    vi.restoreAllMocks()
    document.cookie = "hermex-webmail-authed=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/"
    Object.defineProperty(navigator, "onLine", { configurable: true, value: true })
  })

  it("keeps the session marker cookie when offline at mount and re-probes on online", async () => {
    document.cookie = "hermex-webmail-authed=1; path=/"
    Object.defineProperty(navigator, "onLine", { configurable: true, value: false })

    const meMock = vi
      .spyOn(api, "me")
      .mockRejectedValueOnce(new TypeError("Failed to fetch"))
      .mockResolvedValueOnce({ authenticated: true, email: "alice@hermesdns.com" })

    const container = document.createElement("div")
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <AuthProvider>
          <AuthObserver />
        </AuthProvider>,
      )
    })

    expect(document.cookie).toContain("hermex-webmail-authed=1")

    Object.defineProperty(navigator, "onLine", { configurable: true, value: true })
    await act(async () => {
      window.dispatchEvent(new Event("online"))
    })

    expect(meMock).toHaveBeenCalledTimes(2)
    act(() => root.unmount())
  })
})
