import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const mockPWA = {
  isOnline: true,
  isInstalled: false,
  canInstall: false,
  updateAvailable: false,
  promptInstall: vi.fn(async () => false),
  applyUpdate: vi.fn(async () => undefined),
  dismissUpdate: vi.fn(),
}

vi.mock("@/contexts/PWAContext", () => ({
  usePWA: () => mockPWA,
}))

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({ t: (k: string) => k }),
}))

import { PwaStatusBanner } from "./pwa-banner"

describe("PwaStatusBanner", () => {
  afterEach(() => {
    vi.clearAllMocks()
    mockPWA.isOnline = true
    mockPWA.updateAvailable = false
  })

  it("renders nothing when online and no update is available", () => {
    const container = document.createElement("div")
    const root = createRoot(container)
    act(() => root.render(<PwaStatusBanner />))
    expect(container.innerHTML).toBe("")
    act(() => root.unmount())
  })

  it("renders offline status banner when offline", () => {
    mockPWA.isOnline = false
    const container = document.createElement("div")
    const root = createRoot(container)
    act(() => root.render(<PwaStatusBanner />))
    expect(container.querySelector('[data-testid="pwa-offline-banner"]')).not.toBeNull()
    expect(container.textContent).toContain("pwa.offlineBanner")
    act(() => root.unmount())
  })

  it("renders update banner and wires Reload and Dismiss buttons", () => {
    mockPWA.updateAvailable = true
    const container = document.createElement("div")
    const root = createRoot(container)
    act(() => root.render(<PwaStatusBanner />))

    const banner = container.querySelector('[data-testid="pwa-update-banner"]')
    expect(banner).not.toBeNull()

    const reloadBtn = Array.from(container.querySelectorAll("button")).find(
      (b) => b.textContent?.includes("pwa.reloadNow"),
    )
    const dismissBtn = container.querySelector('button[aria-label="pwa.dismiss"]') as HTMLButtonElement | null
    expect(reloadBtn).toBeDefined()
    expect(dismissBtn).not.toBeNull()

    act(() => reloadBtn!.click())
    act(() => dismissBtn!.click())
    expect(mockPWA.applyUpdate).toHaveBeenCalledTimes(1)
    expect(mockPWA.dismissUpdate).toHaveBeenCalledTimes(1)

    act(() => root.unmount())
  })
})
