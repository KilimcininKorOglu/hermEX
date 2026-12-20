import { afterEach, describe, expect, it, vi } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { QuotaWarningBanner } from "./quota-warning-banner"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

vi.mock("@/utils/mailEvents", () => ({
  useMailEvents: () => undefined,
}))

describe("QuotaWarningBanner", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders alert banner with storage link when warningTier > 0", async () => {
    vi.spyOn(api, "getStorageOverview").mockResolvedValue({
      usedBytes: 920000,
      storageLimitBytes: 1000000,
      sendLimitBytes: 1000000,
      receiveLimitBytes: 1000000,
      effectiveLimitBytes: 1000000,
      remainingBytes: 80000,
      percent: 92,
      thresholds: [80, 90, 95],
      warningTier: 90,
      totalMessages: 5,
      attachmentCount: 1,
      attachmentBytes: 500000,
      trashMessages: 0,
      trashBytes: 0,
      junkMessages: 0,
      junkBytes: 0,
      folders: [],
      onlineArchiveEnabled: false,
      onlineArchiveUsed: 0,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={["/inbox"]}>
          <I18nProvider>
            <QuotaWarningBanner />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.querySelector("[role='alert']")).not.toBeNull()
    expect(container.textContent).toContain("92%")
    expect(container.querySelector("a[href='/storage']")).not.toBeNull()
  })

  it("hides banner when below warning threshold", async () => {
    vi.spyOn(api, "getStorageOverview").mockResolvedValue({
      usedBytes: 500000,
      storageLimitBytes: 1000000,
      sendLimitBytes: 1000000,
      receiveLimitBytes: 1000000,
      effectiveLimitBytes: 1000000,
      remainingBytes: 500000,
      percent: 50,
      thresholds: [80, 90, 95],
      warningTier: 0,
      totalMessages: 5,
      attachmentCount: 0,
      attachmentBytes: 0,
      trashMessages: 0,
      trashBytes: 0,
      junkMessages: 0,
      junkBytes: 0,
      folders: [],
      onlineArchiveEnabled: false,
      onlineArchiveUsed: 0,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={["/inbox"]}>
          <I18nProvider>
            <QuotaWarningBanner />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.querySelector("[role='alert']")).toBeNull()
  })
})
