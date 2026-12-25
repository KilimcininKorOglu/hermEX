import { afterEach, describe, expect, it, vi } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { StatusBanner } from "./status-banner"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("StatusBanner", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders scheduled maintenance banner linking to /status and supports dismiss", async () => {
    vi.spyOn(api, "getStatusBanner").mockResolvedValue({
      enabled: true,
      overall_status: "maintenance",
      incidents: [],
      maintenances: [
        {
          id: 7,
          kind: "maintenance",
          title: "Storage upgrade",
          status: "in_progress",
          impact: "maintenance",
          components: ["imap"],
          latest_message: "Expected 10 minutes",
        },
      ],
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <StatusBanner />
        </I18nProvider>
      )
    })
    await act(async () => {
      await Promise.resolve()
    })

    expect(container.textContent).toContain("Storage upgrade")
    expect(container.textContent).toContain("Expected 10 minutes")
    const link = container.querySelector('a[href="/status"]')
    expect(link).not.toBeNull()

    const dismiss = container.querySelector('button[aria-label]') as HTMLButtonElement
    await act(async () => {
      dismiss.click()
    })
    expect(container.querySelector('[role="status"]')).toBeNull()
    root.unmount()
  })
})
