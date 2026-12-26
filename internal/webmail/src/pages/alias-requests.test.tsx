import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { AliasRequestsPage } from "./alias-requests"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("AliasRequestsPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("shows disabled banner when feature is off", async () => {
    vi.spyOn(api, "getAliasRequests").mockResolvedValue({
      enabled: false,
      allowTemporary: true,
      maxPendingPerUser: 5,
      maxTemporaryDays: 365,
      domains: ["hermex.test"],
      aliases: [],
      requests: [],
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <AliasRequestsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("disabled by your administrator")
  })

  it("renders active aliases and pending request cancel button", async () => {
    vi.spyOn(api, "getAliasRequests").mockResolvedValue({
      enabled: true,
      allowTemporary: true,
      maxPendingPerUser: 5,
      maxTemporaryDays: 90,
      domains: ["hermex.test"],
      aliases: [{ id: 1, alias: "press@hermex.test", expiresAt: 0 }],
      requests: [
        {
          id: 7,
          alias: "temp@hermex.test",
          reason: "Campaign",
          status: "pending",
          durationDays: 14,
          decisionNote: "",
          errorText: "",
          createdAt: 1700000000,
          expiresAt: 1700604800,
          decidedAt: 0,
        },
      ],
    })
    const cancelSpy = vi.spyOn(api, "cancelAliasRequest").mockResolvedValue({
      id: 7,
      alias: "temp@hermex.test",
      reason: "Campaign",
      status: "cancelled",
      durationDays: 14,
      decisionNote: "",
      errorText: "",
      createdAt: 1700000000,
      expiresAt: 1700604800,
      decidedAt: 1700000100,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <AliasRequestsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("press@hermex.test")
    expect(container.textContent).toContain("temp@hermex.test")
    expect(container.textContent).toContain("14 days")
    const cancelBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Cancel request"),
    )
    expect(cancelBtn).toBeTruthy()
    await act(async () => {
      cancelBtn?.click()
    })
    expect(cancelSpy).toHaveBeenCalledWith(7)
  })
})
