import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { MaskedEmailsPage } from "./masked-emails"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("MaskedEmailsPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders empty state when no masked emails exist", async () => {
    vi.spyOn(api, "getMaskedEmails").mockResolvedValue({
      enabled: true,
      maxPerUser: 200,
      used: 0,
      defaultFormat: "words",
      allowCustomPrefix: true,
      domains: ["hermex.test"],
      items: [],
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <MaskedEmailsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("No masked emails yet")
    expect(container.textContent).toContain("0 / 200 active")
  })

  it("renders masked email row and toggles mute state", async () => {
    vi.spyOn(api, "getMaskedEmails").mockResolvedValue({
      enabled: true,
      maxPerUser: 200,
      used: 1,
      defaultFormat: "words",
      allowCustomPrefix: true,
      domains: ["hermex.test"],
      items: [
        {
          id: "me-1",
          user_id: 1,
          username: "alice@hermex.test",
          domain_id: 1,
          email: "amber.pine.1234@hermex.test",
          state: "enabled",
          for_domain: "shop.example",
          description: "Online shop",
          url: "",
          created_by: "webmail",
          message_count: 3,
          last_message_at: 1700000000,
          created_at: 1700000000,
          updated_at: 1700000000,
          deleted_at: 0,
        },
      ],
    })
    const updateSpy = vi.spyOn(api, "updateMaskedEmail").mockResolvedValue({
      id: "me-1",
      user_id: 1,
      username: "alice@hermex.test",
      domain_id: 1,
      email: "amber.pine.1234@hermex.test",
      state: "disabled",
      for_domain: "shop.example",
      description: "Online shop",
      url: "",
      created_by: "webmail",
      message_count: 3,
      last_message_at: 1700000000,
      created_at: 1700000000,
      updated_at: 1700000001,
      deleted_at: 0,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <MaskedEmailsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("amber.pine.1234@hermex.test")
    const muteBtn = container.querySelector('button[title="Mute"]') as HTMLButtonElement | null
    expect(muteBtn).not.toBeNull()
    await act(async () => {
      muteBtn?.click()
    })
    expect(updateSpy).toHaveBeenCalledWith("me-1", { state: "disabled" })
  })
})
