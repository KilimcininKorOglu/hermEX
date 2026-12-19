import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter, Route, Routes } from "react-router-dom"
import { afterEach, describe, expect, it, vi } from "vitest"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { PublicPollPage } from "./public-poll"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function flush(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

describe("PublicPollPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("loads voter token view and submits yes vote", async () => {
    vi.spyOn(api, "getPublicPoll").mockResolvedValue({
      id: "mp-1",
      title: "Partner Call",
      description: "",
      location: "Online",
      durationMinutes: 30,
      timezone: "UTC",
      status: "open",
      allowOpenVoting: false,
      winningSlotId: 0,
      expiresAt: 1900000000,
      organizerEmail: "alice@example.test",
      voterEmail: "guest@partner.test",
      needsIdentity: false,
      slots: [{ id: 11, startAt: 1800000000, endAt: 1800001800, yesCount: 0, ifNeededCount: 0, noCount: 0 }],
    })
    const voteSpy = vi.spyOn(api, "submitPublicPollVote").mockResolvedValue({ ok: true, autoScheduled: true })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={["/poll/tok-1?p=vt-guest"]}>
          <I18nProvider>
            <Routes>
              <Route path="/poll/:token" element={<PublicPollPage />} />
            </Routes>
          </I18nProvider>
        </MemoryRouter>,
      )
      await flush()
    })

    expect(container.textContent).toContain("Partner Call")
    const yesBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.trim() === "Available",
    )
    expect(yesBtn).toBeDefined()
    await act(async () => {
      yesBtn?.click()
      await flush()
    })
    const submitBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Submit vote"),
    )
    expect(submitBtn).toBeDefined()
    await act(async () => {
      submitBtn?.click()
      await flush()
    })
    expect(voteSpy).toHaveBeenCalledWith("tok-1", {
      voterToken: "vt-guest",
      email: undefined,
      name: undefined,
      votes: { "11": "yes" },
    })
  })
})
