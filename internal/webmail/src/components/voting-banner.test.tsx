import { act } from "react"
import { createRoot } from "react-dom/client"
import { describe, expect, it, vi } from "vitest"
import { VotingBanner } from "@/components/voting-banner"
import api, { type MailVotingInfo } from "@/utils/api"

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({
    t: (key: string, params?: Record<string, string>) => {
      if (!params) return key
      return `${key}:${JSON.stringify(params)}`
    },
  }),
}))

describe("VotingBanner", () => {
  it("renders organizer summary counts and pending voters", async () => {
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    const info: MailVotingInfo = {
      isOrganizer: true,
      options: [
        { id: 1, label: "Approve", sendBehavior: 2 },
        { id: 2, label: "Reject", sendBehavior: 2 },
      ],
      summary: {
        totalRecipients: 2,
        respondedCount: 1,
        pendingCount: 1,
        counts: [
          { id: 1, label: "Approve", count: 1, percent: 100 },
          { id: 2, label: "Reject", count: 0, percent: 0 },
        ],
        responses: [
          { voterEmail: "bob@hermex.test", optionId: 1, optionLabel: "Approve", comment: "OK", respondedAt: 1700000000 },
        ],
        pending: ["carol@hermex.test"],
      },
    }
    await act(async () => {
      root.render(<VotingBanner messageId="sent:1" voting={info} />)
    })
    expect(container.textContent).toContain("bob@hermex.test")
    expect(container.textContent).toContain("carol@hermex.test")
    expect(container.textContent).toContain("100%")
    await act(async () => {
      root.unmount()
    })
    container.remove()
  })

  it("renders recipient buttons and submits auto vote immediately", async () => {
    const spy = vi.spyOn(api, "submitMailVote").mockResolvedValue({
      ok: true,
      optionId: 1,
      optionLabel: "Yes",
      respondedAt: 1700000001,
    })
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    const info: MailVotingInfo = {
      canVote: true,
      sendBehavior: "auto",
      allowComment: false,
      options: [
        { id: 1, label: "Yes", sendBehavior: 1 },
        { id: 2, label: "No", sendBehavior: 1 },
      ],
    }
    await act(async () => {
      root.render(<VotingBanner messageId="inbox:2" voting={info} />)
    })
    const btn = Array.from(container.querySelectorAll("button")).find((b) => b.textContent === "Yes")
    expect(btn).toBeTruthy()
    await act(async () => {
      btn?.click()
    })
    expect(spy).toHaveBeenCalledWith({ messageId: "inbox:2", optionId: 1, optionLabel: "Yes", comment: undefined })
    spy.mockRestore()
    await act(async () => {
      root.unmount()
    })
    container.remove()
  })
})
