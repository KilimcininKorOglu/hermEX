import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { SubscriptionsPage } from "./subscriptions"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("SubscriptionsPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders empty state when no mailing lists exist", async () => {
    vi.spyOn(api, "getSubscriptions").mockResolvedValue({
      enabled: true,
      requireDkim: true,
      items: [],
      summary: { totalSenders: 0, totalMessages: 0, oneClickReady: 0, unsubscribed: 0 },
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <SubscriptionsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("No mailing lists found")
  })

  it("renders subscription row and confirms one-click unsubscribe", async () => {
    vi.spyOn(api, "getSubscriptions").mockResolvedValue({
      enabled: true,
      requireDkim: true,
      items: [
        {
          key: "list:weekly.brand.example",
          listId: "weekly.brand.example",
          listName: "Weekly Digest",
          senderEmail: "news@brand.example",
          messageCount: 4,
          unreadCount: 1,
          firstSeen: "2026-11-01T10:00:00Z",
          lastSeen: "2026-11-22T10:00:00Z",
          frequencyPerWeek: 1.3,
          recentSubjects: ["Issue 4"],
          latestMessageId: "inbox:9",
          method: "one_click",
          oneClickAvailable: true,
          dkimVerified: true,
          dkimDomain: "brand.example",
          hasMailto: false,
          status: "active",
          blocked: false,
        },
      ],
      summary: { totalSenders: 1, totalMessages: 4, oneClickReady: 1, unsubscribed: 0 },
    })
    const unsubSpy = vi.spyOn(api, "unsubscribeSender").mockResolvedValue({
      ok: true,
      key: "list:weekly.brand.example",
      status: "unsubscribed",
      method: "one_click",
      archivedCount: 0,
      deletedCount: 0,
      senderBlocked: false,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <SubscriptionsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("Weekly Digest")
    expect(container.textContent).toContain("One-Click (RFC 8058)")

    const unsubBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Unsubscribe"),
    )
    expect(unsubBtn).toBeTruthy()
    await act(async () => {
      unsubBtn?.click()
    })

    const confirmBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Confirm unsubscribe"),
    )
    expect(confirmBtn).toBeTruthy()
    await act(async () => {
      confirmBtn?.click()
    })

    expect(unsubSpy).toHaveBeenCalledWith(
      expect.objectContaining({ key: "list:weekly.brand.example", messageId: "inbox:9" }),
    )
  })
})
