import { afterEach, describe, expect, it, vi } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import { ConfirmProvider } from "@/components/confirm-dialog"
import api from "@/utils/api"
import { StoragePage } from "./storage"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

vi.mock("@/utils/mailEvents", () => ({
  useMailEvents: () => undefined,
  notifyMailChanged: () => undefined,
}))

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

describe("StoragePage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("loads overview and allows switching to attachments tab", async () => {
    vi.spyOn(api, "getStorageOverview").mockResolvedValue({
      usedBytes: 8500,
      storageLimitBytes: 10000,
      sendLimitBytes: 10000,
      receiveLimitBytes: 10000,
      effectiveLimitBytes: 10000,
      remainingBytes: 1500,
      percent: 85,
      thresholds: [80, 90, 95],
      warningTier: 80,
      totalMessages: 2,
      attachmentCount: 1,
      attachmentBytes: 4000,
      trashMessages: 1,
      trashBytes: 1000,
      junkMessages: 0,
      junkBytes: 0,
      folders: [{ folderId: 13, slug: "inbox", name: "Inbox", messageCount: 2, totalBytes: 8500 }],
      onlineArchiveEnabled: true,
      onlineArchiveUsed: 0,
    })
    vi.spyOn(api, "getStorageLargestMessages").mockResolvedValue({
      items: [{
        id: "inbox:1", messageId: 1, folderId: 13, folder: "inbox", folderName: "Inbox",
        uid: 1, subject: "Huge Report", from: "a@x.test", date: "2026-01-01T00:00:00Z",
        sizeBytes: 5000, attachmentCount: 1, attachmentBytes: 4000, hasSmime: false,
      }],
    })
    vi.spyOn(api, "getStorageLargestAttachments").mockResolvedValue({
      items: [{
        id: "inbox:1", messageId: 1, folderId: 13, folder: "inbox", folderName: "Inbox",
        uid: 1, attachNum: 0, filename: "big.pdf", contentType: "application/pdf",
        sizeBytes: 4000, subject: "Huge Report", from: "a@x.test", date: "2026-01-01T00:00:00Z",
        strippable: true, smimeProtected: false,
      }],
    })
    vi.spyOn(api, "getStorageOldestConversations").mockResolvedValue({ items: [] })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <ConfirmProvider>
              <StoragePage />
            </ConfirmProvider>
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("Huge Report")
    const attTab = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Largest attachments"),
    )
    expect(attTab).toBeTruthy()
    await act(async () => {
      attTab?.click()
    })
    expect(container.textContent).toContain("big.pdf")
    expect(container.textContent).toContain("Remove attachment (keep mail)")
  })
})
