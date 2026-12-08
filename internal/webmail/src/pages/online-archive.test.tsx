import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { OnlineArchivePage } from "./online-archive"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("OnlineArchivePage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders disabled message when online archive is not enabled", async () => {
    vi.spyOn(api, "getArchiveStatus").mockResolvedValue({
      enabled: false,
      displayName: "",
      quotaKB: 0,
      quotaBytes: 0,
      usedBytes: 0,
      messageCount: 0,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <OnlineArchivePage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("Online Archive is not enabled")
  })

  it("renders quota, messages, and restores selected mail back to primary", async () => {
    vi.spyOn(api, "getArchiveStatus").mockResolvedValue({
      enabled: true,
      guid: "AAAA",
      displayName: "Online Archive - alice@hermex.test",
      quotaKB: 51200,
      quotaBytes: 51200 * 1024,
      usedBytes: 2048,
      messageCount: 1,
      folderCounts: { inbox: 1 },
    })
    vi.spyOn(api, "getArchiveMailboxes").mockResolvedValue({ mailboxes: [], folders: [], folderRetention: {} })
    vi.spyOn(api, "getRetentionTags").mockResolvedValue({
      policyName: "Corp",
      source: "user",
      hold: false,
      holdComment: "",
      tags: [],
      folderRetention: {},
    })
    vi.spyOn(api, "getArchiveFolder").mockResolvedValue({
      emails: [
        {
          id: "inbox:5",
          from: "sender@hermex.test",
          fromName: "Sender",
          to: [],
          subject: "Archived Contract",
          body: "",
          preview: "Contract preview",
          date: "2026-01-10T12:00:00Z",
          read: true,
          starred: false,
          folder: "inbox",
          hasAttachments: false,
          size: 512,
          retentionDate: "2027-01-10T12:00:00Z",
        },
      ],
      total: 1,
      unread: 0,
    })
    vi.spyOn(api, "getArchiveMessage").mockResolvedValue({
      id: "inbox:5",
      from: "sender@hermex.test",
      fromName: "Sender",
      to: ["alice@hermex.test"],
      subject: "Archived Contract",
      body: "Contract body",
      bodyType: "text",
      preview: "Contract preview",
      date: "2026-01-10T12:00:00Z",
      read: true,
      starred: false,
      folder: "inbox",
      hasAttachments: false,
      size: 512,
      retentionDate: "2027-01-10T12:00:00Z",
    })
    const restoreSpy = vi.spyOn(api, "restoreFromArchive").mockResolvedValue({ ok: true, moved: 1 })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <OnlineArchivePage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("Online Archive - alice@hermex.test")
    expect(container.textContent).toContain("Archived Contract")

    const rowSubject = Array.from(container.querySelectorAll("div")).find((el) => el.textContent === "Archived Contract")
    await act(async () => {
      rowSubject?.dispatchEvent(new MouseEvent("click", { bubbles: true }))
    })
    expect(container.textContent).toContain("Contract body")
    expect(container.textContent).toContain("2027-01-10")

    const restoreBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Restore to Primary Mailbox"),
    ) as HTMLButtonElement
    await act(async () => {
      restoreBtn.click()
    })
    expect(restoreSpy).toHaveBeenCalledWith(["inbox:5"])
  })
})
