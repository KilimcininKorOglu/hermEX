import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import { MailboxProvider } from "@/contexts/MailboxContext"
import api from "@/utils/api"
import { FollowUpBoardPage } from "./board"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("FollowUpBoardPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders three columns with synced cards", async () => {
    vi.spyOn(api, "getKanbanBoard").mockResolvedValue({
      settings: {
        enabled: true,
        syncFollowupFlag: true,
        includeFlagged: true,
        todoLabel: "Board: Todo",
        waitingLabel: "Board: Waiting",
        doneLabel: "Board: Done",
        maxItems: 200,
      },
      columns: {
        todo: [
          {
            id: "inbox:1",
            folder: "inbox",
            column: "todo",
            subject: "Prepare Q1 invoice",
            from: "billing@example.test",
            date: "2026-10-01T08:00:00Z",
            read: false,
            labels: ["Board: Todo"],
            followupStatus: 2,
          },
        ],
        waiting: [
          {
            id: "inbox:2",
            folder: "inbox",
            column: "waiting",
            subject: "Approve vendor NDA",
            from: "legal@example.test",
            date: "2026-10-02T09:00:00Z",
            read: true,
            labels: ["Board: Waiting"],
            followupStatus: 2,
          },
        ],
        done: [],
      },
    })
    vi.spyOn(api, "getSharedMailboxes").mockResolvedValue({ shared_mailboxes: [] })
    vi.spyOn(api, "getMail").mockResolvedValue({ emails: [], total: 0, unread: 0 })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={["/board"]}>
          <I18nProvider>
            <MailboxProvider personalEmail="alice@example.test">
              <FollowUpBoardPage />
            </MailboxProvider>
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("Prepare Q1 invoice")
    expect(container.textContent).toContain("Approve vendor NDA")
    expect(container.textContent).toContain("To do")
    expect(container.textContent).toContain("Waiting")
    expect(container.textContent).toContain("Done")
  })

  it("shows disabled policy notice when board is turned off", async () => {
    vi.spyOn(api, "getKanbanBoard").mockRejectedValue(new Error("follow-up board is disabled by policy"))
    vi.spyOn(api, "getSharedMailboxes").mockResolvedValue({ shared_mailboxes: [] })
    vi.spyOn(api, "getMail").mockResolvedValue({ emails: [], total: 0, unread: 0 })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={["/board"]}>
          <I18nProvider>
            <MailboxProvider personalEmail="alice@example.test">
              <FollowUpBoardPage />
            </MailboxProvider>
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("disabled by your administrator")
  })
})
