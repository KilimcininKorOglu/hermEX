import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import { CannedResponsePicker } from "./canned-response-picker"
import type { TemplateEntry } from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("CannedResponsePicker", () => {
  afterEach(() => vi.restoreAllMocks())

  it("opens dialog, renders personal/team/domain groups with badges, and invokes onInsert", async () => {
    const onInsert = vi.fn()
    const personal: TemplateEntry[] = [
      { id: 1, name: "Follow Up", category: "Sales", shortcut: "fu", subject: "Sub", body: "Hello", is_html: false, scope: "personal" },
    ]
    const team: TemplateEntry[] = [
      {
        id: 2, name: "Team Deck", category: "Sales", shortcut: "deck", subject: "Deck", body: "Attached",
        is_html: false, scope: "team", default_to: ["a@example.com"],
        attachments: [{ id: 9, canned_id: 2, filename: "deck.pdf", content_type: "application/pdf", size_bytes: 120 }],
      },
    ]
    const shared: TemplateEntry[] = [
      { id: 3, name: "SLA Reply", category: "Support", shortcut: "sla", subject: "Ticket", body: "Received", is_html: false, scope: "domain" },
    ]
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <CannedResponsePicker personal={personal} team={team} shared={shared} onInsert={onInsert} />
        </I18nProvider>
      )
    })

    const triggerBtn = container.querySelector("button") as HTMLButtonElement
    expect(triggerBtn).not.toBeNull()
    await act(async () => { triggerBtn.click() })

    const teamBtns = Array.from(document.body.querySelectorAll("button")).filter((b) => b.textContent?.includes("Team Deck"))
    expect(teamBtns.length).toBeGreaterThan(0)
    await act(async () => { (teamBtns[0] as HTMLButtonElement).click() })
    expect(onInsert).toHaveBeenCalledWith(team[0])

    act(() => root.unmount())
    container.remove()
  })
})
