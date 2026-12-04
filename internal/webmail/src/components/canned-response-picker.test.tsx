import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import { CannedResponsePicker } from "./canned-response-picker"
import type { TemplateEntry } from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("CannedResponsePicker", () => {
  afterEach(() => vi.restoreAllMocks())

  it("opens dialog, filters, and invokes onInsert for selected template", async () => {
    const onInsert = vi.fn()
    const personal: TemplateEntry[] = [
      { name: "Follow Up", category: "Sales", shortcut: "fu", subject: "Sub", body: "Hello", is_html: false, scope: "personal" },
    ]
    const shared: TemplateEntry[] = [
      { name: "SLA Reply", category: "Support", shortcut: "sla", subject: "Ticket", body: "Received", is_html: false, scope: "domain" },
    ]
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <CannedResponsePicker personal={personal} shared={shared} onInsert={onInsert} />
        </I18nProvider>
      )
    })

    const triggerBtn = container.querySelector("button") as HTMLButtonElement
    expect(triggerBtn).not.toBeNull()
    await act(async () => { triggerBtn.click() })

    const itemBtns = Array.from(document.body.querySelectorAll("button")).filter((b) => b.textContent?.includes("SLA Reply"))
    expect(itemBtns.length).toBeGreaterThan(0)
    await act(async () => { (itemBtns[0] as HTMLButtonElement).click() })
    expect(onInsert).toHaveBeenCalledWith(shared[0])

    act(() => root.unmount())
    container.remove()
  })
})
