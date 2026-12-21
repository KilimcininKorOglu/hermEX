import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { QuickStepsSection } from "./quick-steps-section"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function setInputValue(input: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set
  setter?.call(input, value)
  input.dispatchEvent(new Event("input", { bubbles: true }))
  input.dispatchEvent(new Event("change", { bubbles: true }))
}

describe("QuickStepsSection", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("loads, creates, and deletes quick steps", async () => {
    vi.spyOn(api, "listQuickSteps").mockResolvedValue({
      quick_steps: [
        {
          id: 1,
          name: "Archive Read",
          ordinal: 0,
          actions: [{ type: "mark_read" }, { type: "archive" }],
        },
      ],
    })
    const createSpy = vi.spyOn(api, "createQuickStep").mockResolvedValue({
      id: 2,
      name: "Reply Draft",
      ordinal: 1,
      actions: [{ type: "reply", body: "Received" }],
    })
    const deleteSpy = vi.spyOn(api, "deleteQuickStep").mockResolvedValue()

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <QuickStepsSection />
        </I18nProvider>,
      )
    })

    expect(container.textContent).toContain("Archive Read")

    const nameInput = container.querySelector<HTMLInputElement>('input[placeholder="Quick Step name"]')
    expect(nameInput).toBeTruthy()
    await act(async () => {
      setInputValue(nameInput!, "Reply Draft")
    })

    const addBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.trim() === "Add",
    )
    expect(addBtn).toBeTruthy()
    await act(async () => {
      addBtn?.click()
    })

    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({ name: "Reply Draft" }),
    )

    const delBtn = container.querySelector<HTMLButtonElement>('button[aria-label="Remove Archive Read"]')
    expect(delBtn).toBeTruthy()
    await act(async () => {
      delBtn?.click()
    })

    expect(deleteSpy).toHaveBeenCalledWith(1)
  })
})
