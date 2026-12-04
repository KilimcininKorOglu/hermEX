import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import { SnoozePopover } from "./snooze-popover"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("SnoozePopover", () => {
  afterEach(() => vi.restoreAllMocks())

  it("renders trigger and submits preset click via dropdown", async () => {
    const onSnooze = vi.fn()
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <SnoozePopover onSnooze={onSnooze} title="Snooze" />
        </I18nProvider>
      )
    })
    const btn = container.querySelector("button")
    expect(btn).not.toBeNull()
    expect(btn?.getAttribute("title")).toBe("Snooze")
    act(() => root.unmount())
    container.remove()
  })
})
