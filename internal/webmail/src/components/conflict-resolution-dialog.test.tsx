import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import type { ConflictPayload } from "@/utils/api"
import { ConflictResolutionDialog } from "./conflict-resolution-dialog"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const sampleConflict: ConflictPayload = {
  error: "conflict",
  currentEtag: '"12"',
  currentChangeKey: "12",
  lastEditor: "alice@hermesdns.com",
  lastModified: 1700000000,
  conflicts: [
    { field: "phone", yours: "111", server: "222" },
    { field: "company", yours: "Acme A", server: "Acme B" },
  ],
}

describe("ConflictResolutionDialog", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders conflicting fields and supports keep server, keep mine, and merge", async () => {
    const onKeepServer = vi.fn()
    const onKeepMine = vi.fn()
    const onMerge = vi.fn()
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <ConflictResolutionDialog
            open
            onOpenChange={() => undefined}
            conflict={sampleConflict}
            onKeepServer={onKeepServer}
            onKeepMine={onKeepMine}
            onMerge={onMerge}
          />
        </I18nProvider>,
      )
    })

    expect(document.body.textContent).toContain("alice@hermesdns.com")
    expect(document.body.textContent).toContain("111")
    expect(document.body.textContent).toContain("222")

    const phoneRadios = Array.from(document.body.querySelectorAll('input[name="conflict-phone"]')) as HTMLInputElement[]
    expect(phoneRadios.length).toBe(2)
    await act(async () => {
      phoneRadios[1].click()
    })

    const buttons = Array.from(document.body.querySelectorAll("button"))
    const mergeBtn = buttons.find((b) => b.textContent?.includes("Apply Merge") || b.textContent?.includes("Birleştir")) as HTMLButtonElement
    const serverBtn = buttons.find((b) => b.textContent?.includes("Keep Server") || b.textContent?.includes("Sunucudakini")) as HTMLButtonElement
    const mineBtn = buttons.find((b) => b.textContent?.includes("Keep Mine") || b.textContent?.includes("Benimkini")) as HTMLButtonElement

    await act(async () => {
      mergeBtn.click()
      serverBtn.click()
      mineBtn.click()
    })

    expect(onMerge).toHaveBeenCalledWith({ phone: "mine", company: "server" }, '"12"')
    expect(onKeepServer).toHaveBeenCalledTimes(1)
    expect(onKeepMine).toHaveBeenCalledWith('"12"')
    act(() => root.unmount())
  })
})
