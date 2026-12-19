import { act } from "react"
import { createRoot } from "react-dom/client"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { StructuredCards } from "./structured-cards"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function flushPromises(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

describe("StructuredCards", () => {
  beforeEach(() => {
    vi.stubGlobal("open", vi.fn())
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: vi.fn().mockResolvedValue(undefined) },
      configurable: true,
    })
  })

  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
    vi.unstubAllGlobals()
  })

  it("renders unverified flight card, copies PNR, adds to calendar, and confirms external link", async () => {
    const createSpy = vi.spyOn(api, "createCalendarEvent").mockResolvedValueOnce({
      uid: "ev-1",
      summary: "Turkish Airlines TK1983",
      start: "2026-12-22T08:15:00+03:00",
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <StructuredCards
            info={{
              authVerified: false,
              allowExternalActions: true,
              cards: [
                {
                  type: "flight",
                  source: "jsonld",
                  title: "Turkish Airlines TK1983",
                  subtitle: "IST -> LHR",
                  status: "ReservationConfirmed",
                  code: "PNR-42",
                  codeKey: "pnr",
                  fields: [{ key: "gate", value: "B4" }],
                  actions: [{ kind: "checkin", url: "https://airline.example/checkin", domain: "airline.example" }],
                  calendar: {
                    summary: "Turkish Airlines TK1983",
                    start: "2026-12-22T08:15:00+03:00",
                    location: "Istanbul IST",
                  },
                },
              ],
            }}
          />
        </I18nProvider>,
      )
      await flushPromises()
    })

    expect(container.textContent).toContain("Turkish Airlines TK1983")
    expect(container.textContent).toContain("Unverified sender")

    const copyBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("PNR-42"),
    )
    expect(copyBtn).toBeDefined()
    await act(async () => {
      copyBtn?.click()
      await flushPromises()
    })
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith("PNR-42")

    const calBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Add to calendar"),
    )
    expect(calBtn).toBeDefined()
    await act(async () => {
      calBtn?.click()
      await flushPromises()
    })
    expect(createSpy).toHaveBeenCalledTimes(1)

    const extBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("airline.example"),
    )
    expect(extBtn).toBeDefined()
    await act(async () => {
      extBtn?.click()
      await flushPromises()
    })
    expect(window.open).not.toHaveBeenCalled()

    const confirmBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Open link"),
    )
    expect(confirmBtn).toBeDefined()
    await act(async () => {
      confirmBtn?.click()
      await flushPromises()
    })
    expect(window.open).toHaveBeenCalledWith("https://airline.example/checkin", "_blank", "noopener,noreferrer")
  })
})
