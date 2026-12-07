import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { SchedulingAssistant } from "./scheduling-assistant"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("SchedulingAssistant", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders attendee timeline rows, suggested times, and picks a slot on click", async () => {
    vi.spyOn(api, "getFreeBusy").mockResolvedValue({
      freeBusy: [
        {
          user: "alice@hermex.test",
          status: "ok",
          busy: [{ start: "2026-06-19T09:00:00Z", end: "2026-06-19T10:00:00Z", status: 2, busyType: "busy" }],
          workingHours: { timezone: "UTC", startMinute: 540, endMinute: 1080, workDays: [1, 2, 3, 4, 5] },
        },
        {
          user: "bob@hermex.test",
          status: "ok",
          busy: [{ start: "2026-06-19T10:00:00Z", end: "2026-06-19T11:00:00Z", status: 3, busyType: "oof" }],
          workingHours: { timezone: "UTC", startMinute: 540, endMinute: 1080, workDays: [1, 2, 3, 4, 5] },
        },
      ],
    })
    vi.spyOn(api, "findMeetingTime").mockResolvedValue({
      suggestions: [
        {
          start: "2026-06-19T11:00:00Z",
          end: "2026-06-19T11:30:00Z",
          score: 800,
          allFree: true,
          withinWorkHours: true,
          availableCount: 2,
          totalCount: 2,
          conflicts: [],
          outsideWorkHours: [],
        },
      ],
    })

    const onSelectSlot = vi.fn()
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)

    await act(async () => {
      root.render(
        <I18nProvider>
          <SchedulingAssistant
            attendees={["alice@hermex.test", "bob@hermex.test"]}
            date="2026-06-19"
            durationMinutes={30}
            onSelectSlot={onSelectSlot}
          />
        </I18nProvider>,
      )
    })

    expect(document.body.textContent).toContain("alice@hermex.test")
    expect(document.body.textContent).toContain("bob@hermex.test")
    expect(document.body.textContent).toContain("11:00")

    const slotBtn = document.body.querySelector('button[aria-label="alice@hermex.test 12:00 free"]') as HTMLButtonElement
    expect(slotBtn).toBeTruthy()
    await act(async () => {
      slotBtn.click()
    })
    expect(onSelectSlot).toHaveBeenCalledWith("2026-06-19T12:00:00.000Z", "2026-06-19T12:30:00.000Z")
    act(() => root.unmount())
  })
})
