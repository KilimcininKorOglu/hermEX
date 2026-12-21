import { act } from "react"
import { createRoot, type Root } from "react-dom/client"
import { afterEach, describe, expect, it, vi } from "vitest"
import { SchedulingAssistant } from "./scheduling-assistant"
import api from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const stableT = (key: string) => key

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({ t: stableT }),
}))

describe("SchedulingAssistant federation", () => {
  let root: Root | null = null

  afterEach(() => {
    if (root) {
      act(() => {
        root?.unmount()
      })
      root = null
    }
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders federated badge and non-private slot tooltip", async () => {
    vi.spyOn(api, "getFreeBusy").mockResolvedValue({
      freeBusy: [
        {
          user: "elif@sanalofis.com.tr",
          status: "ok",
          federated: true,
          busy: [
            {
              start: "2026-12-22T09:00:00Z",
              end: "2026-12-22T10:00:00Z",
              status: 2,
              busyType: "busy",
              subject: "Partner Sync",
              location: "Room 2",
            },
          ],
          workingHours: { timezone: "UTC", startMinute: 540, endMinute: 1020, workDays: [1, 2, 3, 4, 5] },
        },
      ],
    })
    vi.spyOn(api, "findMeetingTime").mockResolvedValue({ suggestions: [] })

    const container = document.createElement("div")
    document.body.appendChild(container)
    root = createRoot(container)
    await act(async () => {
      root?.render(<SchedulingAssistant attendees={["elif@sanalofis.com.tr"]} date="2026-12-22" />)
    })
    await act(async () => {
      await Promise.resolve()
    })

    expect(container.textContent).toContain("calendar.scheduling.federated")
    const busySlot = container.querySelector("button[aria-label='elif@sanalofis.com.tr 09:00 busy']")
    expect(busySlot?.getAttribute("title")).toBe("Partner Sync (Room 2)")
  })
})
