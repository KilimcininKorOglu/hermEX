import { act } from "react"
import { createRoot } from "react-dom/client"
import { describe, it, expect, vi, beforeEach } from "vitest"
import { SeriesConflictPanel } from "./series-conflict-panel"
import { TimezoneDSTPreview } from "./timezone-dst-preview"
import api from "@/utils/api"

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({
    t: (key: string, params?: Record<string, string>) => {
      if (!params) return key
      return `${key}:${JSON.stringify(params)}`
    },
  }),
}))

async function flush(): Promise<void> {
  for (let i = 0; i < 4; i++) {
    await act(async () => {
      await Promise.resolve()
    })
  }
}

describe("SeriesConflictPanel and TimezoneDSTPreview", () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it("renders conflicting dates and excludes them on click", async () => {
    const spy = vi.spyOn(api, "checkSeriesConflicts").mockResolvedValue({
      horizonDays: 180,
      results: [
        {
          target: "boardroom@hermesdns.com",
          status: "ok",
          totalChecked: 4,
          acceptedCount: 3,
          conflictCount: 1,
          conflictPercent: 25,
          conflicts: [{ start: "2026-03-30T07:00:00Z", end: "2026-03-30T08:00:00Z" }],
        },
      ],
    })
    const onExclude = vi.fn()
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    try {
      await act(async () => {
        root.render(
          <SeriesConflictPanel
            start="2026-03-16T09:00"
            end="2026-03-16T10:00"
            allDay={false}
            recurrence="WEEKLY"
            timezone="Europe/Berlin"
            exDates={[]}
            targets={["boardroom@hermesdns.com"]}
            onExcludeDates={onExclude}
          />,
        )
      })
      await flush()
      expect(spy).toHaveBeenCalledTimes(1)
      expect(container.textContent).toContain("2026-03-30 07:00 UTC")
      const btn = container.querySelector("button")
      expect(btn).toBeTruthy()
      await act(async () => {
        btn?.click()
      })
      expect(onExclude).toHaveBeenCalledWith(["2026-03-30T07:00:00Z"])
    } finally {
      act(() => root.unmount())
      container.remove()
    }
  })

  it("renders DST shift warning for international attendees", async () => {
    vi.spyOn(api, "previewTimezoneDST").mockResolvedValue({
      baseTimezone: "Europe/Berlin",
      dstShifts: 1,
      occurrences: [
        {
          startUtc: "2026-03-09T14:00:00Z",
          endUtc: "2026-03-09T15:00:00Z",
          hasDstShift: true,
          participants: [
            { timezone: "America/New_York", localStart: "2026-03-09T10:00", localEnd: "2026-03-09T11:00", offset: "-0400", tzAbbr: "EDT", shiftMinutes: 60 },
          ],
        },
      ],
    })
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    try {
      await act(async () => {
        root.render(
          <TimezoneDSTPreview
            start="2026-03-02T15:00"
            end="2026-03-02T16:00"
            allDay={false}
            recurrence="WEEKLY"
            timezone="Europe/Berlin"
            exDates={[]}
            participants={["ny@hermesdns.com"]}
          />,
        )
      })
      await flush()
      expect(container.textContent).toContain("dstPreviewShiftTitle")
      expect(container.textContent).toContain("America/New_York 10:00 (+60m)")
    } finally {
      act(() => root.unmount())
      container.remove()
    }
  })
})
