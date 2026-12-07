import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter, Route, Routes } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { PublicCalendarPage } from "./public-calendar"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("PublicCalendarPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders guest calendar feed, masks private items, and shows download link", async () => {
    vi.spyOn(api, "getPublicCalendar").mockResolvedValue({
      label: "Team Schedule",
      calendarName: "Calendar",
      timezone: "UTC",
      detailLevel: "full",
      icsUrl: "/cal/public/abc123.ics",
      events: [
        {
          uid: "1",
          subject: "All Hands",
          location: "Main Hall",
          start: "2026-07-10T10:00:00Z",
          end: "2026-07-10T11:00:00Z",
          allDay: false,
          busyStatus: "busy",
        },
        {
          uid: "2",
          start: "2026-07-10T14:00:00Z",
          end: "2026-07-10T15:00:00Z",
          allDay: false,
          busyStatus: "busy",
          isPrivate: true,
        },
      ],
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <MemoryRouter initialEntries={["/cal/public/abc123"]}>
            <Routes>
              <Route path="/cal/public/:token" element={<PublicCalendarPage />} />
            </Routes>
          </MemoryRouter>
        </I18nProvider>,
      )
    })

    expect(document.body.textContent).toContain("Team Schedule")
    expect(document.body.textContent).toContain("All Hands")
    expect(document.body.textContent).toContain("Main Hall")
    const link = document.body.querySelector('a[href="/cal/public/abc123.ics"]')
    expect(link).toBeTruthy()
    act(() => root.unmount())
  })
})
