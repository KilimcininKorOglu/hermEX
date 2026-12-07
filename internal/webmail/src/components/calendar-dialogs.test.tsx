import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { CalendarImportDialog } from "./calendar-import-dialog"
import { CalendarSubscriptionDialog } from "./calendar-subscription-dialog"
import { CalendarPublicShareDialog } from "./calendar-public-share-dialog"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("Calendar dialogs (Import, Subscriptions, Public Share)", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders CalendarSubscriptionDialog and lists existing subscriptions", async () => {
    vi.spyOn(api, "listCalendarSubscriptions").mockResolvedValue({
      enabled: true,
      subscriptions: [
        {
          id: 7,
          name: "TR Holidays",
          url: "https://example.com/holidays.ics",
          color: "#10b981",
          enabled: true,
          refreshIntervalSec: 3600,
          lastSyncAt: 1700000000,
          nextSyncAt: 1700003600,
          lastStatus: "ok",
          lastError: "",
          eventCount: 12,
        },
      ],
    })
    const syncSpy = vi.spyOn(api, "syncCalendarSubscription").mockResolvedValue({
      id: 7,
      name: "TR Holidays",
      url: "https://example.com/holidays.ics",
      color: "#10b981",
      enabled: true,
      refreshIntervalSec: 3600,
      lastSyncAt: 1700000100,
      nextSyncAt: 1700003700,
      lastStatus: "not_modified",
      lastError: "",
      eventCount: 12,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <CalendarSubscriptionDialog open onOpenChange={() => undefined} onChanged={() => undefined} />
        </I18nProvider>,
      )
    })

    expect(document.body.textContent).toContain("TR Holidays")
    expect(document.body.textContent).toContain("https://example.com/holidays.ics")

    const syncBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.getAttribute("title")?.toLowerCase().includes("sync"),
    ) as HTMLButtonElement
    await act(async () => {
      syncBtn.click()
    })
    expect(syncSpy).toHaveBeenCalledWith(7)
    act(() => root.unmount())
  })

  it("renders CalendarPublicShareDialog and rotates tokens", async () => {
    vi.spyOn(api, "listCalendarPublicLinks").mockResolvedValue({
      enabled: true,
      maxDetailLevel: "full",
      links: [
        {
          id: 3,
          calendarId: "calendar",
          label: "Guest Link",
          token: "tok123",
          webUrl: "/cal/public/tok123",
          icsUrl: "/cal/public/tok123.ics",
          detailLevel: "limited",
          enabled: true,
          expiresAt: 0,
          lastAccessedAt: 0,
          accessCount: 0,
          createdAt: 1700000000,
        },
      ],
    })
    const rotSpy = vi.spyOn(api, "rotateCalendarPublicLink").mockResolvedValue({
      id: 3,
      calendarId: "calendar",
      label: "Guest Link",
      token: "tok456",
      webUrl: "/cal/public/tok456",
      icsUrl: "/cal/public/tok456.ics",
      detailLevel: "limited",
      enabled: true,
      expiresAt: 0,
      lastAccessedAt: 0,
      accessCount: 0,
      createdAt: 1700000000,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <CalendarPublicShareDialog
            open
            onOpenChange={() => undefined}
            calendars={[{ id: "calendar", name: "Calendar", isDefault: true }]}
          />
        </I18nProvider>,
      )
    })

    expect(document.body.textContent).toContain("Guest Link")
    const rotBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.getAttribute("title")?.toLowerCase().includes("rotate") || b.getAttribute("title")?.toLowerCase().includes("yenile"),
    ) as HTMLButtonElement
    await act(async () => {
      rotBtn.click()
    })
    expect(rotSpy).toHaveBeenCalledWith(3)
    act(() => root.unmount())
  })

  it("renders CalendarImportDialog policy options", async () => {
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <CalendarImportDialog
            open
            onOpenChange={() => undefined}
            calendars={[{ id: "calendar", name: "Calendar", isDefault: true }]}
            onImported={() => undefined}
          />
        </I18nProvider>,
      )
    })
    expect(document.body.textContent).toContain("calendar.import.policySkip")
    expect(document.body.textContent).toContain("calendar.import.policyUpdate")
    expect(document.body.textContent).toContain("calendar.import.policyDuplicate")
    act(() => root.unmount())
  })
})
