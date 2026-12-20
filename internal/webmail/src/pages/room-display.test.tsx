import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter, Route, Routes } from "react-router-dom"
import { describe, expect, it, vi, beforeEach } from "vitest"
import api from "@/utils/api"
import { RoomDisplayPage } from "@/pages/room-display"

vi.mock("@/utils/api", () => ({
  default: {
    createRoomKioskSession: vi.fn(),
    getRoomKioskDisplay: vi.fn(),
    bookRoomNow: vi.fn(),
    checkInRoomKiosk: vi.fn(),
    endRoomMeetingEarly: vi.fn(),
    createPublicRoomServiceRequest: vi.fn(),
  },
}))

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({ t: (k: string) => k }),
}))

describe("RoomDisplayPage", () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.mocked(api.createRoomKioskSession).mockResolvedValue({ ok: true, slug: "boardroom", roomEmail: "boardroom@hermex.test", pinRequired: false })
    vi.mocked(api.getRoomKioskDisplay).mockResolvedValue({
      display: {
        roomEmail: "boardroom@hermex.test",
        roomName: "Boardroom A",
        slug: "boardroom",
        capacity: 12,
        amenities: ["TV"],
        linkedEquipment: ["projector-1@hermex.test"],
        timezone: "UTC",
        serverTime: "2026-12-20T10:00:00Z",
        status: "free",
        pinRequired: false,
        checkinRequired: true,
        checkinOpenMinutes: 10,
        autoReleaseMinutes: 15,
        allowServiceRequests: true,
        canCheckIn: false,
        canEndEarly: false,
        bookNowDurations: [15, 30],
        next: {
          icalUid: "priv-1",
          start: "2026-12-20T10:45:00Z",
          end: "2026-12-20T11:15:00Z",
          subject: "",
          isPrivate: true,
        },
        upcoming: [],
      },
      cateringItems: [{ id: 1, domain_id: 0, name: "Coffee", category: "beverage", unit: "pot", description: "", default_notify_email: "", active: true, sort_order: 0 }],
    })
    vi.mocked(api.bookRoomNow).mockResolvedValue({ icalUid: "new-1", start: "2026-12-20T10:00:00Z", end: "2026-12-20T10:15:00Z" })
  })

  it("pairs via URL token, masks private meetings, and books 15 minutes", async () => {
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={["/rooms/boardroom/display?token=abc123"]}>
          <Routes>
            <Route path="/rooms/:slug/display" element={<RoomDisplayPage />} />
          </Routes>
        </MemoryRouter>
      )
    })
    await act(async () => {
      await Promise.resolve()
    })
    expect(api.createRoomKioskSession).toHaveBeenCalledWith("boardroom", "abc123")
    expect(container.textContent).toContain("Boardroom A")
    expect(container.textContent).toContain("roomKiosk.privateMeeting")

    const bookBtn = Array.from(container.querySelectorAll("button")).find((b) => b.textContent?.includes("roomKiosk.bookMinutes"))
    expect(bookBtn).toBeTruthy()
    await act(async () => {
      bookBtn?.click()
    })
    expect(api.bookRoomNow).toHaveBeenCalledWith("boardroom", {
      pin: undefined,
      durationMinutes: 15,
      subject: undefined,
      organizerName: undefined,
    })
    await act(async () => {
      root.unmount()
    })
    container.remove()
  })
})
