import { act } from "react"
import { createRoot } from "react-dom/client"
import { describe, expect, it, vi } from "vitest"
import api from "@/utils/api"
import { RoomServicePicker, type PendingRoomService } from "@/components/room-service-picker"

vi.mock("@/utils/api", () => ({
  default: {
    getCateringCatalog: vi.fn(),
  },
}))

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({ t: (k: string) => k }),
}))

describe("RoomServicePicker", () => {
  it("lists linked equipment and adds selected catering item", async () => {
    vi.mocked(api.getCateringCatalog).mockResolvedValue({
      enabled: true,
      items: [{ id: 5, domain_id: 0, name: "Tea Tray", category: "beverage", unit: "tray", description: "", default_notify_email: "", active: true, sort_order: 1 }],
    })
    const onChange = vi.fn<(next: PendingRoomService[]) => void>()
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <RoomServicePicker
          selectedRooms={[{ email: "boardroom@hermex.test", name: "Boardroom", amenities: ["TV"], linkedEquipment: ["projector-1@hermex.test"] }]}
          items={[]}
          onChange={onChange}
        />
      )
    })
    await act(async () => {
      await Promise.resolve()
    })
    expect(container.textContent).toContain("Tea Tray")
    const eqBtn = Array.from(container.querySelectorAll("button")).find((b) => b.textContent?.trim() === "projector-1@hermex.test")
    expect(eqBtn).toBeTruthy()
    await act(async () => {
      eqBtn?.click()
    })
    expect(onChange).toHaveBeenCalledWith([
      { requestType: "equipment", equipmentEmail: "projector-1@hermex.test", itemName: "projector-1@hermex.test", quantity: 1, notes: "" },
    ])
    await act(async () => {
      root.unmount()
    })
    container.remove()
  })
})
