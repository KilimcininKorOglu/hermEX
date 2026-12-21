import { act } from "react"
import { createRoot } from "react-dom/client"
import { afterEach, describe, expect, it, vi } from "vitest"
import { DelegatesSection } from "./delegates-section"
import api from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({ t: (key: string) => key }),
}))

describe("DelegatesSection autoMap toggle", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders autoMap checked by default and sends autoMap=false on toggle", async () => {
    vi.spyOn(api, "getDelegations").mockResolvedValue({
      deliverMeetingRequests: "DelegatesAndMe",
      delegations: [
        {
          id: "d1",
          owner: "alice@hermex.test",
          grantee: "bob@hermex.test",
          mailbox: "alice@hermex.test",
          rights: "read",
          canSendAs: false,
          canSendOnBehalf: true,
          receiveCopiesOfMeetingMessages: false,
          viewPrivateItems: false,
          autoMap: true,
          createdAt: "2026-12-21T00:00:00Z",
        },
      ],
    })
    vi.spyOn(api, "getSentCopy").mockResolvedValue({ forSendAs: false, forSendOnBehalf: false, exclusive: false })
    const updSpy = vi.spyOn(api, "updateDelegateSettings").mockResolvedValue({ deliverMeetingRequests: "DelegatesAndMe" })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(<DelegatesSection />)
      await Promise.resolve()
    })

    const boxes = Array.from(container.querySelectorAll("input[type='checkbox']")) as HTMLInputElement[]
    expect(boxes.length).toBeGreaterThanOrEqual(3)
    const autoMapBox = boxes[2]
    expect(autoMapBox.checked).toBe(true)

    await act(async () => {
      autoMapBox.click()
      await Promise.resolve()
    })
    expect(updSpy).toHaveBeenCalledWith({ grantee: "bob@hermex.test", autoMap: false })

    await act(async () => {
      root.unmount()
    })
  })
})
