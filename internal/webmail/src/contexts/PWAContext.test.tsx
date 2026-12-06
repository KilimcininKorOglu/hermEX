import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { PWAProvider, usePWA, type PWAContextValue } from "./PWAContext"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function Probe({ onValue }: { onValue: (val: PWAContextValue) => void }) {
  const val = usePWA()
  onValue(val)
  return null
}

describe("PWAProvider", () => {
  afterEach(() => {
    vi.restoreAllMocks()
    Object.defineProperty(navigator, "onLine", { configurable: true, value: true })
  })

  it("tracks online/offline transitions and dispatches hermex:mail-changed on reconnect", () => {
    Object.defineProperty(navigator, "onLine", { configurable: true, value: true })
    const ref: { current: PWAContextValue | null } = { current: null }
    const mailChanged = vi.fn()
    window.addEventListener("hermex:mail-changed", mailChanged)

    const container = document.createElement("div")
    const root = createRoot(container)
    act(() => {
      root.render(
        <PWAProvider>
          <Probe onValue={(v) => { ref.current = v }} />
        </PWAProvider>,
      )
    })

    expect(ref.current?.isOnline).toBe(true)

    act(() => {
      window.dispatchEvent(new Event("offline"))
    })
    expect(ref.current?.isOnline).toBe(false)
    expect(mailChanged).toHaveBeenCalledTimes(0)

    act(() => {
      window.dispatchEvent(new Event("online"))
    })
    expect(ref.current?.isOnline).toBe(true)
    expect(mailChanged).toHaveBeenCalledTimes(1)

    window.removeEventListener("hermex:mail-changed", mailChanged)
    act(() => root.unmount())
  })

  it("captures beforeinstallprompt and clears it after promptInstall", async () => {
    const ref: { current: PWAContextValue | null } = { current: null }
    const container = document.createElement("div")
    const root = createRoot(container)
    act(() => {
      root.render(
        <PWAProvider>
          <Probe onValue={(v) => { ref.current = v }} />
        </PWAProvider>,
      )
    })

    expect(ref.current?.canInstall).toBe(false)

    const promptMock = vi.fn().mockResolvedValue(undefined)
    const ev = new Event("beforeinstallprompt", { cancelable: true }) as Event & {
      prompt: () => Promise<void>
      userChoice: Promise<{ outcome: "accepted" | "dismissed"; platform: string }>
    }
    ev.prompt = promptMock
    ev.userChoice = Promise.resolve({ outcome: "accepted", platform: "web" })

    act(() => {
      window.dispatchEvent(ev)
    })
    expect(ev.defaultPrevented).toBe(true)
    expect(ref.current?.canInstall).toBe(true)

    let accepted = false
    await act(async () => {
      accepted = (await ref.current?.promptInstall()) ?? false
    })
    expect(promptMock).toHaveBeenCalledTimes(1)
    expect(accepted).toBe(true)
    expect(ref.current?.canInstall).toBe(false)
    expect(ref.current?.isInstalled).toBe(true)

    act(() => root.unmount())
  })
})
