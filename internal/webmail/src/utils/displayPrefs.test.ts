import { describe, it, expect, afterEach } from "vitest"
import { applyUnreadBorder, applyHighContrast, applySmartDarkMail } from "./displayPrefs"

describe("displayPrefs", () => {
  afterEach(() => {
    delete document.documentElement.dataset.unreadBorder
    delete document.documentElement.dataset.contrast
    delete document.documentElement.dataset.smartDarkMail
  })

  it("sets and removes unreadBorder data attribute", () => {
    applyUnreadBorder(true)
    expect(document.documentElement.dataset.unreadBorder).toBe("true")
    applyUnreadBorder(false)
    expect(document.documentElement.dataset.unreadBorder).toBeUndefined()
  })

  it("sets and removes high contrast data attribute", () => {
    applyHighContrast(true)
    expect(document.documentElement.dataset.contrast).toBe("high")
    applyHighContrast(false)
    expect(document.documentElement.dataset.contrast).toBeUndefined()
  })

  it("sets smartDarkMail data attribute", () => {
    applySmartDarkMail(true)
    expect(document.documentElement.dataset.smartDarkMail).toBe("true")
    applySmartDarkMail(false)
    expect(document.documentElement.dataset.smartDarkMail).toBe("false")
  })
})
