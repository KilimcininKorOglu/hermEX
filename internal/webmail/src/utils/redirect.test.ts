import { describe, it, expect } from "vitest"
import { safeNextPath, withNextParam } from "./redirect"

describe("redirect helpers", () => {
  it("keeps safe relative paths and rejects open redirects", () => {
    expect(safeNextPath("/oauth/consent?client_id=tb&state=1")).toBe("/oauth/consent?client_id=tb&state=1")
    expect(safeNextPath("https://evil.example/phish")).toBe("/inbox")
    expect(safeNextPath("//evil.example")).toBe("/inbox")
    expect(safeNextPath("/\\evil.example")).toBe("/inbox")
    expect(safeNextPath("")).toBe("/inbox")
  })

  it("appends encoded next param when non-default", () => {
    expect(withNextParam("/login", "/oauth/consent?client_id=tb&state=abc")).toBe(
      "/login?next=%2Foauth%2Fconsent%3Fclient_id%3Dtb%26state%3Dabc",
    )
    expect(withNextParam("/login", "/inbox")).toBe("/login")
    expect(withNextParam("/second-factor", "https://attacker.example")).toBe("/second-factor")
  })
})
