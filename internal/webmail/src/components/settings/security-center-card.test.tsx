import { act } from "react"
import { createRoot } from "react-dom/client"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { SecurityCenterCard } from "./security-center-card"
import api from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({ t: (k: string) => k }),
}))
vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

describe("SecurityCenterCard", () => {
  beforeEach(() => {
    vi.spyOn(api, "getSecurityCenter").mockResolvedValue({
      email_alerts: true,
      policy_alert_email: true,
      policy_enabled: true,
      current_session_id: "cur-jti",
      counts: {
        webmail_sessions: 2,
        admin_sessions: 1,
        oauth_grants: 1,
        app_passwords: 2,
        user_mcp_tokens: 1,
      },
      alerts: [
        {
          id: 9,
          email: "alice@example.test",
          protocol: "imap",
          auth_method: "password",
          outcome: "success",
          client_ip: "203.0.113.42",
          location_label: "Istanbul, Turkey",
          country_code: "TR",
          user_agent: "Thunderbird/128",
          device_label: "Thunderbird",
          is_new_device: true,
          is_suspicious: true,
          alert_reason: "new_device_after_failures",
          alert_dismissed: false,
          created_at: 1735000000,
        },
      ],
      login_history: [
        {
          id: 9,
          email: "alice@example.test",
          protocol: "imap",
          auth_method: "password",
          outcome: "success",
          client_ip: "203.0.113.42",
          location_label: "Istanbul, Turkey",
          country_code: "TR",
          user_agent: "Thunderbird/128",
          device_label: "Thunderbird",
          is_new_device: true,
          is_suspicious: true,
          alert_reason: "new_device_after_failures",
          alert_dismissed: false,
          created_at: 1735000000,
        },
      ],
    })
  })

  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders alert banner, history location, and dismisses alerts", async () => {
    const dismissSpy = vi.spyOn(api, "dismissSecurityAlerts").mockResolvedValue({ dismissed: 1 })
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(<SecurityCenterCard />)
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(container.textContent).toContain("settings.securityCenter.alertTitle")
    expect(container.textContent).toContain("203.0.113.42")
    expect(container.textContent).toContain("Istanbul, Turkey (TR)")

    const dismissBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("settings.securityCenter.dismissAll"),
    )
    expect(dismissBtn).toBeTruthy()
    await act(async () => {
      dismissBtn?.click()
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(dismissSpy).toHaveBeenCalledWith(0)
  })
})
