import { act } from "react"
import { createRoot } from "react-dom/client"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { UserMCPCard } from "./user-mcp-card"
import api from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({ t: (k: string) => k }),
}))
vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}))

function setNativeValue(el: HTMLInputElement, value: string): void {
  const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value")?.set
  setter?.call(el, value)
  el.dispatchEvent(new Event("input", { bubbles: true }))
}

describe("UserMCPCard", () => {
  beforeEach(() => {
    vi.spyOn(api, "getUserMCPSettings").mockResolvedValue({
      endpoint: "https://mail.example.test/mcp/user",
      enabled: true,
      allow_send: false,
      allow_shared: true,
      allow_public_folders: true,
      rate_limit_per_min: 60,
      max_token_ttl_days: 90,
      max_body_bytes: 65536,
      available_scopes: ["mcp:mail.read", "mcp:mail.send", "mcp:shared", "mcp:public_folders"],
    })
    vi.spyOn(api, "listUserMCPTokens").mockResolvedValue({ tokens: [] })
    vi.spyOn(api, "listUserMCPAudit").mockResolvedValue({
      events: [
        {
          id: 10,
          occurred_at: 1735000000,
          action: "user_mcp.list_mail",
          outcome: "success",
          auth_method: "user_mcp_token",
          auth_token_name: "AI",
          target_type: "folder",
          target: "inbox",
          remote_ip: "127.0.0.1",
        },
      ],
    })
  })

  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders endpoint, disables mcp:mail.send when admin policy forbids it, and mints a token once", async () => {
    const createSpy = vi.spyOn(api, "createUserMCPToken").mockResolvedValue({
      token: "hxumcp_secret_value_once",
      info: {
        id: 1,
        user_id: 2,
        username: "alice@example.test",
        name: "My AI",
        prefix: "hxumcp_secret",
        scopes: ["mcp:mail.read"],
        created_at: 1735000000,
        expires_at: 1736000000,
        last_used_at: 0,
      },
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(<UserMCPCard />)
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(container.textContent).toContain("https://mail.example.test/mcp/user")
    expect(container.textContent).toContain("user_mcp.list_mail")

    const labels = Array.from(container.querySelectorAll("label"))
    const sendLabel = labels.find((el) => el.textContent?.includes("mcp:mail.send"))
    const sendBox = sendLabel?.querySelector("input[type='checkbox']") as HTMLInputElement
    expect(sendBox.disabled).toBe(true)
    expect(sendBox.checked).toBe(false)

    const nameInput = container.querySelector("#user-mcp-name") as HTMLInputElement
    await act(async () => {
      setNativeValue(nameInput, "My AI")
      await Promise.resolve()
    })

    const buttons = Array.from(container.querySelectorAll("button"))
    const createBtn = buttons.find((el) => el.textContent?.includes("settings.userMcp.create"))
    expect(createBtn).toBeTruthy()
    await act(async () => {
      createBtn?.click()
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(createSpy).toHaveBeenCalledWith({
      name: "My AI",
      scopes: ["mcp:mail.read"],
      ttl_days: 30,
    })
    expect(container.textContent).toContain("hxumcp_secret_value_once")

    await act(async () => {
      root.unmount()
    })
  })
})
