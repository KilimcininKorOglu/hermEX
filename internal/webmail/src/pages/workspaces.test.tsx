import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { afterEach, describe, expect, it, vi } from "vitest"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { WorkspacesPage } from "./workspaces"

const switchMailbox = vi.fn()

vi.mock("@/contexts/MailboxContext", () => ({
  useMailbox: () => ({ switchMailbox }),
}))

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function flush(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

describe("WorkspacesPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
    switchMailbox.mockReset()
  })

  it("renders workspace bundle actions and switches mailbox on click", async () => {
    vi.spyOn(api, "getWorkspaces").mockResolvedValue({
      workspaces: [
        {
          id: "ws_1",
          address: "acme@ws.test",
          name: "Acme Project",
          category: "client",
          client_name: "Acme Corp",
          status: "active",
          copy_to_members: false,
          member_send_as: true,
          auto_sent_copy: true,
          caller_role: "owner",
          members: [{ email: "alice@ws.test", role: "owner", copy_inbox: true }],
        },
      ],
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <MemoryRouter>
            <WorkspacesPage />
          </MemoryRouter>
        </I18nProvider>,
      )
      await flush()
    })

    expect(container.textContent).toContain("Acme Project")
    expect(container.textContent).toContain("acme@ws.test")

    const buttons = Array.from(container.querySelectorAll("button"))
    const mailBtn = buttons.find((b) => b.textContent?.includes("Mail") || b.textContent?.includes("Posta"))
    expect(mailBtn).toBeTruthy()
    await act(async () => {
      mailBtn?.click()
      await flush()
    })
    expect(switchMailbox).toHaveBeenCalledWith("acme@ws.test", "acme@ws.test")

    await act(async () => {
      root.unmount()
    })
  })
})
