import { act } from "react"
import { createRoot } from "react-dom/client"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { MailTipsBanner, useMailTips } from "./mail-tips-banner"
import api from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

vi.mock("@/hooks/useI18n", () => ({
  useI18n: () => ({
    t: (key: string, params?: Record<string, string>) => {
      if (!params) return key
      return `${key}:${Object.entries(params).map(([k, v]) => `${k}=${v}`).join(",")}`
    },
  }),
}))

function HookHarness({ from, recipients }: { from: string; recipients: string[] }) {
  const { items, signature } = useMailTips(from, recipients)
  return <MailTipsBanner items={items} signature={signature} attachmentBytes={2048} />
}

describe("MailTipsBanner", () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    document.body.innerHTML = ""
    vi.useRealTimers()
    vi.restoreAllMocks()
  })

  it("debounces MailTips requests and renders dismissible warnings", async () => {
    const spy = vi.spyOn(api, "getMailTips").mockResolvedValue({
      items: [
        {
          email_address: "bob@hermex.test",
          routing_type: "SMTP",
          scope: 2,
          out_of_office: { message: "On PTO" },
          custom_mail_tip: "Use chat",
          mailbox_full: true,
          max_message_size: 1024,
        },
        {
          email_address: "eng@hermex.test",
          routing_type: "SMTP",
          scope: 2,
          is_moderated: true,
          total_member_count: 4,
          external_member_count: 1,
        },
      ],
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(<HookHarness from="alice@hermex.test" recipients={["bob@hermex.test", "eng@hermex.test"]} />)
    })
    expect(spy).not.toHaveBeenCalled()

    await act(async () => {
      vi.advanceTimersByTime(300)
      await Promise.resolve()
    })
    expect(spy).toHaveBeenCalledTimes(1)
    expect(container.querySelector("[role='status']")).not.toBeNull()
    const text = container.textContent ?? ""
    expect(text).toContain("On PTO")
    expect(text).toContain("Use chat")
    expect(text).toContain("mailboxFull")
    expect(text).toContain("maxMessageSize")
    expect(text).toContain("moderated")
    expect(text).toContain("count=4")
    expect(text).toContain("count=1")

    const dismissBtn = container.querySelector("button[aria-label='compose.mailTips.dismiss']") as HTMLButtonElement | null
    expect(dismissBtn).not.toBeNull()
    await act(async () => {
      dismissBtn?.click()
    })
    expect(container.querySelector("[role='status']")).toBeNull()
  })
})
