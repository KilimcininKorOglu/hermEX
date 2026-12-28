import { afterEach, describe, expect, it, vi } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { SenderMacroDialog } from "./sender-macro-dialog"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

async function flush() {
  await act(async () => {
    await Promise.resolve()
    await Promise.resolve()
  })
}

describe("SenderMacroDialog", () => {
  afterEach(() => {
    vi.restoreAllMocks()
    document.body.innerHTML = ""
  })

  it("loads a dry-run preview count and executes the confirmed action", async () => {
    const spy = vi.spyOn(api, "runSenderMacro")
      .mockResolvedValueOnce({
        ok: true,
        dryRun: true,
        action: "archive_block_unsubscribe",
        senderEmail: "news@vendor.test",
        matchedCount: 4,
        hasUnsubscribe: true,
        unsubscribeMethod: "one_click",
        affectedFolders: ["Inbox", "Newsletters"],
      })
      .mockResolvedValueOnce({
        ok: true,
        dryRun: false,
        action: "archive_block_unsubscribe",
        senderEmail: "news@vendor.test",
        matchedCount: 4,
        archivedCount: 4,
        senderBlocked: true,
        blockSupported: true,
        hasUnsubscribe: true,
        unsubscribeStatus: "unsubscribed",
        affectedFolders: ["Inbox", "Newsletters"],
      })

    const onCompleted = vi.fn()
    const onOpenChange = vi.fn()
    const changed = vi.fn()
    window.addEventListener("hermex:mail-changed", changed)

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <SenderMacroDialog
            open
            onOpenChange={onOpenChange}
            senderEmail="news@vendor.test"
            messageId="inbox:1"
            onCompleted={onCompleted}
          />
        </I18nProvider>,
      )
    })
    await flush()

    expect(spy).toHaveBeenNthCalledWith(1, {
      senderEmail: "news@vendor.test",
      messageId: "inbox:1",
      action: "archive_block_unsubscribe",
      dryRun: true,
    })
    expect(document.body.textContent).toContain("4")
    expect(document.body.textContent).toContain("Inbox, Newsletters")

    const confirmBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Archive, block, and unsubscribe"),
    )
    expect(confirmBtn).toBeDefined()
    await act(async () => {
      confirmBtn?.click()
    })
    await flush()

    expect(spy).toHaveBeenNthCalledWith(2, {
      senderEmail: "news@vendor.test",
      messageId: "inbox:1",
      action: "archive_block_unsubscribe",
      dryRun: false,
    })
    expect(changed).toHaveBeenCalledTimes(1)
    expect(onCompleted).toHaveBeenCalledTimes(1)
    expect(onOpenChange).toHaveBeenCalledWith(false)
    window.removeEventListener("hermex:mail-changed", changed)
  })
})
