import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { PublicFolderPostDialog } from "./public-folder-post-dialog"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("PublicFolderPostDialog", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("submits new post payload when mode is new", async () => {
    const createSpy = vi.spyOn(api, "createPublicPost").mockResolvedValue({ id: 10, uid: 2, message_class: "IPM.Post" })
    const onSaved = vi.fn()
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <PublicFolderPostDialog open onOpenChange={() => undefined} folderId={7} mode="new" onSaved={onSaved} />
        </I18nProvider>,
      )
    })

    const subjInput = document.body.querySelector("#pf-post-subject") as HTMLInputElement
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set
      setter?.call(subjInput, "Quarterly Update")
      subjInput.dispatchEvent(new Event("input", { bubbles: true }))
    })

    const publishBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Publish") || b.textContent?.includes("Yayınla"),
    ) as HTMLButtonElement
    await act(async () => {
      publishBtn.click()
    })

    expect(createSpy).toHaveBeenCalledWith(7, expect.objectContaining({
      subject: "Quarterly Update",
      body_type: "html",
      reply_to_uid: undefined,
    }))
    expect(onSaved).toHaveBeenCalledWith(2)
    act(() => root.unmount())
  })
})
