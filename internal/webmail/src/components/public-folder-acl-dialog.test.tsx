import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { PublicFolderAclDialog } from "./public-folder-acl-dialog"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("PublicFolderAclDialog", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("loads ACL entries and submits anyone grant", async () => {
    vi.spyOn(api, "getPublicFolderACL").mockResolvedValue({
      fid: 9,
      is_owner: true,
      acl: [{ member_id: 2, grantee: "alice@hermex.test", rights: 0x05FB, is_default: false }],
    })
    const setSpy = vi.spyOn(api, "setPublicFolderACL").mockResolvedValue({ success: true })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <PublicFolderAclDialog open onOpenChange={() => undefined} folderId={9} folderName="Board" isOwner />
        </I18nProvider>,
      )
    })

    expect(document.body.textContent).toContain("alice@hermex.test")

    const anyoneBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("anyone"),
    ) as HTMLButtonElement
    await act(async () => {
      anyoneBtn.click()
    })

    const addBtns = Array.from(document.body.querySelectorAll("button")).filter((b) =>
      b.textContent?.includes("Add") || b.textContent?.includes("Ekle") || b.textContent?.includes("Grant") || b.textContent?.includes("İzin"),
    )
    const submitBtn = addBtns[addBtns.length - 1] as HTMLButtonElement
    await act(async () => {
      submitBtn.click()
    })

    expect(setSpy).toHaveBeenCalledWith(9, "anyone", expect.any(Number), false)
    act(() => root.unmount())
  })
})
