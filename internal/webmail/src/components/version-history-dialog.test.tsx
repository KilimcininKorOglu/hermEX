import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { VersionHistoryDialog } from "./version-history-dialog"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("VersionHistoryDialog", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("loads revisions, displays diffs, and triggers append-only restore with expectedEtag", async () => {
    const listSpy = vi.spyOn(api, "listItemRevisions").mockResolvedValue({
      etag: '"9"',
      changeKey: "9",
      revisions: [
        {
          revisionId: 20,
          messageId: 5,
          folderId: 2,
          itemKind: "contact",
          revisionNum: 2,
          changeNumber: 9,
          etag: '"9"',
          actor: "bob@hermesdns.com",
          source: "webmail",
          summary: "phone",
          createdAt: 1700000100,
        },
      ],
    })
    const getSpy = vi.spyOn(api, "getItemRevision").mockResolvedValue({
      revisionId: 20,
      messageId: 5,
      folderId: 2,
      itemKind: "contact",
      revisionNum: 2,
      changeNumber: 9,
      etag: '"9"',
      actor: "bob@hermesdns.com",
      source: "webmail",
      summary: "phone",
      createdAt: 1700000100,
      fields: { name: "Alice", phone: "555" },
      diffs: [{ field: "phone", old: "555", new: "999" }],
    })
    const restoreSpy = vi.spyOn(api, "restoreItemRevision").mockResolvedValue({
      status: "ok",
      etag: '"10"',
      changeKey: "10",
    })
    const onRestored = vi.fn()
    const onOpenChange = vi.fn()

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <VersionHistoryDialog
            open
            onOpenChange={onOpenChange}
            kind="contact"
            itemId="5"
            owner="team@hermesdns.com"
            currentEtag='"8"'
            canRestore
            onRestored={onRestored}
          />
        </I18nProvider>,
      )
    })

    expect(listSpy).toHaveBeenCalledWith("contact", "5", { owner: "team@hermesdns.com", folderId: undefined })
    expect(getSpy).toHaveBeenCalledWith("contact", "5", 20, { owner: "team@hermesdns.com", folderId: undefined })
    expect(document.body.textContent).toContain("bob@hermesdns.com")
    expect(document.body.textContent).toContain("555")
    expect(document.body.textContent).toContain("999")

    const restoreBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Restore v2") || b.textContent?.includes("v2 Sürümünü Geri Yükle"),
    ) as HTMLButtonElement
    await act(async () => {
      restoreBtn.click()
    })

    expect(restoreSpy).toHaveBeenCalledWith("contact", "5", 20, {
      owner: "team@hermesdns.com",
      folderId: undefined,
      expectedEtag: '"9"',
    })
    expect(onRestored).toHaveBeenCalledWith({ status: "ok", etag: '"10"', changeKey: "10" })
    expect(onOpenChange).toHaveBeenCalledWith(false)
    act(() => root.unmount())
  })
})
