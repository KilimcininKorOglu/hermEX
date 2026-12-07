import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import { ConfirmProvider } from "@/components/confirm-dialog"
import api from "@/utils/api"
import { PublicFoldersPage } from "./public-folders"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("PublicFoldersPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("shows action buttons according to folder and message permissions", async () => {
    vi.spyOn(api, "getPublicFolders").mockResolvedValue({
      owner: "hermex.test",
      folders: [
        {
          id: 5,
          name: "Announcements",
          total: 1,
          unread: 1,
          can_post: true,
          can_create_subfolder: false,
          can_manage_acl: false,
        },
        {
          id: 6,
          parent_id: 5,
          name: "Engineering",
          total: 0,
          unread: 0,
          can_post: false,
          can_create_subfolder: false,
          can_manage_acl: true,
        },
      ],
    })
    vi.spyOn(api, "getPublicFolderMessages").mockResolvedValue({
      emails: [
        {
          id: "1",
          from: "alice@hermex.test",
          fromName: "Alice",
          to: [],
          subject: "Hello Board",
          body: "",
          preview: "Preview line",
          date: "2026-12-07T10:00:00Z",
          read: false,
          starred: false,
          folder: "public",
          hasAttachments: false,
          size: 120,
          creator: "alice@hermex.test",
          canEdit: true,
          canDelete: false,
        },
      ],
      total: 1,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <ConfirmProvider>
            <PublicFoldersPage />
          </ConfirmProvider>
        </I18nProvider>,
      )
    })

    expect(container.textContent).toContain("Announcements")
    expect(container.textContent).toContain("Engineering")

    const folderBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Announcements"),
    ) as HTMLButtonElement
    await act(async () => {
      folderBtn.click()
    })

    expect(container.textContent).toContain("Hello Board")
    expect(container.textContent).not.toContain("Permissions")
    expect(container.textContent).not.toContain("İzinler")
    act(() => root.unmount())
  })
})
