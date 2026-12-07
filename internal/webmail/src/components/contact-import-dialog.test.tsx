import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { ContactImportDialog } from "./contact-import-dialog"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

async function mountDialog(onImported: () => void) {
  const container = document.createElement("div")
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <I18nProvider>
        <ContactImportDialog open onOpenChange={() => undefined} onImported={onImported} />
      </I18nProvider>,
    )
  })
  const cleanup = () => {
    act(() => root.unmount())
    container.remove()
  }
  return { container, cleanup }
}

describe("ContactImportDialog", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("previews dry-run and commits real CSV import with selected policy", async () => {
    const onImported = vi.fn()
    const importSpy = vi.spyOn(api, "importContacts")
      .mockResolvedValueOnce({
        format: "csv",
        policy: "update",
        dry_run: true,
        total: 3,
        created: 2,
        updated: 1,
        skipped: 0,
        failed: 0,
      })
      .mockResolvedValueOnce({
        format: "csv",
        policy: "update",
        dry_run: false,
        total: 3,
        created: 2,
        updated: 1,
        skipped: 0,
        failed: 0,
      })

    const { cleanup } = await mountDialog(onImported)
    const fileInput = document.body.querySelector("#contacts-import-file") as HTMLInputElement
    const csvFile = new File(["Display Name,E-mail Address\nA,a@b.c\n"], "contacts.csv", { type: "text/csv" })
    Object.defineProperty(fileInput, "files", { value: [csvFile], configurable: true })
    await act(async () => {
      fileInput.dispatchEvent(new Event("change", { bubbles: true }))
    })

    const select = document.body.querySelector("#contacts-duplicate-policy") as HTMLSelectElement
    select.value = "update"
    await act(async () => {
      select.dispatchEvent(new Event("change", { bubbles: true }))
    })

    const buttons = Array.from(document.body.querySelectorAll("button"))
    const previewBtn = buttons.find((b) => b.textContent?.includes("Preview")) as HTMLButtonElement
    await act(async () => {
      previewBtn.click()
    })
    expect(importSpy).toHaveBeenCalledWith(csvFile, {
      duplicatePolicy: "update",
      dryRun: true,
      format: "csv",
    })
    expect(onImported).not.toHaveBeenCalled()

    const importBtn = buttons.find((b) => b.textContent?.trim() === "Import") as HTMLButtonElement
    await act(async () => {
      importBtn.click()
    })
    expect(importSpy).toHaveBeenCalledWith(csvFile, {
      duplicatePolicy: "update",
      dryRun: false,
      format: "csv",
    })
    expect(onImported).toHaveBeenCalledTimes(1)
    const summary = document.body.querySelector('[data-testid="contacts-import-result"]')
    expect(summary?.textContent).toContain("2")
    cleanup()
  })

  it("shows server errors on failed import", async () => {
    vi.spyOn(api, "importContacts").mockRejectedValue(new Error("the upload was rejected: a virus was detected"))
    const { cleanup } = await mountDialog(() => undefined)
    const fileInput = document.body.querySelector("#contacts-import-file") as HTMLInputElement
    const vcfFile = new File(["BEGIN:VCARD"], "bad.vcf", { type: "text/vcard" })
    Object.defineProperty(fileInput, "files", { value: [vcfFile], configurable: true })
    await act(async () => {
      fileInput.dispatchEvent(new Event("change", { bubbles: true }))
    })
    const buttons = Array.from(document.body.querySelectorAll("button"))
    const importBtn = buttons.find((b) => b.textContent?.trim() === "Import") as HTMLButtonElement
    await act(async () => {
      importBtn.click()
    })
    expect(document.body.querySelector('[role="alert"]')?.textContent).toContain("virus was detected")
    cleanup()
  })
})
