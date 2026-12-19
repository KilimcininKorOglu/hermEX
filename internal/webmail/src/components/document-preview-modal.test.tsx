import { describe, it, expect, vi, afterEach } from "vitest"
import { act, useState } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { DocumentPreviewModal, type PreviewableAttachmentRef } from "./document-preview-modal"
import { AttachmentGalleryDrawer } from "./attachment-gallery-drawer"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function flushPromises(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

function ModalHarness({ items }: { items: PreviewableAttachmentRef[] }) {
  const [idx, setIdx] = useState(0)
  return (
    <DocumentPreviewModal
      open
      onOpenChange={() => {}}
      items={items}
      currentIndex={idx}
      onSelectIndex={setIdx}
    />
  )
}

describe("DocumentPreviewModal", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders sandboxed iframe and steps across items with PIM actions", async () => {
    const spy = vi.spyOn(api, "previewAttachment")
    spy.mockResolvedValueOnce({
      kind: "docx",
      category: "document",
      filename: "spec.docx",
      contentType: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      size: 2048,
      previewable: true,
      sandboxHtml: "<!doctype html><html><body><p>Spec Body</p></body></html>",
    })
    spy.mockResolvedValueOnce({
      kind: "ics",
      category: "mail_pim",
      filename: "meet.ics",
      contentType: "text/calendar",
      size: 512,
      previewable: true,
      sandboxHtml: "<!doctype html><html><body><p>Team Sync</p></body></html>",
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    const items: PreviewableAttachmentRef[] = [
      { messageId: "inbox:1", index: 0, filename: "spec.docx", size: 2048 },
      { messageId: "inbox:1", index: 1, filename: "meet.ics", size: 512 },
    ]
    await act(async () => {
      root.render(
        <I18nProvider>
          <ModalHarness items={items} />
        </I18nProvider>,
      )
      await flushPromises()
    })

    const iframe = document.body.querySelector("iframe")
    expect(iframe).not.toBeNull()
    expect(iframe?.getAttribute("sandbox")).toBe("")
    expect(iframe?.getAttribute("srcdoc")).toContain("Spec Body")

    const nextBtn = document.body.querySelector('button[aria-label="Next"]') as HTMLButtonElement | null
    expect(nextBtn).not.toBeNull()
    await act(async () => {
      nextBtn?.click()
      await flushPromises()
    })
    expect(document.body.textContent).toContain("Add to calendar")
    expect(spy).toHaveBeenCalledTimes(2)
  })

  it("shows VCF import button and falls back to sandbox when ONLYOFFICE fails to load", async () => {
    vi.spyOn(api, "previewAttachment").mockResolvedValueOnce({
      kind: "vcf",
      category: "mail_pim",
      filename: "alice.vcf",
      contentType: "text/vcard",
      size: 256,
      previewable: true,
      sandboxHtml: "<!doctype html><html><body><p>Alice</p></body></html>",
      onlyoffice: {
        serverUrl: "https://docs.example.test",
        scriptUrl: "https://docs.example.test/web-apps/apps/api/documents/api.js",
        config: { documentType: "word" },
      },
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <ModalHarness items={[{ messageId: "inbox:2", index: 0, filename: "alice.vcf", size: 256 }]} />
        </I18nProvider>,
      )
      await flushPromises()
    })

    expect(document.body.textContent).toContain("Add to contacts")
    const script = document.head.querySelector('script[src*="docs.example.test"]') as HTMLScriptElement | null
    expect(script).not.toBeNull()
    await act(async () => {
      script?.dispatchEvent(new Event("error"))
      await flushPromises()
    })
    const iframe = document.body.querySelector("iframe")
    expect(iframe?.getAttribute("sandbox")).toBe("")
    expect(iframe?.getAttribute("srcdoc")).toContain("Alice")
  })
})

describe("AttachmentGalleryDrawer", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("filters by category and search and downloads selected items as ZIP", async () => {
    vi.spyOn(api, "getConversationAttachments").mockResolvedValueOnce({
      subject: "Q4 Planning",
      total: 2,
      policy: { enabled: true, maxFileBytes: 10485760, onlyoffice: false },
      items: [
        {
          messageId: "inbox:1",
          folder: "inbox",
          subject: "Q4 Planning",
          from: "alice@example.test",
          fromEmail: "alice@example.test",
          date: "2026-12-19T10:00:00Z",
          index: 0,
          filename: "roadmap.pdf",
          contentType: "application/pdf",
          size: 4096,
          kind: "pdf",
          category: "document",
          previewable: true,
        },
        {
          messageId: "sent:2",
          folder: "sent",
          subject: "Re: Q4 Planning",
          from: "bob@example.test",
          fromEmail: "bob@example.test",
          date: "2026-12-19T11:00:00Z",
          index: 0,
          filename: "deploy.go",
          contentType: "text/plain",
          size: 1024,
          kind: "code",
          category: "code",
          previewable: true,
        },
      ],
    })
    const zipSpy = vi.spyOn(api, "downloadConversationAttachmentsZip").mockResolvedValueOnce()

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <AttachmentGalleryDrawer open onOpenChange={() => {}} mailId="inbox:1" />
        </I18nProvider>,
      )
      await flushPromises()
    })

    expect(document.body.textContent).toContain("roadmap.pdf")
    expect(document.body.textContent).toContain("deploy.go")

    const codeBtn = Array.from(document.body.querySelectorAll("button")).find((b) => b.textContent?.trim() === "Code")
    expect(codeBtn).toBeDefined()
    await act(async () => {
      codeBtn?.click()
    })
    expect(document.body.textContent).not.toContain("roadmap.pdf")
    expect(document.body.textContent).toContain("deploy.go")

    const checkbox = document.body.querySelector('button[role="checkbox"]') as HTMLButtonElement | null
    expect(checkbox).not.toBeNull()
    await act(async () => {
      checkbox?.click()
    })
    const zipBtn = Array.from(document.body.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Download selected (1)"),
    )
    expect(zipBtn).toBeDefined()
    await act(async () => {
      zipBtn?.click()
      await flushPromises()
    })
    expect(zipSpy).toHaveBeenCalledWith([{ messageId: "sent:2", index: 0 }])
  })
})
