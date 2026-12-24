import { afterEach, describe, expect, it, vi } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import { EmailRow } from "./inbox"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const baseColumns = {
  preview: true,
  attachment: true,
  importance: true,
  categories: true,
  size: false,
  flag: false,
}

const baseEmail = {
  id: "inbox:1",
  from: "notifications@mail.hermesdns.com <notifications@mail.hermesdns.com>",
  fromEmail: "notifications@mail.hermesdns.com",
  subject: "Report Domain: hermesdns.com Submitter: google.com Report-ID: <2026.12.23T00.00.00Z+hermesdns.com@google.com>",
  preview: "",
  date: "2026-12-24T15:24:00Z",
  read: false,
  starred: false,
  hasAttachments: true,
  folder: "inbox",
  labels: [],
  size: 2048,
  external: true,
}

function renderRow(overrides: Partial<typeof baseEmail> = {}) {
  const container = document.createElement("div")
  document.body.appendChild(container)
  const root = createRoot(container)
  act(() => {
    root.render(
      <I18nProvider>
        <EmailRow
          email={{ ...baseEmail, ...overrides }}
          viewMode="list"
          columns={baseColumns}
          selected={false}
          previewed={false}
          t={(k) => k}
          onToggleSelect={vi.fn()}
          onOpen={vi.fn()}
          onToggleStar={vi.fn()}
          onMarkRead={vi.fn()}
          onArchive={vi.fn()}
          onSnooze={vi.fn().mockResolvedValue(undefined)}
          onDelete={vi.fn()}
        />
      </I18nProvider>,
    )
  })
  return container
}

describe("EmailRow layout and sender formatting", () => {
  afterEach(() => {
    document.body.innerHTML = ""
  })

  it("clips sender and subject lines, prevents icon shrink, and hides idle actions", () => {
    // Source: screenshot showed wrapped subject words, paperclip/date collision on row 4,
    // duplicate sender text, and permanently reserved blank action button width.
    const container = renderRow()
    const link = container.querySelector("a")
    expect(link?.className).toContain("overflow-hidden")
    expect(link?.className).toContain("min-w-0")

    const subjectSpan = Array.from(container.querySelectorAll("span")).find((el) =>
      el.textContent?.startsWith("Report Domain:"),
    )
    expect(subjectSpan?.className).toContain("truncate")
    expect(subjectSpan?.className).toContain("min-w-0")
    expect(subjectSpan?.parentElement?.className).toContain("min-w-0")
    expect(subjectSpan?.parentElement?.className).toContain("overflow-hidden")

    const senderSpan = Array.from(container.querySelectorAll("span")).find((el) =>
      el.textContent?.includes("notifications@mail.hermesdns.com"),
    )
    expect(senderSpan?.textContent).toBe("notifications@mail.hermesdns.com")
    expect(senderSpan?.className).toContain("truncate")

    const clip = container.querySelector("svg.lucide-paperclip")
    expect(clip?.getAttribute("class")).toContain("shrink-0")

    const snoozeBtn = container.querySelector('button[title="snoozed.snooze"]')
    expect(snoozeBtn?.parentElement?.className).toContain("hidden")
    expect(snoozeBtn?.parentElement?.className).toContain("group-hover:flex")
  })

  it("keeps subject and preview on single truncated lines when preview is present", () => {
    const container = renderRow({
      subject: "Güvenlik uyarısı: Yeni cihazdan giriş (Admin Panel)",
      preview: "Hesabınızda (postmaster@hermesdns.com) yeni giriş algılandı",
    })
    const subjectSpan = Array.from(container.querySelectorAll("span")).find((el) =>
      el.textContent?.startsWith("Güvenlik uyarısı:"),
    )
    const previewSpan = Array.from(container.querySelectorAll("span")).find((el) =>
      el.textContent?.startsWith("- Hesabınızda"),
    )
    expect(subjectSpan?.className).toContain("truncate")
    expect(subjectSpan?.className).toContain("min-w-0")
    expect(previewSpan?.className).toContain("truncate")
    expect(previewSpan?.className).toContain("min-w-0")
  })
})
