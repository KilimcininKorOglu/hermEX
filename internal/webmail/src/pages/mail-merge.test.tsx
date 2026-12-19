import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { MailMergePage } from "./mail-merge"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("MailMergePage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("loads settings, active jobs, and renders variable chips", async () => {
    vi.spyOn(api, "getMailMergeSettings").mockResolvedValue({
      enabled: true,
      max_recipients_per_job: 100,
      max_jobs_per_day: 10,
      send_delay_ms: 250,
      allow_external: true,
    })
    vi.spyOn(api, "getMailMergeSources").mockResolvedValue({
      sources: [{ type: "contact_group", id: "42", label: "VIP Customers", members: 3 }],
    })
    vi.spyOn(api, "getIdentities").mockResolvedValue(["alice@acme.test"])
    vi.spyOn(api, "listMailMergeJobs").mockResolvedValue({
      jobs: [{
        id: "mm-1",
        from_addr: "alice@acme.test",
        source_type: "csv",
        source_label: "csv",
        subject_template: "Welcome {{name}}",
        is_html: true,
        save_sent_copy: true,
        status: "running",
        total_count: 10,
        sent_count: 4,
        failed_count: 0,
        skipped_count: 0,
        created_at: 1700000000,
        completed_at: 0,
      }],
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <MailMergePage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("Welcome {{name}}")
    expect(container.textContent).toContain("{{email}}")
    expect(container.textContent).toContain("{{name}}")
    expect(container.textContent).toContain("Cancel")
  })
})
