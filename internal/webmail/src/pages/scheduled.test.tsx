import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { ScheduledPage } from "./scheduled"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function flushPromises(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

describe("ScheduledPage recurring tab", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders awaiting draft approval and approves or skips runs", async () => {
    vi.spyOn(api, "listScheduled").mockResolvedValue([])
    vi.spyOn(api, "listRecurringMailRules").mockResolvedValue([
      {
        id: "rr-1",
        user_email: "alice@example.test",
        from_addr: "alice@example.test",
        name: "Weekly Status",
        to: ["team@example.test"],
        subject_template: "Status {week}",
        body_template: "Hello",
        is_html: false,
        save_sent_copy: true,
        schedule_kind: "weekly",
        cron_expr: "0 9 * * 1",
        timezone: "UTC",
        starts_at: 0,
        ends_at: 0,
        max_occurrences: 0,
        occurrence_count: 1,
        require_approval: true,
        approval_lead_minutes: 60,
        approval_timeout_minutes: 1440,
        status: "active",
        next_run_at: 1800000000,
        next_trigger_at: 1799996400,
        last_run_at: 1700000000,
        created_at: 1700000000,
        updated_at: 1700000000,
      },
    ])
    vi.spyOn(api, "listRecurringMailRuns").mockResolvedValue([
      {
        id: 7,
        rule_id: "rr-1",
        user_email: "alice@example.test",
        run_number: 1,
        scheduled_for: 1800000000,
        status: "awaiting_approval",
        draft_uid: 12,
        rendered_subject: "Status 2026-W51",
        approval_expires_at: 1800003600,
        created_at: 1799996400,
        updated_at: 1799996400,
      },
    ])
    const approveSpy = vi.spyOn(api, "approveRecurringMailRun").mockResolvedValue()

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <ScheduledPage />
          </I18nProvider>
        </MemoryRouter>,
      )
      await flushPromises()
    })

    const recTab = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Recurring"),
    )
    expect(recTab).toBeDefined()
    await act(async () => {
      recTab?.click()
      await flushPromises()
    })

    expect(container.textContent).toContain("Weekly Status")
    expect(container.textContent).toContain("Status 2026-W51")
    expect(container.textContent).toContain("Edit draft")

    const approveBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Approve & send"),
    )
    expect(approveBtn).toBeDefined()
    await act(async () => {
      approveBtn?.click()
      await flushPromises()
    })
    expect(approveSpy).toHaveBeenCalledWith(7)
  })
})
