import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { afterEach, describe, expect, it, vi } from "vitest"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { MeetingPollsPage } from "./meeting-polls"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function flush(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0))
}

describe("MeetingPollsPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders vote matrix and finalizes winning slot", async () => {
    vi.spyOn(api, "listMeetingPolls").mockResolvedValue({
      enabled: true,
      allowExternalVoters: true,
      allowOpenVoting: true,
      allowCalendarHolds: true,
      allowAutoSchedule: true,
      polls: [
        {
          id: "mp-1",
          token: "tok-1",
          organizer_email: "alice@example.test",
          title: "Sprint Planning",
          description: "",
          location: "Room 1",
          duration_minutes: 30,
          timezone: "UTC",
          status: "open",
          hold_slots: true,
          auto_schedule: false,
          allow_open_voting: true,
          winning_slot_id: 0,
          final_event_id: 0,
          expires_at: 1900000000,
          created_at: 1700000000,
          updated_at: 1700000000,
          slots: [{ id: 10, poll_id: "mp-1", start_at: 1800000000, end_at: 1800001800, hold_event_id: 0 }],
          participants: [{ id: 20, poll_id: "mp-1", email: "bob@example.test", name: "Bob", required: true, voter_token: "vt-1", invited_at: 1700000000 }],
          votes: [{ id: 30, poll_id: "mp-1", slot_id: 10, participant_id: 20, vote: "yes", updated_at: 1700000000 }],
        },
      ],
    })
    const finalizeSpy = vi.spyOn(api, "finalizeMeetingPoll").mockResolvedValue({ ok: true, status: "finalized", eventId: 99 })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <MeetingPollsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
      await flush()
    })

    expect(container.textContent).toContain("Sprint Planning")
    expect(container.textContent).toContain("Bob")
    const btn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Schedule here"),
    )
    expect(btn).toBeDefined()
    await act(async () => {
      btn?.click()
      await flush()
    })
    expect(finalizeSpy).toHaveBeenCalledWith("mp-1", 10)
  })
})
