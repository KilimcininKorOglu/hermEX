import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { TeamOOOPage } from "./team-ooo"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

describe("TeamOOOPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders horizontal board with department members and leave bar", async () => {
    vi.spyOn(api, "getTeamOOOSettings").mockResolvedValue({
      enabled: true,
      requireManagerApproval: true,
      autoCreateCalendarEvent: true,
      autoEnableOof: false,
      showWorkingElsewhere: true,
      maxWindowDays: 92,
      maxMembers: 50,
      maxLeaveDays: 60,
    })
    vi.spyOn(api, "getTeamOOOSources").mockResolvedValue({
      departments: [{ id: "Engineering", label: "Engineering" }],
      groups: [],
      workspaces: [],
    })
    vi.spyOn(api, "getTeamOOOBoard").mockResolvedValue({
      sourceType: "department",
      sourceId: "Engineering",
      startDate: "2026-09-01",
      endDate: "2026-09-14",
      members: [
        {
          email: "alice@example.test",
          displayName: "Alice Kaya",
          entries: [
            {
              id: "leave-1",
              source: "leave",
              leaveType: "vacation",
              status: "approved",
              startDate: "2026-09-02",
              endDate: "2026-09-04",
            },
          ],
        },
      ],
    })
    vi.spyOn(api, "listLeaveRequests").mockResolvedValue({ requests: [] })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={["/team-ooo?sourceType=department&sourceId=Engineering&start=2026-09-01"]}>
          <I18nProvider>
            <TeamOOOPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("Alice Kaya")
    expect(container.textContent).toContain("Request leave")
  })

  it("renders approvals tab and approves pending leave request", async () => {
    vi.spyOn(api, "getTeamOOOSettings").mockResolvedValue({
      enabled: true,
      requireManagerApproval: true,
      autoCreateCalendarEvent: true,
      autoEnableOof: false,
      showWorkingElsewhere: true,
      maxWindowDays: 92,
      maxMembers: 50,
      maxLeaveDays: 60,
    })
    vi.spyOn(api, "getTeamOOOSources").mockResolvedValue({ departments: [], groups: [], workspaces: [] })
    const decideSpy = vi.spyOn(api, "decideLeaveRequest").mockResolvedValue({
      id: 9,
      userEmail: "alice@example.test",
      approverEmail: "mgr@example.test",
      leaveType: "vacation",
      startDate: "2026-09-10",
      endDate: "2026-09-12",
      reason: "Trip",
      status: "approved",
      createdAt: 1,
      decidedAt: 2,
    })
    vi.spyOn(api, "listLeaveRequests").mockImplementation(async (scope) => {
      if (scope === "approvals") {
        return {
          requests: [
            {
              id: 9,
              userEmail: "alice@example.test",
              approverEmail: "mgr@example.test",
              leaveType: "vacation",
              startDate: "2026-09-10",
              endDate: "2026-09-12",
              reason: "Trip",
              status: "pending",
              createdAt: 1,
              decidedAt: 0,
            },
          ],
        }
      }
      return { requests: [] }
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter initialEntries={["/team-ooo?tab=requests"]}>
          <I18nProvider>
            <TeamOOOPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    const approveBtn = Array.from(container.querySelectorAll("button")).find((b) =>
      b.textContent?.includes("Approve"),
    )
    expect(approveBtn).toBeTruthy()
    await act(async () => {
      approveBtn?.click()
    })
    expect(decideSpy).toHaveBeenCalledWith(9, "approved")
  })
})
