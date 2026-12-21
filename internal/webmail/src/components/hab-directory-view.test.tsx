import { act } from "react"
import { createRoot, type Root } from "react-dom/client"
import { afterEach, describe, expect, it, vi } from "vitest"
import { HabDirectoryView } from "./hab-directory-view"
import api from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const stableT = (key: string, params?: Record<string, string>) =>
  params ? `${key}:${JSON.stringify(params)}` : key

describe("HabDirectoryView", () => {
  let root: Root | null = null

  afterEach(() => {
    if (root) {
      act(() => {
        root?.unmount()
      })
      root = null
    }
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders department tree and switches to manager Org Chart", async () => {
    vi.spyOn(api, "getHABTree").mockResolvedValue({
      departments: [
        {
          id: 10,
          name: "Engineering",
          email: "eng@acme.test",
          seniority_index: 100,
          members: [
            {
              email: "alice@acme.test",
              display_name: "Alice Kaya",
              title: "Engineering Lead",
              department: "Engineering",
              seniority_index: 90,
            },
          ],
          children: [],
        },
      ],
      org_chart: [
        {
          email: "alice@acme.test",
          display_name: "Alice Kaya",
          title: "Engineering Lead",
          department: "Engineering",
          seniority_index: 90,
          reports: [
            {
              email: "bob@acme.test",
              display_name: "Bob Demir",
              title: "Senior Engineer",
              department: "Engineering",
              manager_email: "alice@acme.test",
              seniority_index: 50,
              reports: [],
            },
          ],
        },
      ],
    })
    const onSelect = vi.fn()
    const container = document.createElement("div")
    document.body.appendChild(container)
    root = createRoot(container)
    await act(async () => {
      root?.render(<HabDirectoryView searchQuery="" onSelectEmail={onSelect} t={stableT} />)
    })
    await act(async () => {
      await Promise.resolve()
    })

    expect(container.textContent).toContain("Engineering")
    expect(container.textContent).toContain("Alice Kaya")

    const mailBtn = container.querySelector("button[aria-label='alice@acme.test']") as HTMLButtonElement | null
    expect(mailBtn).not.toBeNull()
    act(() => {
      mailBtn?.click()
    })
    expect(onSelect).toHaveBeenCalledWith("alice@acme.test")

    const buttons = Array.from(container.querySelectorAll("button"))
    const orgTab = buttons.find((btn) => btn.textContent?.includes("contacts.habTabOrgChart"))
    expect(orgTab).toBeDefined()
    act(() => {
      orgTab?.click()
    })
    expect(container.textContent).toContain("Bob Demir")
  })
})
