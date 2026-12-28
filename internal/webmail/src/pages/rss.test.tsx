import { describe, it, expect, vi, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { MemoryRouter } from "react-router-dom"
import { I18nProvider } from "@/hooks/useI18n"
import api from "@/utils/api"
import { RSSFeedsPage } from "./rss"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const DEFAULT_SETTINGS = {
  enabled: true,
  minRefreshSec: 900,
  defaultRefreshSec: 3600,
  maxFeedsPerUser: 50,
  maxItemsPerFeed: 200,
  maxFeedBytes: 5 * 1024 * 1024,
}

describe("RSSFeedsPage", () => {
  afterEach(() => {
    document.body.innerHTML = ""
    vi.restoreAllMocks()
  })

  it("renders empty state when no feeds exist", async () => {
    vi.spyOn(api, "listRSSFeeds").mockResolvedValue({
      feeds: [],
      settings: DEFAULT_SETTINGS,
    })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <RSSFeedsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("No RSS feeds yet")
  })

  it("renders feed rows, error badge, refresh, and delete flow", async () => {
    vi.spyOn(api, "listRSSFeeds").mockResolvedValue({
      feeds: [
        {
          id: 7,
          folderId: "f1234",
          name: "Security Advisories",
          url: "https://advisories.example/rss.xml",
          refreshIntervalSec: 3600,
          lastSyncAt: 1730000000,
          nextSyncAt: 1730003600,
          lastStatus: "error",
          lastError: "HTTP 503",
          itemCount: 3,
          unreadCount: 2,
        },
      ],
      settings: DEFAULT_SETTINGS,
    })
    const refreshSpy = vi.spyOn(api, "refreshRSSFeed").mockResolvedValue({
      feed: {
        id: 7,
        folderId: "f1234",
        name: "Security Advisories",
        url: "https://advisories.example/rss.xml",
        refreshIntervalSec: 3600,
        lastSyncAt: 1730000100,
        nextSyncAt: 1730003700,
        lastStatus: "ok",
        itemCount: 4,
        unreadCount: 3,
      },
      added: 1,
    })
    const deleteSpy = vi.spyOn(api, "deleteRSSFeed").mockResolvedValue({ ok: true })

    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <MemoryRouter>
          <I18nProvider>
            <RSSFeedsPage />
          </I18nProvider>
        </MemoryRouter>,
      )
    })

    expect(container.textContent).toContain("Security Advisories")
    expect(container.textContent).toContain("HTTP 503")

    const refreshBtn = container.querySelector('button[aria-label="Refresh feed"]') as HTMLButtonElement | null
    expect(refreshBtn).toBeTruthy()
    await act(async () => {
      refreshBtn?.click()
    })
    expect(refreshSpy).toHaveBeenCalledWith(7)

    const deleteBtn = container.querySelector('button[aria-label="Delete feed"]') as HTMLButtonElement | null
    expect(deleteBtn).toBeTruthy()
    await act(async () => {
      deleteBtn?.click()
    })

    const confirmBtn = Array.from(document.body.querySelectorAll("button")).find(
      (btn) => btn.textContent?.trim() === "Delete feed",
    )
    expect(confirmBtn).toBeTruthy()
    await act(async () => {
      confirmBtn?.click()
    })
    expect(deleteSpy).toHaveBeenCalledWith(7)
  })
})
