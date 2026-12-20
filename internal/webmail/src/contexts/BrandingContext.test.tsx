import { describe, expect, it, vi, beforeEach, afterEach } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import { ThemeProvider } from "@/components/theme-provider"
import { BrandingProvider, safeBrandingURL, useBrandingContext } from "@/contexts/BrandingContext"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

function Probe() {
  const b = useBrandingContext()
  return <div data-testid="brand">{b?.app_name ?? "none"}</div>
}

describe("BrandingContext", () => {
  beforeEach(() => {
    document.head.innerHTML = `<link rel="icon" href="/favicon.svg"><meta name="theme-color" content="#4f46e5">`
    document.documentElement.removeAttribute("style")
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it("rejects unsafe branding URLs", () => {
    expect(safeBrandingURL("javascript:alert(1)")).toBeUndefined()
    expect(safeBrandingURL("http://evil.test/logo.png")).toBeUndefined()
    expect(safeBrandingURL("https://cdn.example.com/logo.png")).toBe("https://cdn.example.com/logo.png")
    expect(safeBrandingURL("/api/v1/branding/assets/domain/1/favicon?v=123")).toBe("/api/v1/branding/assets/domain/1/favicon?v=123")
  })

  it("applies fetched CSS color tokens and dynamic favicon", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue({
      ok: true,
      json: async () => ({
        app_name: "Acme Webmail",
        primary_color: "#0f766e",
        accent_color: "#115e59",
        favicon_url: "/api/v1/branding/assets/domain/1/favicon?v=abcdef123456",
      }),
    } as Response)

    const host = document.createElement("div")
    document.body.appendChild(host)
    const root = createRoot(host)
    await act(async () => {
      root.render(
        <I18nProvider>
          <ThemeProvider defaultTheme="light">
            <BrandingProvider>
              <Probe />
            </BrandingProvider>
          </ThemeProvider>
        </I18nProvider>,
      )
    })
    await act(async () => {
      await Promise.resolve()
    })

    expect(host.textContent).toBe("Acme Webmail")
    expect(document.documentElement.style.getPropertyValue("--color-primary")).toBe("#0f766e")
    expect(document.querySelector('link[rel="icon"]')?.getAttribute("href")).toBe("/api/v1/branding/assets/domain/1/favicon?v=abcdef123456")
    await act(async () => root.unmount())
    host.remove()
  })
})
