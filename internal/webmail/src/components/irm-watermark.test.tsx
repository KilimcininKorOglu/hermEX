import { afterEach, describe, expect, it } from "vitest"
import { act } from "react"
import { createRoot } from "react-dom/client"
import { I18nProvider } from "@/hooks/useI18n"
import { IrmProtectionBanner, IrmWatermarkOverlay, buildWatermarkSVGDataURL } from "@/components/irm-watermark"
import type { MailIRM } from "@/utils/api"

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

const baseIRM: MailIRM = {
  protected: true,
  templateId: "00000000-0000-0000-0000-000000000000",
  templateName: "Do Not Forward",
  editAllowed: false,
  replyAllowed: true,
  replyAllAllowed: true,
  forwardAllowed: false,
  modifyRecipientsAllowed: false,
  extractAllowed: false,
  printAllowed: false,
  exportAllowed: false,
  programmaticAccessAllowed: false,
  isOwner: false,
  contentOwner: "alice@example.com",
  expired: false,
  watermarkEnabled: true,
  watermarkText: "bob@example.com | Do Not Forward | 2026-12-21",
  watermarkOpacity: 0.14,
}

describe("IRM watermark and banner", () => {
  afterEach(() => {
    document.body.innerHTML = ""
  })

  it("escapes hostile XML characters inside the SVG watermark payload", () => {
    const url = buildWatermarkSVGDataURL(`<script>alert("x")</script>`, 0.99)
    expect(url).toContain("data:image/svg+xml")
    expect(url).toContain("%26lt%3Bscript%26gt%3B")
    expect(url).toContain("fill-opacity%3D%220.50%22")
  })

  it("renders watermark overlay when enabled and hides it when disabled", async () => {
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(<IrmWatermarkOverlay irm={baseIRM} />)
    })
    expect(container.querySelector('[data-testid="irm-watermark-overlay"]')).not.toBeNull()

    await act(async () => {
      root.render(<IrmWatermarkOverlay irm={{ ...baseIRM, watermarkEnabled: false }} />)
    })
    expect(container.querySelector('[data-testid="irm-watermark-overlay"]')).toBeNull()
  })

  it("renders restriction badges and expired lock notice", async () => {
    const container = document.createElement("div")
    document.body.appendChild(container)
    const root = createRoot(container)
    await act(async () => {
      root.render(
        <I18nProvider>
          <IrmProtectionBanner irm={baseIRM} />
        </I18nProvider>,
      )
    })
    expect(container.textContent).toContain("Do Not Forward")

    await act(async () => {
      root.render(
        <I18nProvider>
          <IrmProtectionBanner irm={{ ...baseIRM, expired: true }} />
        </I18nProvider>,
      )
    })
    expect(container.textContent).toMatch(/expired|süre/i)
  })
})
