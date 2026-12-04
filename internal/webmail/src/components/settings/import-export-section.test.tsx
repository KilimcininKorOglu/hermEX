import { describe, it, expect, vi, afterEach } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider } from '@/hooks/useI18n'
import api from '@/utils/api'
import { ImportExportSection } from './import-export-section'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

async function mountSection() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <I18nProvider>
        <ImportExportSection />
      </I18nProvider>,
    )
  })
  const cleanup = () => {
    act(() => root.unmount())
    container.remove()
  }
  return { container, cleanup }
}

describe('ImportExportSection', () => {
  afterEach(() => vi.restoreAllMocks())

  it('builds mbox and pst export links and imports archive files', async () => {
    const urlSpy = vi.spyOn(api, 'exportArchiveURL')
    const importSpy = vi.spyOn(api, 'importArchive').mockResolvedValue({
      format: 'pst',
      dry_run: false,
      copied: 3,
      skipped: 1,
      failed: 0,
    })

    const { container, cleanup } = await mountSection()
    const buttons = Array.from(container.querySelectorAll('button'))
    expect(buttons.length).toBeGreaterThanOrEqual(3)

    act(() => { buttons[0].click() })
    act(() => { buttons[1].click() })
    expect(urlSpy).toHaveBeenCalledWith('mbox')
    expect(urlSpy).toHaveBeenCalledWith('pst')

    const fileInput = container.querySelector('#archive-upload-file') as HTMLInputElement
    const pstFile = new File(['!BDN'], 'backup.pst', { type: 'application/vnd.ms-outlook' })
    Object.defineProperty(fileInput, 'files', { value: [pstFile], configurable: true })
    await act(async () => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }))
    })

    await act(async () => {
      buttons[2].click()
    })

    expect(importSpy).toHaveBeenCalledWith(pstFile, 'pst', false, false)
    const summary = container.querySelector('[data-testid="archive-import-result"]')
    expect(summary?.textContent).toContain('3')
    cleanup()
  })

  it('displays server rejection errors on failed import', async () => {
    vi.spyOn(api, 'importArchive').mockRejectedValue(new Error('request body too large'))
    const { container, cleanup } = await mountSection()

    const fileInput = container.querySelector('#archive-upload-file') as HTMLInputElement
    const mboxFile = new File(['From a@b'], 'mail.mbox', { type: 'application/mbox' })
    Object.defineProperty(fileInput, 'files', { value: [mboxFile], configurable: true })
    await act(async () => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }))
    })

    const importBtn = Array.from(container.querySelectorAll('button'))[2]
    await act(async () => {
      importBtn.click()
    })

    expect(container.querySelector('[role="alert"]')?.textContent).toContain('request body too large')
    cleanup()
  })
})
