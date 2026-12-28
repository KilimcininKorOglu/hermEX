import { describe, it, expect, vi, afterEach } from 'vitest'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nProvider } from '@/hooks/useI18n'
import api, { type SieveScriptsResponse } from '@/utils/api'
import { SieveScriptsPanel } from './sieve-scripts-panel'

;(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true

async function mount() {
  const container = document.createElement('div')
  document.body.appendChild(container)
  const root = createRoot(container)
  await act(async () => {
    root.render(
      <I18nProvider>
        <SieveScriptsPanel />
      </I18nProvider>,
    )
  })
  const cleanup = () => {
    act(() => root.unmount())
    container.remove()
  }
  return { container, cleanup }
}

describe('SieveScriptsPanel', () => {
  afterEach(() => vi.restoreAllMocks())

  it('renders error alert when loading scripts fails', async () => {
    vi.spyOn(api, 'getSieveScripts').mockRejectedValue(new Error('forbidden'))
    const { container, cleanup } = await mount()
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('forbidden')
    expect(container.querySelector('#sieve-script-source')).toBeNull()
    cleanup()
  })

  it('loads active script and displays rule mode metadata', async () => {
    const resp: SieveScriptsResponse = {
      scripts: [{ name: 'main', isActive: true, sizeBytes: 34, updatedAt: 1700000000 }],
      active: 'main',
      ruleMode: 'sieve_only',
      maxScripts: 20,
      maxScriptBytes: 65536,
      capabilities: ['fileinto'],
    }
    vi.spyOn(api, 'getSieveScripts').mockResolvedValue(resp)
    vi.spyOn(api, 'getSieveScript').mockResolvedValue({
      name: 'main',
      isActive: true,
      sizeBytes: 34,
      updatedAt: 1700000000,
      script: 'require "fileinto";\nfileinto "Work";',
    })
    const { container, cleanup } = await mount()
    expect(container.querySelector('#sieve-script-name')).not.toBeNull()
    expect((container.querySelector('#sieve-script-source') as HTMLTextAreaElement).value).toContain('fileinto "Work"')
    cleanup()
  })

  it('lists global scripts and inserts an include directive when clicked', async () => {
    const resp: SieveScriptsResponse = {
      scripts: [{ name: 'main', isActive: true, sizeBytes: 34, updatedAt: 1700000000 }],
      active: 'main',
      ruleMode: 'sieve_only',
      maxScripts: 20,
      maxScriptBytes: 65536,
      capabilities: ['fileinto', 'include'],
    }
    vi.spyOn(api, 'getSieveScripts').mockResolvedValue(resp)
    vi.spyOn(api, 'getSieveGlobalScripts').mockResolvedValue({ scripts: ['corp-spam'] })
    vi.spyOn(api, 'getSieveScript').mockResolvedValue({
      name: 'main',
      isActive: true,
      sizeBytes: 34,
      updatedAt: 1700000000,
      script: 'keep;',
    })
    const { container, cleanup } = await mount()
    const chip = container.querySelector('[data-testid="sieve-global-scripts"] button') as HTMLButtonElement | null
    expect(chip?.textContent).toContain(':global/corp-spam')
    await act(async () => {
      chip?.click()
    })
    const src = container.querySelector('#sieve-script-source') as HTMLTextAreaElement
    expect(src.value).toContain('include :global "corp-spam";')
    cleanup()
  })

  it('opens converter dialog, renders strict 422 warnings, and applies non-strict rules', async () => {
    const resp: SieveScriptsResponse = {
      scripts: [{ name: 'main', isActive: true, sizeBytes: 34, updatedAt: 1700000000 }],
      active: 'main',
      ruleMode: 'sieve_first',
      maxScripts: 20,
      maxScriptBytes: 65536,
      capabilities: ['fileinto'],
    }
    vi.spyOn(api, 'getSieveScripts').mockResolvedValue(resp)
    vi.spyOn(api, 'getSieveGlobalScripts').mockResolvedValue({ scripts: [] })
    vi.spyOn(api, 'getSieveScript').mockResolvedValue({
      name: 'main',
      isActive: true,
      sizeBytes: 34,
      updatedAt: 1700000000,
      script: 'require "fileinto";\nfileinto "Archive";',
    })
    const convSpy = vi.spyOn(api, 'convertSieveToFilters')
      .mockResolvedValueOnce({
        strictBlocked: true,
        data: {
          mode: 'replace',
          ruleCount: 0,
          applied: false,
          webmailSynced: false,
          warnings: [{ code: 'unsupported', severity: 'unsupported', message: 'reject skipped' }],
        },
      })
      .mockResolvedValueOnce({
        strictBlocked: false,
        data: {
          mode: 'replace',
          ruleCount: 1,
          applied: false,
          webmailSynced: false,
          rules: [{ name: 'Rule 1', enabled: true, conditionCount: 1, actionCount: 1 }],
          warnings: [],
        },
      })
      .mockResolvedValueOnce({
        strictBlocked: false,
        data: {
          mode: 'replace',
          ruleCount: 1,
          applied: true,
          webmailSynced: true,
          rules: [{ name: 'Rule 1', enabled: true, conditionCount: 1, actionCount: 1 }],
          warnings: [],
        },
      })

    const { container, cleanup } = await mount()
    const openBtn = container.querySelector('[data-testid="sieve-open-converter"]') as HTMLButtonElement | null
    expect(openBtn).not.toBeNull()
    await act(async () => {
      openBtn?.click()
    })

    const previewBtn = document.body.querySelector('[data-testid="rule-conv-preview-btn"]') as HTMLButtonElement | null
    expect(previewBtn).not.toBeNull()
    await act(async () => {
      previewBtn?.click()
    })
    expect(document.body.querySelector('[data-testid="rule-conv-warnings"]')?.textContent).toContain('reject skipped')
    const applyBtn = document.body.querySelector('[data-testid="rule-conv-apply-btn"]') as HTMLButtonElement | null
    expect(applyBtn?.disabled).toBe(true)

    await act(async () => {
      previewBtn?.click()
    })
    expect(applyBtn?.disabled).toBe(false)
    await act(async () => {
      applyBtn?.click()
    })
    expect(convSpy).toHaveBeenCalledTimes(3)
    expect(convSpy.mock.calls[2][0].dryRun).toBe(false)
    cleanup()
  })

  it('runs dry-run preview against selected folder without saving script', async () => {
    const resp: SieveScriptsResponse = {
      scripts: [{ name: 'main', isActive: true, sizeBytes: 34, updatedAt: 1700000000 }],
      active: 'main',
      ruleMode: 'sieve_only',
      maxScripts: 20,
      maxScriptBytes: 65536,
      capabilities: ['fileinto'],
    }
    vi.spyOn(api, 'getSieveScripts').mockResolvedValue(resp)
    vi.spyOn(api, 'getSieveGlobalScripts').mockResolvedValue({ scripts: [] })
    vi.spyOn(api, 'getSieveScript').mockResolvedValue({
      name: 'main',
      isActive: true,
      sizeBytes: 34,
      updatedAt: 1700000000,
      script: 'require "fileinto";\nfileinto "Work";',
    })
    const testSpy = vi.spyOn(api, 'testSieveScript').mockResolvedValue({
      folder: 'inbox',
      evaluated: 3,
      matched: 1,
      skipped: 0,
      matches: [{
        messageId: 9,
        subject: 'Sprint Review',
        from: 'pm@acme.test',
        date: '2026-12-28T11:00:00Z',
        actions: ['fileinto'],
        targetFolder: 'Work',
      }],
    })
    const { container, cleanup } = await mount()
    const runBtn = container.querySelector('[data-testid="sieve-test-run-btn"]') as HTMLButtonElement | null
    expect(runBtn).not.toBeNull()
    await act(async () => { runBtn?.click() })
    expect(testSpy).toHaveBeenCalledWith({
      script: 'require "fileinto";\nfileinto "Work";',
      folder: 'inbox',
      limit: 100,
    })
    expect(container.querySelector('[data-testid="sieve-test-matches"]')?.textContent).toContain('Sprint Review')
    cleanup()
  })
})
