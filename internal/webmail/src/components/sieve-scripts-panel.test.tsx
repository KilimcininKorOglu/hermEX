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
})
