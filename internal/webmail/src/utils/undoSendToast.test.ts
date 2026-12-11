import { describe, it, expect, vi, afterEach } from 'vitest'
import { toast } from 'sonner'
import api from '@/utils/api'
import { showUndoSendToast } from './undoSendToast'

describe('showUndoSendToast', () => {
  afterEach(() => vi.restoreAllMocks())

  it('returns false when the send was not queued with undoPending', () => {
    const t = (k: string) => k
    const navigate = vi.fn()
    const spy = vi.spyOn(toast, 'success')
    expect(showUndoSendToast({ ok: true }, { t, navigate })).toBe(false)
    expect(spy).not.toHaveBeenCalled()
  })

  it('shows action and cancel buttons for Undo and Send Now', async () => {
    const t = (k: string, p?: Record<string, string>) => (p ? `${k}:${JSON.stringify(p)}` : k)
    const navigate = vi.fn()
    let capturedAction: (() => void) | undefined
    let capturedSendNow: (() => void) | undefined
    vi.spyOn(toast, 'success').mockImplementation((_msg, opts) => {
      const act = opts?.action as { onClick?: () => void } | undefined
      const can = opts?.cancel as { onClick?: () => void } | undefined
      if (act?.onClick) capturedAction = act.onClick
      if (can?.onClick) capturedSendNow = can.onClick
      return 'toast-1'
    })
    const undoSpy = vi.spyOn(api, 'undoSend').mockResolvedValue({ ok: true, draftId: 'drafts:42' })
    const sendNowSpy = vi.spyOn(api, 'sendNowUndo').mockResolvedValue({ ok: true })

    const shown = showUndoSendToast(
      { ok: true, undoPending: true, undoId: 'u123', undoSeconds: 10 },
      { t, navigate },
    )
    expect(shown).toBe(true)
    expect(capturedAction).toBeTypeOf('function')
    expect(capturedSendNow).toBeTypeOf('function')

    capturedAction?.()
    await vi.waitFor(() => {
      expect(undoSpy).toHaveBeenCalledWith('u123')
      expect(navigate).toHaveBeenCalledWith('/compose?draft=drafts%3A42')
    })

    capturedSendNow?.()
    await vi.waitFor(() => {
      expect(sendNowSpy).toHaveBeenCalledWith('u123')
    })
  })
})
