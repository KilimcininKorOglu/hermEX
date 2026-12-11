import { toast } from "sonner"
import api, { type SendMailResponse } from "@/utils/api"

type TranslateFn = (key: string, params?: Record<string, string>) => string
type NavigateFn = (to: string) => void

export interface UndoSendToastOptions {
  t: TranslateFn
  navigate: NavigateFn
}

async function cancelPendingSend(id: string, { t, navigate }: UndoSendToastOptions): Promise<void> {
  try {
    const res = await api.undoSend(id)
    window.dispatchEvent(new Event("hermex:mail-changed"))
    toast.success(t("compose.sendUndone"))
    const target = res.draftId ? `/compose?draft=${encodeURIComponent(res.draftId)}` : "/compose"
    navigate(target)
  } catch (err) {
    const status = (err as { status?: number } | null)?.status
    toast.error(status === 404 ? t("compose.undoExpired") : t("compose.undoFailed"))
  }
}

async function forceSendPending(id: string, t: TranslateFn): Promise<void> {
  try {
    await api.sendNowUndo(id)
    window.dispatchEvent(new Event("hermex:mail-changed"))
    toast.success(t("compose.emailSent"))
  } catch (err) {
    const status = (err as { status?: number } | null)?.status
    toast.error(status === 404 ? t("compose.undoExpired") : t("compose.sendFailed"))
  }
}

// showUndoSendToast renders an actionable countdown toast when a send entered
// the server's Undo Send delay window, offering both Cancel into Drafts and
// immediate Send Now delivery.
export function showUndoSendToast(res: SendMailResponse, opts: UndoSendToastOptions): boolean {
  if (!res.undoPending || !res.undoId) return false
  const id = res.undoId
  const sec = res.undoSeconds && res.undoSeconds > 0 ? res.undoSeconds : 5
  let handled = false
  toast.success(opts.t("compose.sendingWithUndo", { seconds: String(sec) }), {
    duration: sec * 1000,
    action: {
      label: opts.t("compose.undo"),
      onClick: () => {
        handled = true
        void cancelPendingSend(id, opts)
      },
    },
    cancel: {
      label: opts.t("compose.sendNow"),
      onClick: () => {
        handled = true
        void forceSendPending(id, opts.t)
      },
    },
    onAutoClose: () => {
      if (!handled) window.dispatchEvent(new Event("hermex:mail-changed"))
    },
  })
  return true
}
