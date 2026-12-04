import { useEffect, useState } from "react"
import { toast } from "sonner"
import { useBusyGate } from "@/hooks/useBusyGate"
import { useI18n } from "@/hooks/useI18n"
import api, { type UndoSendDelay, type UndoSendSettings } from "@/utils/api"
import { SelectField } from "./setting-layout"

const UNDO_DELAYS: UndoSendDelay[] = [0, 5, 10, 20, 30]

function useUndoSendSettings() {
  const { t } = useI18n()
  const [settings, setSettings] = useState<UndoSendSettings | null>(null)
  const gate = useBusyGate()

  useEffect(() => {
    api.getUndoSendSettings().then(setSettings, () => toast.error(t("settings.notLoaded")))
  }, [t])

  const save = async (delaySeconds: UndoSendDelay) => {
    if (!settings || !gate.begin()) return
    const before = settings
    const next: UndoSendSettings = { delaySeconds }
    setSettings(next)
    try {
      setSettings(await api.setUndoSendSettings(next))
      toast.success(t("settings.settingUpdated"))
    } catch {
      setSettings(before)
      toast.error(t("settings.settingSaveFailed"))
    } finally {
      gate.end()
    }
  }

  return { settings, save, busy: gate.busy }
}

// UndoSendControls lets the user configure the immediate-send cancellation
// window (0 = off, or 5/10/20/30 seconds). A failed load hides the selector
// so saving defaults can never overwrite a stored choice.
export function UndoSendControls() {
  const { t } = useI18n()
  const { settings, save, busy } = useUndoSendSettings()
  if (!settings) return null
  return (
    <div className="py-3">
      <SelectField
        title={t("settings.composition.undoSend")}
        description={t("settings.composition.undoSendDescription")}
        value={String(settings.delaySeconds)}
        disabled={busy}
        options={UNDO_DELAYS.map((d) => ({
          value: String(d),
          label: d === 0 ? t("settings.composition.undoSendOff") : t("settings.composition.undoSendSeconds", { count: String(d) }),
        }))}
        onChange={(v) => void save(Number(v) as UndoSendDelay)}
      />
    </div>
  )
}
