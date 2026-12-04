import { useState, type ReactNode } from "react"
import { AlarmClock, CalendarClock } from "lucide-react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { useI18n } from "@/hooks/useI18n"
import { buildSnoozePresets } from "@/utils/snoozePresets"
import { formatAbsolute, zonedInputFromISO, zonedInputToISO } from "@/utils/date"

interface SnoozePopoverProps {
  onSnooze: (isoUntil: string) => Promise<void> | void
  trigger?: ReactNode
  title?: string
  align?: "start" | "center" | "end"
}

export function SnoozePopover({ onSnooze, trigger, title, align = "end" }: SnoozePopoverProps) {
  const { t } = useI18n()
  const [menuOpen, setMenuOpen] = useState(false)
  const [customOpen, setCustomOpen] = useState(false)
  const [customLocal, setCustomLocal] = useState("")
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)

  const presets = buildSnoozePresets()

  const pickDate = async (iso: string) => {
    setBusy(true)
    try {
      await onSnooze(iso)
      setMenuOpen(false)
      setCustomOpen(false)
      setError("")
    } finally {
      setBusy(false)
    }
  }

  const openCustomDialog = () => {
    setMenuOpen(false)
    setCustomLocal(zonedInputFromISO(new Date(Date.now() + 2 * 60 * 60 * 1000)))
    setError("")
    setCustomOpen(true)
  }

  const submitCustom = async () => {
    const iso = zonedInputToISO(customLocal)
    if (!iso || new Date(iso).getTime() <= Date.now()) {
      setError(t("snoozed.futureRequired"))
      return
    }
    await pickDate(iso)
  }

  return (
    <>
      <DropdownMenu open={menuOpen} onOpenChange={setMenuOpen} modal={false}>
        <DropdownMenuTrigger asChild>
          {trigger ?? (
            <Button variant="ghost" size="sm" title={title ?? t("snoozed.snooze")} disabled={busy}>
              <AlarmClock className="h-4 w-4 mr-1" />
              {title ?? t("snoozed.snooze")}
            </Button>
          )}
        </DropdownMenuTrigger>
        <DropdownMenuContent align={align} onClick={(e) => e.stopPropagation()}>
          {presets.map((p) => (
            <DropdownMenuItem
              key={p.key}
              disabled={busy}
              onClick={() => void pickDate(p.target.toISOString())}
              className="flex items-center justify-between gap-4"
            >
              <span>{t(`snoozed.presets.${p.key}`)}</span>
              <span className="text-xs text-muted-foreground">{formatAbsolute(p.target.toISOString())}</span>
            </DropdownMenuItem>
          ))}
          <DropdownMenuSeparator />
          <DropdownMenuItem onClick={openCustomDialog} className="gap-2">
            <CalendarClock className="h-4 w-4" />
            <span>{t("snoozed.pickDateTime")}</span>
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>

      <Dialog open={customOpen} onOpenChange={setCustomOpen}>
        <DialogContent className="max-w-sm" onClick={(e) => e.stopPropagation()}>
          <form onSubmit={(e) => { e.preventDefault(); void submitCustom() }} className="space-y-4">
            <DialogHeader>
              <DialogTitle>{t("snoozed.customTitle")}</DialogTitle>
            </DialogHeader>
            <div className="space-y-2">
              <Input
                type="datetime-local"
                value={customLocal}
                onChange={(e) => { setCustomLocal(e.target.value); setError("") }}
                aria-label={t("snoozed.customTitle")}
              />
              {error && <p className="text-xs text-destructive" role="alert">{error}</p>}
            </div>
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => setCustomOpen(false)}>{t("common.cancel")}</Button>
              <Button type="submit" disabled={busy || !customLocal}>{t("snoozed.apply")}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  )
}
