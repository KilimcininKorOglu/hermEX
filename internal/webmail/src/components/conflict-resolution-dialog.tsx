import { useEffect, useState } from "react"
import { AlertTriangle } from "lucide-react"
import { useI18n } from "@/hooks/useI18n"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import type { ConflictFieldDiff, ConflictPayload } from "@/utils/api"

export type ConflictFieldChoice = "server" | "mine"

interface ConflictResolutionDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  conflict: ConflictPayload | null
  busy?: boolean
  onKeepServer: () => void
  onKeepMine: (currentEtag: string) => void
  onMerge: (choices: Record<string, ConflictFieldChoice>, currentEtag: string) => void
}

function initialChoices(conflicts: ConflictFieldDiff[]): Record<string, ConflictFieldChoice> {
  const map: Record<string, ConflictFieldChoice> = {}
  for (const c of conflicts) {
    map[c.field] = "server"
  }
  return map
}

function formatModTime(unix?: number): string {
  if (!unix || unix <= 0) return ""
  return new Date(unix * 1000).toLocaleString()
}

export function ConflictResolutionDialog({
  open,
  onOpenChange,
  conflict,
  busy = false,
  onKeepServer,
  onKeepMine,
  onMerge,
}: ConflictResolutionDialogProps) {
  const { t } = useI18n()
  const [choices, setChoices] = useState<Record<string, ConflictFieldChoice>>({})

  useEffect(() => {
    if (!conflict) {
      setChoices({})
      return
    }
    setChoices(initialChoices(conflict.conflicts))
  }, [conflict])

  if (!conflict) return null

  const modTime = formatModTime(conflict.lastModified)
  const hasDiffs = conflict.conflicts.length > 0

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <AlertTriangle className="h-5 w-5 text-amber-500" />
            {t("versioning.conflictTitle")}
          </DialogTitle>
          <DialogDescription>
            {t("versioning.conflictDescription")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3 py-2 text-sm">
          <div className="rounded-md border bg-muted/40 px-3 py-2 space-y-1 text-xs text-muted-foreground">
            {conflict.lastEditor && (
              <div>{t("versioning.lastEditedBy", { editor: conflict.lastEditor })}</div>
            )}
            {modTime && (
              <div>{t("versioning.lastModifiedAt", { time: modTime })}</div>
            )}
            {conflict.currentEtag && (
              <div>{t("versioning.currentVersion", { etag: conflict.currentEtag })}</div>
            )}
          </div>

          {hasDiffs && (
            <div className="space-y-2">
              {conflict.conflicts.map((diff) => {
                const chosen = choices[diff.field] ?? "server"
                return (
                  <div key={diff.field} className="rounded-md border p-3 space-y-2">
                    <div className="font-medium text-xs uppercase tracking-wide text-muted-foreground">
                      {diff.field}
                    </div>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <label className={`flex items-start gap-2 rounded border p-2 cursor-pointer ${chosen === "server" ? "border-primary bg-primary/5" : ""}`}>
                        <input
                          type="radio"
                          name={`conflict-${diff.field}`}
                          checked={chosen === "server"}
                          onChange={() => setChoices((prev) => ({ ...prev, [diff.field]: "server" }))}
                          className="mt-1"
                        />
                        <div className="min-w-0">
                          <div className="text-xs font-medium">{t("versioning.serverValue")}</div>
                          <div className="break-words text-xs text-muted-foreground">{diff.server || t("versioning.emptyValue")}</div>
                        </div>
                      </label>
                      <label className={`flex items-start gap-2 rounded border p-2 cursor-pointer ${chosen === "mine" ? "border-primary bg-primary/5" : ""}`}>
                        <input
                          type="radio"
                          name={`conflict-${diff.field}`}
                          checked={chosen === "mine"}
                          onChange={() => setChoices((prev) => ({ ...prev, [diff.field]: "mine" }))}
                          className="mt-1"
                        />
                        <div className="min-w-0">
                          <div className="text-xs font-medium">{t("versioning.yourValue")}</div>
                          <div className="break-words text-xs text-muted-foreground">{diff.yours || t("versioning.emptyValue")}</div>
                        </div>
                      </label>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>

        <DialogFooter className="flex flex-wrap gap-2">
          <Button variant="outline" disabled={busy} onClick={onKeepServer}>
            {t("versioning.keepServer")}
          </Button>
          {hasDiffs && (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => onMerge(choices, conflict.currentEtag)}
            >
              {t("versioning.applyMerge")}
            </Button>
          )}
          <Button disabled={busy} onClick={() => onKeepMine(conflict.currentEtag)}>
            {t("versioning.keepMine")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
