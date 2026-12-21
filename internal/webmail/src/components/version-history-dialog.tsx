import { useCallback, useEffect, useState } from "react"
import { History, RotateCcw } from "lucide-react"
import { toast } from "sonner"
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
import api, {
  isConflictError,
  type ConflictPayload,
  type ItemRevision,
  type ItemRevisionMeta,
  type RestoreRevisionResponse,
  type RevisionItemKind,
} from "@/utils/api"

interface VersionHistoryDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  kind: RevisionItemKind
  itemId: string | null
  folderId?: number
  owner?: string
  currentEtag?: string
  canRestore?: boolean
  onRestored: (res: RestoreRevisionResponse) => void
  onConflict?: (conflict: ConflictPayload) => void
}

function formatCreatedAt(unix: number): string {
  if (!unix || unix <= 0) return ""
  return new Date(unix * 1000).toLocaleString()
}

export function VersionHistoryDialog({
  open,
  onOpenChange,
  kind,
  itemId,
  folderId,
  owner,
  currentEtag,
  canRestore = true,
  onRestored,
  onConflict,
}: VersionHistoryDialogProps) {
  const { t } = useI18n()
  const [loading, setLoading] = useState(false)
  const [restoring, setRestoring] = useState(false)
  const [revisions, setRevisions] = useState<ItemRevisionMeta[]>([])
  const [selected, setSelected] = useState<ItemRevision | null>(null)
  const [liveEtag, setLiveEtag] = useState<string | undefined>(currentEtag)

  const loadList = useCallback(async () => {
    if (!itemId) return
    setLoading(true)
    try {
      const res = await api.listItemRevisions(kind, itemId, { owner, folderId })
      const list = res.revisions ?? []
      setRevisions(list)
      setLiveEtag(res.etag || currentEtag)
      if (list.length > 0) {
        const detail = await api.getItemRevision(kind, itemId, list[0].revisionId, { owner, folderId })
        setSelected(detail)
      } else {
        setSelected(null)
      }
    } catch {
      toast.error(t("versioning.loadFailed"))
      setRevisions([])
      setSelected(null)
    } finally {
      setLoading(false)
    }
  }, [kind, itemId, owner, folderId, currentEtag, t])

  useEffect(() => {
    if (open && itemId) {
      void loadList()
    }
  }, [open, itemId, loadList])

  const selectRevision = async (revId: number) => {
    if (!itemId) return
    try {
      const detail = await api.getItemRevision(kind, itemId, revId, { owner, folderId })
      setSelected(detail)
    } catch {
      toast.error(t("versioning.loadFailed"))
    }
  }

  const handleRestore = async () => {
    if (!itemId || !selected) return
    setRestoring(true)
    try {
      const res = await api.restoreItemRevision(kind, itemId, selected.revisionId, {
        owner,
        folderId,
        expectedEtag: liveEtag || currentEtag,
      })
      toast.success(t("versioning.restored", { num: String(selected.revisionNum) }))
      onRestored(res)
      onOpenChange(false)
    } catch (err) {
      if (isConflictError(err)) {
        if (onConflict) {
          onConflict(err.payload)
        } else {
          toast.error(t("versioning.conflictTitle"))
        }
        await loadList()
        return
      }
      toast.error(t("versioning.restoreFailed"))
    } finally {
      setRestoring(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <History className="h-5 w-5" />
            {t("versioning.historyTitle")}
          </DialogTitle>
          <DialogDescription>
            {t("versioning.historyDescription")}
          </DialogDescription>
        </DialogHeader>

        {loading ? (
          <div className="py-6 text-center text-sm text-muted-foreground">{t("common.loading")}</div>
        ) : revisions.length === 0 ? (
          <div className="py-6 text-center text-sm text-muted-foreground">{t("versioning.noRevisions")}</div>
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-5 py-2">
            <div className="md:col-span-2 space-y-1.5 max-h-80 overflow-y-auto pr-1">
              {revisions.map((rev) => {
                const active = selected?.revisionId === rev.revisionId
                return (
                  <button
                    key={rev.revisionId}
                    type="button"
                    onClick={() => void selectRevision(rev.revisionId)}
                    className={`w-full text-left rounded-md border px-3 py-2 text-xs transition-colors ${active ? "border-primary bg-primary/5" : "hover:bg-accent"}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold">v{rev.revisionNum}</span>
                      <span className="text-muted-foreground uppercase">{rev.source}</span>
                    </div>
                    <div className="truncate text-muted-foreground">{rev.actor || t("versioning.unknownActor")}</div>
                    <div className="truncate text-muted-foreground">{rev.summary}</div>
                    <div className="text-[11px] text-muted-foreground">{formatCreatedAt(rev.createdAt)}</div>
                  </button>
                )
              })}
            </div>
            <div className="md:col-span-3 space-y-3 rounded-md border p-3">
              {selected ? (
                <>
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>v{selected.revisionNum} · {selected.source}</span>
                    <span>{selected.etag}</span>
                  </div>
                  {(selected.diffs ?? []).length > 0 ? (
                    <div className="space-y-2">
                      <div className="text-xs font-medium">{t("versioning.diffFromCurrent")}</div>
                      {(selected.diffs ?? []).map((d) => (
                        <div key={d.field} className="rounded border p-2 text-xs space-y-1">
                          <div className="font-medium text-muted-foreground">{d.field}</div>
                          <div className="text-destructive break-words">- {d.new || t("versioning.emptyValue")}</div>
                          <div className="text-emerald-600 dark:text-emerald-400 break-words">+ {d.old || t("versioning.emptyValue")}</div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="space-y-1 text-xs">
                      <div className="text-muted-foreground">{t("versioning.matchesCurrent")}</div>
                      {Object.entries(selected.fields).map(([k, v]) => (
                        <div key={k} className="flex gap-2 border-t pt-1">
                          <span className="font-medium text-muted-foreground shrink-0">{k}:</span>
                          <span className="break-words">{v}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </>
              ) : null}
            </div>
          </div>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("common.close")}
          </Button>
          {canRestore && selected && (
            <Button disabled={restoring} onClick={() => void handleRestore()}>
              <RotateCcw className="mr-1.5 h-4 w-4" />
              {t("versioning.restoreVersion", { num: String(selected.revisionNum) })}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
