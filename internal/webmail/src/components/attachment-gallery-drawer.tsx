import { useEffect, useMemo, useState } from "react"
import { Download, Eye, Files, Search, Archive } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { DocumentPreviewModal, type PreviewableAttachmentRef } from "@/components/document-preview-modal"
import { useI18n } from "@/hooks/useI18n"
import { formatAbsolute } from "@/utils/date"
import api from "@/utils/api"
import type { GalleryAttachmentItem } from "@/utils/api"

const CATEGORIES = [
  { id: "all", key: "docPreview.categoryAll" },
  { id: "document", key: "docPreview.categoryDocument" },
  { id: "image", key: "docPreview.categoryImage" },
  { id: "code", key: "docPreview.categoryCode" },
  { id: "mail_pim", key: "docPreview.categoryMailPim" },
  { id: "other", key: "docPreview.categoryOther" },
] as const

function itemKey(item: GalleryAttachmentItem): string {
  return `${item.messageId}:${item.index}`
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B"
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

export function AttachmentGalleryDrawer({
  open,
  onOpenChange,
  mailId,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  mailId: string
}) {
  const { t } = useI18n()
  const [items, setItems] = useState<GalleryAttachmentItem[]>([])
  const [subject, setSubject] = useState("")
  const [loading, setLoading] = useState(false)
  const [downloadingZip, setDownloadingZip] = useState(false)
  const [category, setCategory] = useState<string>("all")
  const [query, setQuery] = useState("")
  const [selected, setSelected] = useState<string[]>([])
  const [previewIdx, setPreviewIdx] = useState<number | null>(null)

  useEffect(() => {
    if (!open || !mailId) return
    let cancelled = false
    setLoading(true)
    setSelected([])
    api
      .getConversationAttachments(mailId)
      .then((res) => {
        if (cancelled) return
        setSubject(res.subject || "")
        setItems(res.items ?? [])
      })
      .catch(() => {
        if (cancelled) return
        setItems([])
        toast.error(t("docPreview.galleryLoadFailed"))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [open, mailId, t])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return items.filter((item) => {
      if (category !== "all" && item.category !== category) return false
      if (!q) return true
      return (
        item.filename.toLowerCase().includes(q) ||
        item.subject.toLowerCase().includes(q) ||
        item.from.toLowerCase().includes(q)
      )
    })
  }, [items, category, query])

  const previewRefs = useMemo<PreviewableAttachmentRef[]>(
    () =>
      filtered.map((item) => ({
        messageId: item.messageId,
        index: item.index,
        filename: item.filename,
        contentType: item.contentType,
        size: item.size,
      })),
    [filtered],
  )

  const toggleKey = (key: string) => {
    setSelected((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]))
  }

  const handleSelectAll = () => {
    setSelected(filtered.map(itemKey))
  }

  const handleZipDownload = async () => {
    const pool = selected.length > 0 ? filtered.filter((i) => selected.includes(itemKey(i))) : filtered
    if (pool.length === 0) return
    setDownloadingZip(true)
    try {
      await api.downloadConversationAttachmentsZip(
        pool.map((i) => ({ messageId: i.messageId, index: i.index })),
      )
    } catch {
      toast.error(t("docPreview.zipFailed"))
    } finally {
      setDownloadingZip(false)
    }
  }

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="flex max-h-[85vh] max-w-4xl flex-col gap-4">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Files className="h-5 w-5 text-muted-foreground" />
              {t("docPreview.galleryTitle")}
              {subject ? <span className="truncate font-normal text-muted-foreground">{subject}</span> : null}
            </DialogTitle>
            <DialogDescription>{t("docPreview.galleryDesc")}</DialogDescription>
          </DialogHeader>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[200px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("docPreview.searchPlaceholder")}
                className="pl-8"
              />
            </div>
            <Button type="button" variant="outline" size="sm" onClick={handleSelectAll} disabled={filtered.length === 0}>
              {t("docPreview.selectAll")}
            </Button>
            {selected.length > 0 && (
              <Button type="button" variant="ghost" size="sm" onClick={() => setSelected([])}>
                {t("docPreview.clearSelection")}
              </Button>
            )}
            <Button
              type="button"
              size="sm"
              disabled={filtered.length === 0 || downloadingZip}
              onClick={() => void handleZipDownload()}
            >
              <Archive className="mr-1.5 h-3.5 w-3.5" />
              {selected.length > 0
                ? t("docPreview.downloadSelectedZip", { count: String(selected.length) })
                : t("docPreview.downloadZip")}
            </Button>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {CATEGORIES.map((cat) => (
              <Button
                key={cat.id}
                type="button"
                variant={category === cat.id ? "default" : "outline"}
                size="sm"
                className="h-7 px-2.5 text-xs"
                onClick={() => setCategory(cat.id)}
              >
                {t(cat.key)}
              </Button>
            ))}
          </div>

          <div className="min-h-[220px] flex-1 overflow-y-auto rounded-lg border divide-y">
            {loading ? (
              <div className="flex h-48 items-center justify-center text-sm text-muted-foreground">
                {t("docPreview.loading")}
              </div>
            ) : items.length === 0 ? (
              <div className="flex h-48 items-center justify-center text-sm text-muted-foreground">
                {t("docPreview.emptyGallery")}
              </div>
            ) : filtered.length === 0 ? (
              <div className="flex h-48 items-center justify-center text-sm text-muted-foreground">
                {t("docPreview.noMatches")}
              </div>
            ) : (
              filtered.map((item, idx) => {
                const key = itemKey(item)
                const checked = selected.includes(key)
                return (
                  <div key={key} className="flex items-center gap-3 px-3 py-2.5 hover:bg-accent/40">
                    <Checkbox checked={checked} onCheckedChange={() => toggleKey(key)} aria-label={item.filename} />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate text-sm font-medium">{item.filename}</span>
                        <Badge variant="outline" className="text-[10px] uppercase">{item.kind}</Badge>
                        <Badge variant="secondary" className="text-[10px]">{formatBytes(item.size)}</Badge>
                      </div>
                      <p className="truncate text-xs text-muted-foreground">
                        {item.from} · {item.date ? formatAbsolute(item.date) : item.folder} · {item.subject}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      {item.previewable && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => setPreviewIdx(idx)}
                          title={t("docPreview.preview")}
                        >
                          <Eye className="h-3.5 w-3.5" />
                        </Button>
                      )}
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => void api.downloadAttachment(item.messageId, item.index, item.filename)}
                        title={t("docPreview.download")}
                      >
                        <Download className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                )
              })
            )}
          </div>
        </DialogContent>
      </Dialog>

      <DocumentPreviewModal
        open={previewIdx !== null}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) setPreviewIdx(null)
        }}
        items={previewRefs}
        currentIndex={previewIdx ?? 0}
        onSelectIndex={(idx) => setPreviewIdx(idx)}
      />
    </>
  )
}
