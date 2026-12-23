import { useCallback, useEffect, useId, useState } from "react"
import {
  ChevronLeft,
  ChevronRight,
  Copy,
  Download,
  FileText,
  CalendarPlus,
  UserPlus,
  ExternalLink,
} from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Badge } from "@/components/ui/badge"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { useI18n } from "@/hooks/useI18n"
import api from "@/utils/api"
import type { DocumentPreviewOnlyOffice, DocumentPreviewResult } from "@/utils/api"
import { IrmWatermarkOverlay, SensitivityWatermarkOverlay } from "@/components/irm-watermark"

export interface PreviewableAttachmentRef {
  messageId: string
  index: number
  filename: string
  contentType?: string
  size?: number
}

interface DocsAPIEditor {
  destroyEditor?: () => void
}

interface DocsAPIGlobal {
  DocEditor?: new (placeholderId: string, config: Record<string, unknown>) => DocsAPIEditor
}

declare global {
  interface Window {
    DocsAPI?: DocsAPIGlobal
  }
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return "0 B"
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

function isSafeHttpURL(raw: string): boolean {
  return raw.startsWith("https://") || raw.startsWith("http://")
}

function attachmentInlineURL(item: PreviewableAttachmentRef): string {
  return api.withOwner(
    `/api/v1/mail/attachment?id=${encodeURIComponent(item.messageId)}&index=${item.index}&disposition=inline`,
  )
}

function attachmentRawURL(item: PreviewableAttachmentRef): string {
  return api.withOwner(
    `/api/v1/mail/attachment?id=${encodeURIComponent(item.messageId)}&index=${item.index}`,
  )
}

function OnlyOfficeViewer({ oo, onFallback }: { oo: DocumentPreviewOnlyOffice; onFallback: () => void }) {
  const rawId = useId()
  const holderId = `onlyoffice-holder-${rawId.replace(/[^a-zA-Z0-9_-]/g, "")}`

  useEffect(() => {
    if (!isSafeHttpURL(oo.scriptUrl)) {
      onFallback()
      return
    }
    let editor: DocsAPIEditor | null = null
    let cancelled = false

    const initEditor = () => {
      if (cancelled) return
      const Ctor = window.DocsAPI?.DocEditor
      if (!Ctor) {
        onFallback()
        return
      }
      try {
        editor = new Ctor(holderId, oo.config)
      } catch {
        onFallback()
      }
    }

    if (window.DocsAPI?.DocEditor) {
      initEditor()
    } else {
      const script = document.createElement("script")
      script.src = oo.scriptUrl
      script.async = true
      script.onload = initEditor
      script.onerror = () => {
        if (!cancelled) onFallback()
      }
      document.head.appendChild(script)
      return () => {
        cancelled = true
        script.remove()
        editor?.destroyEditor?.()
      }
    }
    return () => {
      cancelled = true
      editor?.destroyEditor?.()
    }
  }, [holderId, oo, onFallback])

  return <div id={holderId} className="h-[68vh] w-full rounded border bg-background" />
}

function PreviewBody({
  item,
  result,
  pdfTextMode,
  useOnlyOffice,
  onOnlyOfficeFallback,
}: {
  item: PreviewableAttachmentRef
  result: DocumentPreviewResult
  pdfTextMode: boolean
  useOnlyOffice: boolean
  onOnlyOfficeFallback: () => void
}) {
  const { t } = useI18n()
  if (!result.previewable) {
    return (
      <div className="flex h-64 flex-col items-center justify-center gap-2 rounded border bg-muted/20 p-6 text-center">
        <FileText className="h-8 w-8 text-muted-foreground" />
        <p className="text-sm text-muted-foreground">{result.reason || t("docPreview.unsupported")}</p>
      </div>
    )
  }
  if (useOnlyOffice && result.onlyoffice) {
    return <OnlyOfficeViewer oo={result.onlyoffice} onFallback={onOnlyOfficeFallback} />
  }
  const inlineSrc = attachmentInlineURL(item)
  if (result.kind === "image") {
    return (
      <div className="flex max-h-[68vh] items-center justify-center overflow-auto rounded border bg-muted/20 p-4">
        <img src={inlineSrc} alt={item.filename} className="max-h-[64vh] w-auto rounded" />
      </div>
    )
  }
  if (result.kind === "pdf" && !pdfTextMode) {
    return (
      <object
        data={inlineSrc}
        type="application/pdf"
        className="h-[68vh] w-full rounded border"
        aria-label={item.filename}
      >
        <a href={attachmentRawURL(item)} download={item.filename} className="text-sm text-primary underline">
          {item.filename}
        </a>
      </object>
    )
  }
  return (
    <iframe
      title={item.filename}
      sandbox=""
      srcDoc={result.sandboxHtml || ""}
      className="h-[68vh] w-full rounded border bg-background"
    />
  )
}

async function fetchAttachmentFile(item: PreviewableAttachmentRef, fallbackType: string): Promise<File> {
  const res = await fetch(attachmentRawURL(item), { credentials: "include" })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  const blob = await res.blob()
  return new File([blob], item.filename, { type: item.contentType || fallbackType })
}

function PreviewMetadataBadges({ result }: { result: DocumentPreviewResult }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <Badge variant="outline" className="text-[11px] uppercase">{result.kind}</Badge>
      {result.language && <Badge variant="secondary" className="text-[11px]">{result.language}</Badge>}
      {result.truncated && result.lineCount ? (
        <Badge variant="secondary" className="text-[11px]">
          {t("docPreview.truncated", { count: String(result.lineCount) })}
        </Badge>
      ) : null}
      {result.slideCount ? (
        <Badge variant="secondary" className="text-[11px]">
          {t("docPreview.slides", { count: String(result.slideCount) })}
        </Badge>
      ) : null}
      {result.sheets && result.sheets.length > 0 ? (
        <Badge variant="secondary" className="text-[11px]">
          {t("docPreview.sheets", { count: String(result.sheets.length) })}
        </Badge>
      ) : null}
    </div>
  )
}

function PreviewActionBar({
  item,
  result,
  items,
  currentIndex,
  onSelectIndex,
  pdfTextMode,
  setPdfTextMode,
  useOnlyOffice,
  setUseOnlyOffice,
}: {
  item: PreviewableAttachmentRef
  result: DocumentPreviewResult | null
  items: PreviewableAttachmentRef[]
  currentIndex: number
  onSelectIndex: (idx: number) => void
  pdfTextMode: boolean
  setPdfTextMode: (v: boolean) => void
  useOnlyOffice: boolean
  setUseOnlyOffice: (v: boolean) => void
}) {
  const { t } = useI18n()

  const handleCopyCode = async () => {
    if (!result?.plainText) return
    try {
      await navigator.clipboard.writeText(result.plainText)
      toast.success(t("docPreview.copied"))
    } catch {
      toast.error(t("docPreview.copyFailed"))
    }
  }

  const handleImportICS = async () => {
    try {
      const file = await fetchAttachmentFile(item, "text/calendar")
      await api.importCalendarICS(file, { calendarId: "calendar", mode: "skip", dryRun: false })
      toast.success(t("docPreview.importCalendarOk"))
    } catch {
      toast.error(t("docPreview.importCalendarFailed"))
    }
  }

  const handleImportVCF = async () => {
    try {
      const file = await fetchAttachmentFile(item, "text/vcard")
      await api.importContacts(file, { duplicatePolicy: "skip", format: "vcf" })
      toast.success(t("docPreview.importContactsOk"))
    } catch {
      toast.error(t("docPreview.importContactsFailed"))
    }
  }

  const hasNav = items.length > 1
  return (
    <div className="flex flex-wrap items-center gap-2">
      {hasNav && (
        <div className="flex items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={currentIndex <= 0}
            onClick={() => onSelectIndex(currentIndex - 1)}
            aria-label={t("docPreview.previous")}
          >
            <ChevronLeft className="h-4 w-4" />
          </Button>
          <span className="px-1 text-xs text-muted-foreground">
            {t("docPreview.counter", { current: String(currentIndex + 1), total: String(items.length) })}
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={currentIndex >= items.length - 1}
            onClick={() => onSelectIndex(currentIndex + 1)}
            aria-label={t("docPreview.next")}
          >
            <ChevronRight className="h-4 w-4" />
          </Button>
        </div>
      )}
      {result?.kind === "pdf" && result.sandboxHtml && (
        <Button type="button" variant="outline" size="sm" onClick={() => setPdfTextMode(!pdfTextMode)}>
          {pdfTextMode ? t("docPreview.pdfView") : t("docPreview.textView")}
        </Button>
      )}
      {result?.onlyoffice && (
        <Button type="button" variant="outline" size="sm" onClick={() => setUseOnlyOffice(!useOnlyOffice)}>
          <ExternalLink className="mr-1.5 h-3.5 w-3.5" />
          {useOnlyOffice ? t("docPreview.sandboxView") : t("docPreview.onlyofficeView")}
        </Button>
      )}
      {result?.kind === "code" && result.plainText && (!result.irm?.protected || result.irm.isOwner || result.irm.extractAllowed) && (
        <Button type="button" variant="outline" size="sm" onClick={() => void handleCopyCode()}>
          <Copy className="mr-1.5 h-3.5 w-3.5" />
          {t("docPreview.copyCode")}
        </Button>
      )}
      {result?.kind === "ics" && (
        <Button type="button" variant="outline" size="sm" onClick={() => void handleImportICS()}>
          <CalendarPlus className="mr-1.5 h-3.5 w-3.5" />
          {t("docPreview.importCalendar")}
        </Button>
      )}
      {result?.kind === "vcf" && (
        <Button type="button" variant="outline" size="sm" onClick={() => void handleImportVCF()}>
          <UserPlus className="mr-1.5 h-3.5 w-3.5" />
          {t("docPreview.importContacts")}
        </Button>
      )}
      {(!result?.irm?.protected || result.irm.isOwner || result.irm.extractAllowed || result.irm.exportAllowed) && (
        <Button
          type="button"
          variant="default"
          size="sm"
          onClick={() => void api.downloadAttachment(item.messageId, item.index, item.filename)}
        >
          <Download className="mr-1.5 h-3.5 w-3.5" />
          {t("docPreview.download")}
        </Button>
      )}
    </div>
  )
}

export function DocumentPreviewModal({
  open,
  onOpenChange,
  items,
  currentIndex,
  onSelectIndex,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  items: PreviewableAttachmentRef[]
  currentIndex: number
  onSelectIndex: (idx: number) => void
}) {
  const { t } = useI18n()
  const item = items[currentIndex] ?? null
  const itemMessageId = item?.messageId
  const itemIndex = item?.index
  const [result, setResult] = useState<DocumentPreviewResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [pdfTextMode, setPdfTextMode] = useState(false)
  const [useOnlyOffice, setUseOnlyOffice] = useState(false)

  useEffect(() => {
    if (!open || !itemMessageId || itemIndex === undefined) return
    let cancelled = false
    setLoading(true)
    setError(null)
    setResult(null)
    setPdfTextMode(false)
    setUseOnlyOffice(false)
    api
      .previewAttachment(itemMessageId, itemIndex)
      .then((res) => {
        if (cancelled) return
        setResult(res)
        setUseOnlyOffice(Boolean(res.onlyoffice))
      })
      .catch((err: unknown) => {
        if (cancelled) return
        setError(err instanceof Error ? err.message : t("docPreview.loadFailed"))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [open, itemMessageId, itemIndex, t])

  const handleOnlyOfficeFallback = useCallback(() => {
    setUseOnlyOffice(false)
    toast.warning(t("docPreview.onlyofficeFallback"))
  }, [t])

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-5xl gap-3">
        <DialogHeader className="space-y-2 pr-8">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="min-w-0 space-y-1">
              <DialogTitle className="truncate">{item?.filename ?? t("docPreview.preview")}</DialogTitle>
              <DialogDescription className="flex flex-wrap items-center gap-2 text-xs">
                <span>{formatBytes(result?.size ?? item?.size ?? 0)}</span>
                {result ? <PreviewMetadataBadges result={result} /> : null}
              </DialogDescription>
            </div>
            {item && (
              <PreviewActionBar
                item={item}
                result={result}
                items={items}
                currentIndex={currentIndex}
                onSelectIndex={onSelectIndex}
                pdfTextMode={pdfTextMode}
                setPdfTextMode={setPdfTextMode}
                useOnlyOffice={useOnlyOffice}
                setUseOnlyOffice={setUseOnlyOffice}
              />
            )}
          </div>
        </DialogHeader>

        {loading ? (
          <div className="flex h-64 items-center justify-center rounded border bg-muted/20 text-sm text-muted-foreground">
            {t("docPreview.loading")}
          </div>
        ) : error ? (
          <div className="flex h-64 flex-col items-center justify-center gap-2 rounded border bg-muted/20 p-6 text-center">
            <FileText className="h-8 w-8 text-muted-foreground" />
            <p className="text-sm text-destructive">{error}</p>
          </div>
        ) : item && result ? (
          <div
            className={
              result.irm?.protected && !result.irm.isOwner
                ? `relative overflow-hidden rounded${!result.irm.extractAllowed ? " select-none" : ""}${!result.irm.printAllowed ? " print:hidden" : ""}`
                : "relative overflow-hidden rounded"
            }
            onCopy={result.irm?.protected && !result.irm.isOwner && !result.irm.extractAllowed ? (e) => e.preventDefault() : undefined}
            onContextMenu={result.irm?.protected && !result.irm.isOwner && !result.irm.extractAllowed ? (e) => e.preventDefault() : undefined}
          >
            <PreviewBody
              item={item}
              result={result}
              pdfTextMode={pdfTextMode}
              useOnlyOffice={useOnlyOffice}
              onOnlyOfficeFallback={handleOnlyOfficeFallback}
            />
            <IrmWatermarkOverlay irm={result.irm} />
            {!result.irm?.watermarkEnabled && <SensitivityWatermarkOverlay label={result.sensitivityLabel} />}
          </div>
        ) : null}
      </DialogContent>
    </Dialog>
  )
}
