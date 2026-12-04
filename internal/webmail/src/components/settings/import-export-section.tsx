import { useState } from "react"
import { Archive, Download, Upload } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api from "@/utils/api"
import { SELECT_CLASS, SettingSection } from "./setting-layout"

interface ImportOutcome {
  format: "mbox" | "pst"
  dry_run: boolean
  copied: number
  skipped: number
  failed: number
}

function detectFormat(file: File | null, fallback: "mbox" | "pst"): "mbox" | "pst" {
  if (!file) return fallback
  const lower = file.name.toLowerCase()
  if (lower.endsWith(".pst")) return "pst"
  if (lower.endsWith(".mbox")) return "mbox"
  return fallback
}

export function ImportExportSection() {
  const { t } = useI18n()
  const [file, setFile] = useState<File | null>(null)
  const [format, setFormat] = useState<"mbox" | "pst">("mbox")
  const [dryRun, setDryRun] = useState(false)
  const [skipDedup, setSkipDedup] = useState(false)
  const [busy, setBusy] = useState(false)
  const [errorMsg, setErrorMsg] = useState("")
  const [result, setResult] = useState<ImportOutcome | null>(null)

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const picked = e.target.files?.[0] ?? null
    setFile(picked)
    setErrorMsg("")
    setResult(null)
    if (picked) {
      setFormat(detectFormat(picked, format))
    }
  }

  const startDownload = (fmt: "mbox" | "pst") => {
    const a = document.createElement("a")
    a.href = api.exportArchiveURL(fmt)
    a.download = `mailbox.${fmt}`
    document.body.appendChild(a)
    a.click()
    a.remove()
  }

  const handleImport = async () => {
    if (!file) return
    setBusy(true)
    setErrorMsg("")
    setResult(null)
    try {
      const outcome = await api.importArchive(file, format, dryRun, skipDedup)
      setResult(outcome)
      toast.success(t("settings.archive.importSuccess"))
      if (!outcome.dry_run) {
        window.dispatchEvent(new CustomEvent("hermex:mail-changed"))
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : t("settings.archive.importFailed")
      setErrorMsg(msg)
      toast.error(msg)
    } finally {
      setBusy(false)
    }
  }

  return (
    <SettingSection
      icon={Archive}
      title={t("settings.archive.title")}
      description={t("settings.archive.description")}
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <Button type="button" variant="outline" onClick={() => startDownload("mbox")}>
            <Download className="mr-2 h-4 w-4" />
            {t("settings.archive.exportMbox")}
          </Button>
          <Button type="button" variant="outline" onClick={() => startDownload("pst")}>
            <Download className="mr-2 h-4 w-4" />
            {t("settings.archive.exportPst")}
          </Button>
        </div>

        <div className="space-y-3 rounded-lg border p-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="archive-upload-file">{t("settings.archive.fileLabel")}</Label>
              <Input id="archive-upload-file" type="file" accept=".mbox,.pst" onChange={handleFileChange} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="archive-format">{t("settings.archive.formatLabel")}</Label>
              <select
                id="archive-format"
                className={SELECT_CLASS}
                value={format}
                onChange={(e) => setFormat(e.target.value === "pst" ? "pst" : "mbox")}
              >
                <option value="mbox">MBOX (RFC 4155)</option>
                <option value="pst">PST (MS-PST)</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={dryRun} onChange={(e) => setDryRun(e.target.checked)} />
              <span>{t("settings.archive.dryRun")}</span>
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={skipDedup} onChange={(e) => setSkipDedup(e.target.checked)} />
              <span>{t("settings.archive.skipDedup")}</span>
            </label>
          </div>

          <Button type="button" disabled={!file || busy} onClick={() => void handleImport()}>
            <Upload className="mr-2 h-4 w-4" />
            {busy ? t("settings.archive.importing") : t("settings.archive.importBtn")}
          </Button>

          {errorMsg && (
            <p role="alert" className="text-sm text-destructive">
              {errorMsg}
            </p>
          )}
          {result && (
            <p data-testid="archive-import-result" className="text-sm text-muted-foreground">
              {t("settings.archive.resultSummary", {
                copied: String(result.copied),
                skipped: String(result.skipped),
                failed: String(result.failed),
              })}
            </p>
          )}
        </div>
      </div>
    </SettingSection>
  )
}
