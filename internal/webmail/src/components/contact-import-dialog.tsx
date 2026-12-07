import { useState } from "react"
import { Upload } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { useI18n } from "@/hooks/useI18n"
import api, { ContactDuplicatePolicy, ContactImportSummary } from "@/utils/api"
import { detectContactsFileFormat } from "@/utils/contactImport"

interface ContactImportDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  onImported: () => void | Promise<void>
}

export function ContactImportDialog({ open, onOpenChange, onImported }: ContactImportDialogProps) {
  const { t } = useI18n()
  const [file, setFile] = useState<File | null>(null)
  const [policy, setPolicy] = useState<ContactDuplicatePolicy>("skip")
  const [busy, setBusy] = useState(false)
  const [errorMsg, setErrorMsg] = useState("")
  const [result, setResult] = useState<ContactImportSummary | null>(null)

  const handleOpenChange = (next: boolean) => {
    if (!next) {
      setFile(null)
      setErrorMsg("")
      setResult(null)
    }
    onOpenChange(next)
  }

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setFile(e.target.files?.[0] ?? null)
    setErrorMsg("")
    setResult(null)
  }

  const runImport = async (dryRun: boolean) => {
    if (!file) return
    setBusy(true)
    setErrorMsg("")
    try {
      const summary = await api.importContacts(file, {
        duplicatePolicy: policy,
        dryRun,
        format: detectContactsFileFormat(file),
      })
      setResult(summary)
      if (dryRun) {
        toast.success(t("contacts.importPreview"))
      } else {
        toast.success(t("contacts.importSuccess"))
        await onImported()
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : t("contacts.importFailed")
      setErrorMsg(msg)
      toast.error(msg)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("contacts.importTitle")}</DialogTitle>
          <DialogDescription>{t("contacts.importDescription")}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <div className="space-y-1">
            <Label htmlFor="contacts-import-file">{t("contacts.importFile")}</Label>
            <Input
              id="contacts-import-file"
              type="file"
              accept=".vcf,.vcard,.csv,text/vcard,text/csv"
              onChange={handleFileChange}
            />
            <p className="text-xs text-muted-foreground">{t("contacts.importFileHint")}</p>
          </div>

          <div className="space-y-1">
            <Label htmlFor="contacts-duplicate-policy">{t("contacts.duplicatePolicy")}</Label>
            <select
              id="contacts-duplicate-policy"
              className="flex h-9 w-full rounded-md border border-input bg-transparent px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              value={policy}
              onChange={(e) => setPolicy(e.target.value as ContactDuplicatePolicy)}
            >
              <option value="skip">{t("contacts.policySkip")}</option>
              <option value="update">{t("contacts.policyUpdate")}</option>
              <option value="create">{t("contacts.policyCreate")}</option>
            </select>
          </div>

          {errorMsg && (
            <p role="alert" className="text-sm text-destructive">
              {errorMsg}
            </p>
          )}

          {result && (
            <div data-testid="contacts-import-result" className="space-y-2 rounded-md border bg-muted/30 p-3 text-sm">
              <p className="font-medium">
                {t("contacts.importSummary", {
                  created: String(result.created),
                  updated: String(result.updated),
                  skipped: String(result.skipped),
                  failed: String(result.failed),
                })}
              </p>
              {result.errors && result.errors.length > 0 && (
                <div className="space-y-1 text-xs text-destructive">
                  <p className="font-medium">{t("contacts.importErrorsHeading")}</p>
                  <ul className="max-h-32 list-disc space-y-0.5 overflow-y-auto pl-4">
                    {result.errors.map((item) => (
                      <li key={`${item.index}-${item.error}`}>
                        #{item.index} {item.name ? `(${item.name}) ` : ""}: {item.error}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          )}
        </div>

        <DialogFooter className="gap-2 sm:gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={!file || busy}
            onClick={() => void runImport(true)}
          >
            {t("contacts.previewBtn")}
          </Button>
          <Button
            type="button"
            disabled={!file || busy}
            onClick={() => void runImport(false)}
          >
            <Upload className="mr-2 h-4 w-4" />
            {busy ? t("contacts.importing") : t("contacts.importBtn")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
