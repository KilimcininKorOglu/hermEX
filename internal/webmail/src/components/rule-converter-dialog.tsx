import { useEffect, useState } from "react"
import { ArrowLeftRight, AlertTriangle, CheckCircle2, Play } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Checkbox } from "@/components/ui/checkbox"
import { Badge } from "@/components/ui/badge"
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { useI18n } from "@/hooks/useI18n"
import api from "@/utils/api"
import type {
  RuleConversionWarning,
  RulesToSieveResponse,
  SieveToRulesResponse,
} from "@/utils/api"

export type RuleConversionDirection = "rulesToSieve" | "sieveToRules"

interface RuleConverterDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  initialDirection: RuleConversionDirection
  defaultScriptName?: string
  defaultScriptSource?: string
  onApplied?: (direction: RuleConversionDirection) => void
}

type PreviewState =
  | { kind: "rulesToSieve"; resp: RulesToSieveResponse; strictBlocked: boolean }
  | { kind: "sieveToRules"; resp: SieveToRulesResponse; strictBlocked: boolean }
  | null

function warningBadgeVariant(severity: RuleConversionWarning["severity"]): "destructive" | "secondary" | "outline" {
  switch (severity) {
    case "unsupported":
      return "destructive"
    case "warning":
      return "secondary"
    default:
      return "outline"
  }
}

function WarningList({ warnings }: { warnings: RuleConversionWarning[] }) {
  const { t } = useI18n()
  if (warnings.length === 0) {
    return (
      <div className="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
        <CheckCircle2 className="h-4 w-4 shrink-0" />
        <span>{t("filters.converter.noWarnings")}</span>
      </div>
    )
  }
  return (
    <div className="space-y-1.5" data-testid="rule-conv-warnings">
      <div className="text-xs font-medium">{t("filters.converter.warningsTitle")}</div>
      <div className="max-h-40 space-y-1.5 overflow-y-auto pr-1">
        {warnings.map((w, idx) => (
          <div key={`${w.code}-${idx}`} className="flex items-start gap-2 rounded-md border px-2.5 py-2 text-xs">
            <Badge variant={warningBadgeVariant(w.severity)} className="shrink-0 text-[10px] uppercase">
              {w.severity}
            </Badge>
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="font-mono text-[11px] text-muted-foreground">
                {w.code}
                {w.ruleName ? ` (${w.ruleName})` : w.line ? ` (line ${w.line})` : ""}
              </div>
              <div>{w.message}</div>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

export function RuleConverterDialog({
  open,
  onOpenChange,
  initialDirection,
  defaultScriptName,
  defaultScriptSource,
  onApplied,
}: RuleConverterDialogProps) {
  const { t } = useI18n()
  const [direction, setDirection] = useState<RuleConversionDirection>(initialDirection)
  const [scriptName, setScriptName] = useState(defaultScriptName || "converted")
  const [scriptSource, setScriptSource] = useState(defaultScriptSource || "")
  const [activate, setActivate] = useState(false)
  const [includeDisabled, setIncludeDisabled] = useState(false)
  const [mode, setMode] = useState<"replace" | "append">("replace")
  const [createMissingFolders, setCreateMissingFolders] = useState(false)
  const [strict, setStrict] = useState(false)
  const [busy, setBusy] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [preview, setPreview] = useState<PreviewState>(null)

  useEffect(() => {
    if (!open) return
    setDirection(initialDirection)
    setScriptName(defaultScriptName || (initialDirection === "rulesToSieve" ? "converted" : ""))
    setScriptSource(defaultScriptSource || "")
    setPreview(null)
    setErrorMsg(null)
  }, [open, initialDirection, defaultScriptName, defaultScriptSource])

  const runConversion = async (dryRun: boolean) => {
    setBusy(true)
    setErrorMsg(null)
    try {
      if (direction === "rulesToSieve") {
        const out = await api.convertFiltersToSieve({
          scriptName: scriptName.trim() || undefined,
          dryRun,
          activate: !dryRun && activate,
          includeDisabled,
          strict,
        })
        setPreview({ kind: "rulesToSieve", resp: out.data, strictBlocked: out.strictBlocked })
        if (!dryRun && !out.strictBlocked) {
          toast.success(t("filters.converter.appliedToSieve", { count: String(out.data.ruleCount) }))
          window.dispatchEvent(new CustomEvent("hermex:mail-changed"))
          onApplied?.("rulesToSieve")
          onOpenChange(false)
        }
        return
      }
      const out = await api.convertSieveToFilters({
        script: scriptSource.trim() ? scriptSource : undefined,
        scriptName: !scriptSource.trim() && scriptName.trim() ? scriptName.trim() : undefined,
        mode,
        dryRun,
        strict,
        createMissingFolders,
        syncWebmailFilters: true,
      })
      setPreview({ kind: "sieveToRules", resp: out.data, strictBlocked: out.strictBlocked })
      if (!dryRun && !out.strictBlocked) {
        toast.success(t("filters.converter.appliedToRules", { count: String(out.data.ruleCount) }))
        window.dispatchEvent(new CustomEvent("hermex:mail-changed"))
        onApplied?.("sieveToRules")
        onOpenChange(false)
      }
    } catch (err) {
      setErrorMsg(err instanceof Error && err.message ? err.message : t("filters.converter.failed"))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl" data-testid="rule-converter-dialog">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <ArrowLeftRight className="h-4 w-4" />
            {t("filters.converter.title")}
          </DialogTitle>
          <DialogDescription>{t("filters.converter.description")}</DialogDescription>
        </DialogHeader>

        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="rule-conv-direction">{t("filters.converter.directionLabel")}</Label>
            <Select
              value={direction}
              onValueChange={(v) => {
                setDirection(v as RuleConversionDirection)
                setPreview(null)
                setErrorMsg(null)
              }}
            >
              <SelectTrigger id="rule-conv-direction">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="rulesToSieve">{t("filters.converter.dirRulesToSieve")}</SelectItem>
                <SelectItem value="sieveToRules">{t("filters.converter.dirSieveToRules")}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {direction === "rulesToSieve" ? (
            <div className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="rule-conv-script-name">{t("filters.converter.targetScriptName")}</Label>
                <Input
                  id="rule-conv-script-name"
                  value={scriptName}
                  onChange={(e) => setScriptName(e.target.value)}
                  placeholder="converted"
                />
              </div>
              <div className="flex flex-wrap gap-4">
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox checked={activate} onCheckedChange={(v) => setActivate(v === true)} />
                  <span>{t("filters.converter.activateScript")}</span>
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox checked={includeDisabled} onCheckedChange={(v) => setIncludeDisabled(v === true)} />
                  <span>{t("filters.converter.includeDisabled")}</span>
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox checked={strict} onCheckedChange={(v) => setStrict(v === true)} />
                  <span>{t("filters.converter.strictMode")}</span>
                </label>
              </div>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="rule-conv-mode">{t("filters.converter.applyMode")}</Label>
                  <Select value={mode} onValueChange={(v) => setMode(v as "replace" | "append")}>
                    <SelectTrigger id="rule-conv-mode">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="replace">{t("filters.converter.modeReplace")}</SelectItem>
                      <SelectItem value="append">{t("filters.converter.modeAppend")}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="rule-conv-src-name">{t("filters.converter.sourceScriptName")}</Label>
                  <Input
                    id="rule-conv-src-name"
                    value={scriptName}
                    onChange={(e) => setScriptName(e.target.value)}
                    placeholder={t("filters.converter.activeScriptPlaceholder")}
                  />
                </div>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="rule-conv-source">{t("filters.converter.scriptSourceOptional")}</Label>
                <textarea
                  id="rule-conv-source"
                  rows={6}
                  value={scriptSource}
                  onChange={(e) => setScriptSource(e.target.value)}
                  placeholder={t("filters.converter.scriptSourcePlaceholder")}
                  className="w-full rounded-md border bg-background px-3 py-2 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
              </div>
              <div className="flex flex-wrap gap-4">
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox
                    checked={createMissingFolders}
                    onCheckedChange={(v) => setCreateMissingFolders(v === true)}
                  />
                  <span>{t("filters.converter.createMissingFolders")}</span>
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <Checkbox checked={strict} onCheckedChange={(v) => setStrict(v === true)} />
                  <span>{t("filters.converter.strictMode")}</span>
                </label>
              </div>
            </div>
          )}

          {errorMsg && (
            <div role="alert" className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {errorMsg}
            </div>
          )}

          {preview && (
            <div className="space-y-3 rounded-lg border bg-muted/20 p-3" data-testid="rule-conv-preview">
              {preview.strictBlocked && (
                <div role="alert" className="flex items-center gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  <span>{t("filters.converter.strictBlocked")}</span>
                </div>
              )}
              {preview.kind === "rulesToSieve" ? (
                <div className="space-y-1.5">
                  <div className="text-xs font-medium">
                    {t("filters.converter.previewScriptCount", { count: String(preview.resp.ruleCount) })}
                  </div>
                  <pre className="max-h-48 overflow-auto rounded border bg-background p-2.5 font-mono text-xs">
                    {preview.resp.script}
                  </pre>
                </div>
              ) : (
                <div className="space-y-1.5">
                  <div className="text-xs font-medium">
                    {t("filters.converter.previewRulesCount", { count: String(preview.resp.ruleCount) })}
                  </div>
                  <div className="max-h-40 space-y-1 overflow-y-auto">
                    {(preview.resp.rules ?? []).map((rule, idx) => (
                      <div key={`${rule.name}-${idx}`} className="flex items-center justify-between rounded border bg-background px-2.5 py-1.5 text-xs">
                        <span className="font-medium">{rule.name}</span>
                        <span className="text-muted-foreground">
                          {t("filters.converter.ruleSummaryMeta", {
                            conditions: String(rule.conditionCount),
                            actions: String(rule.actionCount),
                          })}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              <WarningList warnings={preview.resp.warnings ?? []} />
            </div>
          )}
        </div>

        <DialogFooter className="gap-2">
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={busy}>
            {t("common.cancel")}
          </Button>
          <Button
            type="button"
            variant="outline"
            data-testid="rule-conv-preview-btn"
            onClick={() => void runConversion(true)}
            disabled={busy}
          >
            {t("filters.converter.preview")}
          </Button>
          <Button
            type="button"
            data-testid="rule-conv-apply-btn"
            onClick={() => void runConversion(false)}
            disabled={busy || !preview || preview.strictBlocked}
          >
            <Play className="h-4 w-4 mr-1" />
            {t("filters.converter.apply")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
