import { useCallback, useEffect, useState } from "react"
import { ArrowLeftRight, CheckCircle2, FileCode2, Play, Plus, PowerOff, Save, Trash2 } from "lucide-react"
import { toast } from "sonner"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import { useI18n } from "@/hooks/useI18n"
import api from "@/utils/api"
import type { SieveScriptsResponse, SieveScriptSummary } from "@/utils/api"
import { RuleConverterDialog } from "@/components/rule-converter-dialog"
import { RuleTestPanel } from "@/components/rule-test-panel"
import type { TestFolderChoice } from "@/components/rule-test-panel"

const DEFAULT_TEST_FOLDERS: TestFolderChoice[] = [
  { id: "inbox", label: "Inbox" },
  { id: "archive", label: "Archive" },
  { id: "sent", label: "Sent" },
  { id: "drafts", label: "Drafts" },
  { id: "spam", label: "Spam" },
  { id: "trash", label: "Trash" },
]

const DEFAULT_SCRIPT = 'require ["fileinto"];\n# Move tagged messages to Archive\nif header :contains "Subject" "[archive]" {\n  fileinto "Archive";\n  stop;\n}\n'

function ruleModeLabelKey(mode: string): string {
  switch (mode) {
    case "sieve_only":
      return "filters.sieve.modeSieveOnly"
    case "rules_first":
      return "filters.sieve.modeRulesFirst"
    default:
      return "filters.sieve.modeSieveFirst"
  }
}

function errorMessageOf(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback
}

export function SieveScriptsPanel({
  folders = DEFAULT_TEST_FOLDERS,
  initialName,
  initialScript,
  onConsumedInitial,
}: {
  folders?: TestFolderChoice[]
  initialName?: string
  initialScript?: string
  onConsumedInitial?: () => void
} = {}) {
  const { t } = useI18n()
  const [loading, setLoading] = useState(true)
  const [loadFailed, setLoadFailed] = useState<string | null>(null)
  const [meta, setMeta] = useState<SieveScriptsResponse | null>(null)
  const [globalScripts, setGlobalScripts] = useState<string[]>([])
  const [selectedName, setSelectedName] = useState("")
  const [draftName, setDraftName] = useState("main")
  const [draftScript, setDraftScript] = useState(DEFAULT_SCRIPT)
  const [validationMsg, setValidationMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [converterOpen, setConverterOpen] = useState(false)

  const selectScript = useCallback(async (name: string) => {
    try {
      const detail = await api.getSieveScript(name)
      setSelectedName(detail.name)
      setDraftName(detail.name)
      setDraftScript(detail.script)
      setValidationMsg(null)
    } catch (err) {
      toast.error(errorMessageOf(err, t("filters.sieve.loadScriptFailed")))
    }
  }, [t])

  const loadList = useCallback(async (preferredName?: string) => {
    setLoading(true)
    setLoadFailed(null)
    try {
      const res = await api.getSieveScripts()
      setMeta(res)
      api.getSieveGlobalScripts()
        .then((g) => setGlobalScripts(g.scripts ?? []))
        .catch(() => setGlobalScripts([]))
      const pick = preferredName || res.active || res.scripts[0]?.name || ""
      if (pick) {
        const detail = await api.getSieveScript(pick)
        setSelectedName(detail.name)
        setDraftName(detail.name)
        setDraftScript(detail.script)
      }
    } catch (err) {
      setLoadFailed(errorMessageOf(err, t("filters.sieve.loadFailed")))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    void loadList()
  }, [loadList])

  useEffect(() => {
    if (!initialScript) return
    setSelectedName("")
    if (initialName) setDraftName(initialName)
    setDraftScript(initialScript)
    setValidationMsg(null)
    onConsumedInitial?.()
  }, [initialName, initialScript, onConsumedInitial])

  const handleNew = () => {
    setSelectedName("")
    setDraftName("")
    setDraftScript(DEFAULT_SCRIPT)
    setValidationMsg(null)
  }

  const handleValidate = async () => {
    setBusy(true)
    try {
      const res = await api.validateSieveScript(draftScript)
      if (res.valid) {
        setValidationMsg({ ok: true, text: t("filters.sieve.valid") })
      } else {
        setValidationMsg({ ok: false, text: res.error || t("filters.sieve.invalid") })
      }
    } catch (err) {
      toast.error(errorMessageOf(err, t("filters.sieve.invalid")))
    } finally {
      setBusy(false)
    }
  }

  const handleSave = async (activateAfter: boolean) => {
    const cleanName = draftName.trim()
    if (!cleanName) {
      toast.error(t("filters.sieve.nameRequired"))
      return
    }
    setBusy(true)
    try {
      const saved = await api.saveSieveScript(cleanName, draftScript, activateAfter)
      setValidationMsg({ ok: true, text: t("filters.sieve.saved") })
      toast.success(t("filters.sieve.saved"))
      await loadList(saved.name)
    } catch (err) {
      toast.error(errorMessageOf(err, t("filters.sieve.saveFailed")))
    } finally {
      setBusy(false)
    }
  }

  const handleActivate = async (name: string) => {
    setBusy(true)
    try {
      await api.activateSieveScript(name)
      toast.success(t("filters.sieve.activated", { name }))
      await loadList(name)
    } catch (err) {
      toast.error(errorMessageOf(err, t("filters.sieve.activateFailed")))
    } finally {
      setBusy(false)
    }
  }

  const handleDeactivate = async () => {
    setBusy(true)
    try {
      await api.deactivateSieveScripts()
      toast.success(t("filters.sieve.deactivated"))
      await loadList(selectedName || undefined)
    } catch (err) {
      toast.error(errorMessageOf(err, t("filters.sieve.deactivateFailed")))
    } finally {
      setBusy(false)
    }
  }

  const handleDelete = async (name: string) => {
    setBusy(true)
    try {
      await api.deleteSieveScript(name)
      toast.success(t("filters.sieve.deleted", { name }))
      if (selectedName === name) {
        handleNew()
      }
      await loadList()
    } catch (err) {
      toast.error(errorMessageOf(err, t("filters.sieve.deleteFailed")))
    } finally {
      setBusy(false)
    }
  }

  if (loading) {
    return (
      <div className="space-y-3" data-testid="sieve-loading">
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-48 w-full" />
      </div>
    )
  }

  if (loadFailed || !meta) {
    return (
      <div role="alert" className="rounded-lg border border-destructive/40 bg-destructive/10 p-4 text-sm text-destructive">
        {loadFailed || t("filters.sieve.loadFailed")}
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <div className="rounded-lg border bg-muted/30 p-3 flex flex-wrap items-center justify-between gap-2 text-sm">
        <div>
          <span className="font-medium">{t("filters.sieve.evaluationMode")}: </span>
          <span>{t(ruleModeLabelKey(meta.ruleMode))}</span>
        </div>
        <div className="text-muted-foreground">
          {t("filters.sieve.quota", {
            count: String(meta.scripts.length),
            maxScripts: String(meta.maxScripts),
            maxKB: String(Math.max(1, Math.round(meta.maxScriptBytes / 1024))),
          })}
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <ScriptListCard
          scripts={meta.scripts}
          selectedName={selectedName}
          busy={busy}
          onSelect={(name) => void selectScript(name)}
          onNew={handleNew}
          onActivate={(name) => void handleActivate(name)}
          onDeactivate={() => void handleDeactivate()}
          onDelete={(name) => void handleDelete(name)}
        />
        <ScriptEditorCard
          draftName={draftName}
          draftScript={draftScript}
          globalScripts={globalScripts}
          folders={folders}
          validationMsg={validationMsg}
          busy={busy}
          onChangeName={setDraftName}
          onChangeScript={(v) => {
            setDraftScript(v)
            setValidationMsg(null)
          }}
          onInsertGlobal={(name) => {
            const line = `include :global "${name}";`
            setDraftScript((prev) => (prev.includes(line) ? prev : `require ["include"];\n${line}\n${prev}`))
            setValidationMsg(null)
          }}
          onValidate={() => void handleValidate()}
          onSave={() => void handleSave(false)}
          onSaveActivate={() => void handleSave(true)}
          onOpenConverter={() => setConverterOpen(true)}
        />
      </div>
      <RuleConverterDialog
        open={converterOpen}
        onOpenChange={setConverterOpen}
        initialDirection="sieveToRules"
        defaultScriptName={draftName}
        defaultScriptSource={draftScript}
        onApplied={(dir) => {
          if (dir === "rulesToSieve") {
            void loadList(draftName)
          }
        }}
      />
    </div>
  )
}

function ScriptListCard({
  scripts,
  selectedName,
  busy,
  onSelect,
  onNew,
  onActivate,
  onDeactivate,
  onDelete,
}: {
  scripts: SieveScriptSummary[]
  selectedName: string
  busy: boolean
  onSelect: (name: string) => void
  onNew: () => void
  onActivate: (name: string) => void
  onDeactivate: () => void
  onDelete: (name: string) => void
}) {
  const { t } = useI18n()
  return (
    <div className="rounded-lg border p-3 space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold">{t("filters.sieve.scriptsTitle")}</h3>
        <Button size="sm" variant="outline" onClick={onNew} disabled={busy}>
          <Plus className="h-3.5 w-3.5 mr-1" />
          {t("filters.sieve.newScript")}
        </Button>
      </div>
      {scripts.length === 0 ? (
        <p className="text-sm text-muted-foreground py-4">{t("filters.sieve.empty")}</p>
      ) : (
        <div className="space-y-2">
          {scripts.map((sc) => (
            <div
              key={sc.name}
              className={`rounded-md border p-2 flex items-center justify-between gap-2 ${
                selectedName === sc.name ? "border-primary bg-muted/40" : ""
              }`}
            >
              <button type="button" className="text-left flex-1 min-w-0" onClick={() => onSelect(sc.name)}>
                <div className="flex items-center gap-2 truncate">
                  <FileCode2 className="h-4 w-4 shrink-0 text-muted-foreground" />
                  <span className="text-sm font-medium truncate">{sc.name}</span>
                  {sc.isActive && <Badge variant="secondary">{t("filters.sieve.activeBadge")}</Badge>}
                </div>
              </button>
              <div className="flex items-center gap-1">
                {sc.isActive ? (
                  <Button
                    size="icon"
                    variant="ghost"
                    title={t("filters.sieve.deactivate")}
                    disabled={busy}
                    onClick={onDeactivate}
                  >
                    <PowerOff className="h-3.5 w-3.5" />
                  </Button>
                ) : (
                  <>
                    <Button
                      size="icon"
                      variant="ghost"
                      title={t("filters.sieve.activate")}
                      disabled={busy}
                      onClick={() => onActivate(sc.name)}
                    >
                      <Play className="h-3.5 w-3.5" />
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      title={t("common.delete")}
                      disabled={busy}
                      onClick={() => onDelete(sc.name)}
                    >
                      <Trash2 className="h-3.5 w-3.5 text-destructive" />
                    </Button>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function ScriptEditorCard({
  draftName,
  draftScript,
  globalScripts,
  folders,
  validationMsg,
  busy,
  onChangeName,
  onChangeScript,
  onInsertGlobal,
  onValidate,
  onSave,
  onSaveActivate,
  onOpenConverter,
}: {
  draftName: string
  draftScript: string
  globalScripts: string[]
  folders: TestFolderChoice[]
  validationMsg: { ok: boolean; text: string } | null
  busy: boolean
  onChangeName: (v: string) => void
  onChangeScript: (v: string) => void
  onInsertGlobal: (name: string) => void
  onValidate: () => void
  onSave: () => void
  onSaveActivate: () => void
  onOpenConverter: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="md:col-span-2 rounded-lg border p-3 space-y-3">
      {globalScripts.length > 0 && (
        <div className="rounded-md border bg-muted/20 px-3 py-2 space-y-1.5" data-testid="sieve-global-scripts">
          <div className="text-xs font-medium">{t("filters.sieve.globalScriptsTitle")}</div>
          <p className="text-[11px] text-muted-foreground">{t("filters.sieve.globalScriptsHint")}</p>
          <div className="flex flex-wrap gap-1.5">
            {globalScripts.map((name) => (
              <Button
                key={name}
                type="button"
                variant="secondary"
                size="sm"
                className="h-6 px-2 text-xs font-mono"
                onClick={() => onInsertGlobal(name)}
                disabled={busy}
              >
                :global/{name}
              </Button>
            ))}
          </div>
        </div>
      )}
      <div className="space-y-1.5">
        <Label htmlFor="sieve-script-name">{t("filters.sieve.scriptName")}</Label>
        <Input
          id="sieve-script-name"
          value={draftName}
          onChange={(e) => onChangeName(e.target.value)}
          placeholder="main"
        />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="sieve-script-source">{t("filters.sieve.scriptSource")}</Label>
        <textarea
          id="sieve-script-source"
          rows={12}
          value={draftScript}
          onChange={(e) => onChangeScript(e.target.value)}
          className="w-full rounded-md border bg-background px-3 py-2 font-mono text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        />
      </div>
      {validationMsg && (
        <div
          role="status"
          className={`rounded-md border px-3 py-2 text-xs ${
            validationMsg.ok
              ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
              : "border-destructive/40 bg-destructive/10 text-destructive"
          }`}
        >
          {validationMsg.text}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" onClick={onValidate} disabled={busy}>
          <CheckCircle2 className="h-4 w-4 mr-1" />
          {t("filters.sieve.validate")}
        </Button>
        <Button type="button" variant="outline" onClick={onSave} disabled={busy}>
          <Save className="h-4 w-4 mr-1" />
          {t("common.save")}
        </Button>
        <Button type="button" onClick={onSaveActivate} disabled={busy}>
          <Play className="h-4 w-4 mr-1" />
          {t("filters.sieve.saveAndActivate")}
        </Button>
        <Button type="button" variant="outline" data-testid="sieve-open-converter" onClick={onOpenConverter} disabled={busy}>
          <ArrowLeftRight className="h-4 w-4 mr-1" />
          {t("filters.converter.toRulesButton")}
        </Button>
      </div>
      <RuleTestPanel
        folders={folders}
        disabled={busy}
        testIdPrefix="sieve-test"
        onRunTest={(folder) => api.testSieveScript({ script: draftScript, folder, limit: 100 })}
      />
    </div>
  )
}
