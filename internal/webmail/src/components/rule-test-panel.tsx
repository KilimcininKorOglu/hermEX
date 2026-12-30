import { useState } from "react"
import { FlaskConical } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Label } from "@/components/ui/label"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import { useI18n } from "@/hooks/useI18n"
import type { RuleTestMatch, RuleTestResponse } from "@/utils/api"

export interface TestFolderChoice {
  id: string
  label: string
}

function formatMatchDate(raw: string): string {
  const parsed = new Date(raw)
  if (Number.isNaN(parsed.getTime())) return raw
  return parsed.toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" })
}

function actionDisplay(act: string, t: (key: string) => string): string {
  const key = `filters.test.actionLabel.${act}`
  const label = t(key)
  return label === key ? act : label
}

function MatchRow({ match, t }: { match: RuleTestMatch; t: (key: string) => string }) {
  return (
    <li className="py-2 px-3 flex flex-col gap-1 border-b last:border-b-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="text-sm font-medium truncate max-w-[360px]">
          {match.subject || "(no subject)"}
        </span>
        <span className="text-xs text-muted-foreground tabular-nums">
          {formatMatchDate(match.date)}
        </span>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <span className="truncate max-w-[260px]">{match.from}</span>
        <div className="flex flex-wrap items-center gap-1">
          {match.actions.map((act) => (
            <Badge key={act} variant="secondary" className="text-[11px]">
              {actionDisplay(act, t)}
            </Badge>
          ))}
          {match.targetFolder && (
            <Badge variant="outline" className="text-[11px]">
              {match.targetFolder}
            </Badge>
          )}
          {match.wouldDiscard && (
            <Badge variant="destructive" className="text-[11px]">
              {t("filters.test.wouldDiscard")}
            </Badge>
          )}
        </div>
      </div>
      {match.runtimeError && (
        <p role="alert" className="text-xs text-destructive">
          {match.runtimeError}
        </p>
      )}
    </li>
  )
}

function formatTestError(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback
}

function RuleTestResultView({
  result,
  selectedLabel,
  testIdPrefix,
}: {
  result: RuleTestResponse
  selectedLabel: string
  testIdPrefix: string
}) {
  const { t } = useI18n()
  const skippedSuffix = result.skipped > 0 ? ` ${t("filters.test.skipped", { count: String(result.skipped) })}` : ""
  return (
    <div className="space-y-2" role="status" data-testid={`${testIdPrefix}-result`}>
      <p className="text-xs text-muted-foreground">
        {t("filters.test.summary", {
          matched: String(result.matched),
          evaluated: String(result.evaluated),
          folder: selectedLabel,
        })}
        {skippedSuffix}
      </p>
      {result.matches.length === 0 ? (
        <p className="text-xs text-muted-foreground py-2">{t("filters.test.noMatches")}</p>
      ) : (
        <ul
          className="max-h-56 overflow-y-auto rounded-md border bg-background"
          data-testid={`${testIdPrefix}-matches`}
        >
          {result.matches.map((m) => (
            <MatchRow key={m.messageId} match={m} t={t} />
          ))}
        </ul>
      )}
    </div>
  )
}

export function RuleTestPanel({
  folders,
  onRunTest,
  disabled = false,
  testIdPrefix = "rule-test",
}: {
  folders: TestFolderChoice[]
  onRunTest: (folder: string) => Promise<RuleTestResponse>
  disabled?: boolean
  testIdPrefix?: string
}) {
  const { t } = useI18n()
  const [folder, setFolder] = useState("inbox")
  const [testing, setTesting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<RuleTestResponse | null>(null)

  const handleRun = async () => {
    setTesting(true)
    setError(null)
    try {
      const res = await onRunTest(folder)
      setResult(res)
    } catch (err) {
      setResult(null)
      setError(formatTestError(err, t("filters.test.failed")))
    } finally {
      setTesting(false)
    }
  }

  const selectedLabel = folders.find((f) => f.id === folder)?.label ?? folder

  return (
    <div
      className="rounded-lg border bg-muted/20 p-3 space-y-3"
      data-testid={`${testIdPrefix}-panel`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Label className="text-sm font-medium">{t("filters.test.title")}</Label>
        <div className="flex items-center gap-2">
          <Select value={folder} onValueChange={setFolder}>
            <SelectTrigger className="w-40" aria-label={t("filters.test.folder")}>
              <SelectValue placeholder={t("filters.test.folder")} />
            </SelectTrigger>
            <SelectContent>
              {folders.map((f) => (
                <SelectItem key={f.id} value={f.id}>
                  {f.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={disabled || testing}
            data-testid={`${testIdPrefix}-run-btn`}
            onClick={() => void handleRun()}
          >
            <FlaskConical className="h-4 w-4 mr-1" />
            {testing ? t("filters.test.testing") : t("filters.test.run")}
          </Button>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          data-testid={`${testIdPrefix}-error`}
          className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive"
        >
          {error}
        </div>
      )}

      {result && (
        <RuleTestResultView result={result} selectedLabel={selectedLabel} testIdPrefix={testIdPrefix} />
      )}
    </div>
  )
}
