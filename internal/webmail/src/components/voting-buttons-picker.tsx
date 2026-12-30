import { useEffect, useState } from "react"
import { Vote, X } from "lucide-react"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { useI18n } from "@/hooks/useI18n"
import api, { type VotingPolicy } from "@/utils/api"

export interface VotingButtonsPickerProps {
  options: string[]
  onChangeOptions: (next: string[]) => void
  sendBehavior: "auto" | "prompt"
  onChangeBehavior: (next: "auto" | "prompt") => void
}

function localizedPresetLabel(t: (key: string) => string, key: string): string {
  switch (key) {
    case "approve_reject":
      return t("voting.presetApproveReject")
    case "yes_no":
      return t("voting.presetYesNo")
    case "yes_no_maybe":
      return t("voting.presetYesNoMaybe")
    default:
      return key
  }
}

function presetDefaultOptions(t: (key: string) => string, key: string, fallback: string[]): string[] {
  switch (key) {
    case "approve_reject":
      return [t("voting.optApprove"), t("voting.optReject")]
    case "yes_no":
      return [t("voting.optYes"), t("voting.optNo")]
    case "yes_no_maybe":
      return [t("voting.optYes"), t("voting.optNo"), t("voting.optMaybe")]
    default:
      return fallback
  }
}

const DEFAULT_VOTING_PRESETS = [
  { key: "approve_reject", options: ["Approve", "Reject"] },
  { key: "yes_no", options: ["Yes", "No"] },
  { key: "yes_no_maybe", options: ["Yes", "No", "Maybe"] },
]

function resolveVotingPolicyDefaults(policy: VotingPolicy | null) {
  return {
    presets: policy?.presets ?? DEFAULT_VOTING_PRESETS,
    allowCustom: policy ? policy.allowCustomOptions : true,
    maxOptions: policy?.maxOptions ?? 10,
  }
}

export function VotingButtonsPicker({
  options,
  onChangeOptions,
  sendBehavior,
  onChangeBehavior,
}: VotingButtonsPickerProps) {
  const { t } = useI18n()
  const [policy, setPolicy] = useState<VotingPolicy | null>(null)
  const [customText, setCustomText] = useState("")

  useEffect(() => {
    let active = true
    api.getVotingPolicy()
      .then((res) => { if (active) setPolicy(res) })
      .catch(() => { if (active) setPolicy(null) })
    return () => { active = false }
  }, [])

  if (policy && !policy.enabled) {
    return <p className="text-xs text-muted-foreground">{t("voting.disabledByPolicy")}</p>
  }

  const { presets, allowCustom, maxOptions } = resolveVotingPolicyDefaults(policy)

  const applyCustom = (val: string) => {
    setCustomText(val)
    const parsed = val
      .split(";")
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, maxOptions)
    onChangeOptions(parsed)
  }

  return (
    <div className="space-y-3 rounded-md border p-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-medium">
          <Vote className="h-4 w-4 text-primary" />
          <span>{t("voting.composeTitle")}</span>
        </div>
        {options.length > 0 && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            onClick={() => {
              setCustomText("")
              onChangeOptions([])
            }}
          >
            <X className="mr-1 h-3.5 w-3.5" />
            {t("voting.clear")}
          </Button>
        )}
      </div>
      <div className="flex flex-wrap gap-1.5">
        {presets.map((p) => (
          <Button
            key={p.key}
            type="button"
            size="sm"
            variant="outline"
            onClick={() => {
              const vals = presetDefaultOptions(t, p.key, p.options)
              setCustomText(vals.join("; "))
              onChangeOptions(vals)
            }}
          >
            {localizedPresetLabel(t, p.key)}
          </Button>
        ))}
      </div>
      {allowCustom && (
        <div className="space-y-1">
          <Input
            value={customText}
            onChange={(e) => applyCustom(e.target.value)}
            placeholder={t("voting.customPlaceholder")}
            aria-label={t("voting.customPlaceholder")}
          />
          <p className="text-xs text-muted-foreground">{t("voting.customHint")}</p>
        </div>
      )}
      {options.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {options.map((opt) => (
            <Badge key={opt} variant="secondary">
              {opt}
            </Badge>
          ))}
        </div>
      )}
      {options.length > 0 && (
        <div className="flex items-center justify-between gap-3">
          <label htmlFor="mo-voting-behavior" className="text-xs font-medium text-muted-foreground">
            {t("voting.behaviorLabel")}
          </label>
          <select
            id="mo-voting-behavior"
            value={sendBehavior}
            onChange={(e) => onChangeBehavior(e.target.value === "auto" ? "auto" : "prompt")}
            className="h-8 rounded-md border border-input bg-background px-2 text-xs"
          >
            <option value="prompt">{t("voting.behaviorPrompt")}</option>
            <option value="auto">{t("voting.behaviorAuto")}</option>
          </select>
        </div>
      )}
    </div>
  )
}
