import type { DLPCheckResult } from "./api"

/**
 * Reports whether a pre-send DLP check result should stop automatic delivery
 * and present the policy dialog to the sender.
 */
export function needsDLPPrompt(res: DLPCheckResult): boolean {
  return res.decision === "block" || res.decision === "warn"
}

/**
 * Reports whether the sender can proceed past a pre-send DLP prompt.
 */
export function canProceedWithDLP(res: DLPCheckResult, allowOverrideFallback = false): boolean {
  if (res.decision === "block") return false
  if (res.decision === "warn") return res.allow_override || allowOverrideFallback
  return true
}

/**
 * Returns matched masked previews flattened for concise UI display.
 */
export function summarizeDLPMatches(res: DLPCheckResult): string[] {
  const lines: string[] = []
  for (const f of res.findings) {
    for (const m of f.matches) {
      lines.push(`${f.rule_name}: ${m.type} (${m.source}) -> ${m.masked_preview} x${m.count}`)
    }
  }
  return lines
}
