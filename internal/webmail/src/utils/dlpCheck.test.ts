import { describe, expect, it } from "vitest"
import { canProceedWithDLP, needsDLPPrompt, summarizeDLPMatches } from "./dlpCheck"
import type { DLPCheckResult } from "./api"

describe("dlpCheck helpers", () => {
  it("prompts on block and warn decisions only", () => {
    const clean: DLPCheckResult = { decision: "", allow_override: false, findings: [] }
    const audit: DLPCheckResult = { decision: "audit", allow_override: false, findings: [] }
    const warn: DLPCheckResult = { decision: "warn", allow_override: true, findings: [] }
    const block: DLPCheckResult = { decision: "block", allow_override: false, findings: [] }

    expect(needsDLPPrompt(clean)).toBe(false)
    expect(needsDLPPrompt(audit)).toBe(false)
    expect(needsDLPPrompt(warn)).toBe(true)
    expect(needsDLPPrompt(block)).toBe(true)
  })

  it("never allows overriding a block decision", () => {
    const block: DLPCheckResult = { decision: "block", allow_override: true, findings: [] }
    const warnOverride: DLPCheckResult = { decision: "warn", allow_override: true, findings: [] }
    const warnNoOverride: DLPCheckResult = { decision: "warn", allow_override: false, findings: [] }

    expect(canProceedWithDLP(block, true)).toBe(false)
    expect(canProceedWithDLP(warnOverride)).toBe(true)
    expect(canProceedWithDLP(warnNoOverride)).toBe(false)
  })

  it("formats masked DLP match summaries without altering previews", () => {
    const res: DLPCheckResult = {
      decision: "warn",
      allow_override: true,
      findings: [
        {
          rule_id: 1,
          rule_name: "IBAN Check",
          action: "warn",
          policy_tip: "Verify recipient",
          allow_override: true,
          matches: [{ type: "iban", source: "body", masked_preview: "TR33 **** **** 1326", count: 2 }],
          total_matches: 2,
        },
      ],
    }

    expect(summarizeDLPMatches(res)).toEqual(["IBAN Check: iban (body) -> TR33 **** **** 1326 x2"])
  })
})
