import type { Filter, FilterAction, FilterCondition, FilterInput } from "@/utils/api"

// Condition fields that take no value: a flag/out-of-office test, or an importance/
// sensitivity level chosen from a fixed list rather than typed.
export const VALUELESS_FIELDS = new Set<FilterCondition["field"]>(["flag", "oof"])
export const LEVEL_FIELDS = new Set<FilterCondition["field"]>(["importance", "sensitivity"])

export function emptyCondition(): FilterCondition {
  return { field: "from", operator: "contains", value: "" }
}

export function emptyAction(): FilterAction {
  return { type: "moveToFolder", target: "" }
}

export function emptyDraft(): FilterInput {
  return {
    name: "",
    enabled: true,
    matchAll: true,
    conditions: [emptyCondition()],
    exceptions: [],
    actions: [emptyAction()],
  }
}

// draftOf fills the editor from a stored filter; an empty condition or action
// list gets one blank row so the editor always shows something to fill in.
export function draftOf(filter: Filter): FilterInput {
  return {
    name: filter.name,
    enabled: filter.enabled,
    matchAll: filter.matchAll,
    conditions: filter.conditions.length ? filter.conditions : [emptyCondition()],
    exceptions: filter.exceptions ?? [],
    actions: filter.actions.length ? filter.actions : [emptyAction()],
  }
}

// toggledInput is the update body that flips a filter's enabled state. The
// update handler replaces the whole stored filter, so every other field,
// exceptions included, is sent back unchanged.
export function toggledInput(filter: Filter): FilterInput {
  return {
    name: filter.name,
    enabled: !filter.enabled,
    matchAll: filter.matchAll,
    conditions: filter.conditions,
    exceptions: filter.exceptions,
    actions: filter.actions,
  }
}

const blank = (s?: string): boolean => !s?.trim()

// conditionError returns the i18n key of the first problem in one condition row.
// flag/out-of-office take no value; importance/sensitivity default to a level.
function conditionError(c: FilterCondition): string | null {
  const typed = !VALUELESS_FIELDS.has(c.field) && !LEVEL_FIELDS.has(c.field)
  if (typed && blank(c.value)) return "filters.validation.conditionValue"
  if (c.field === "header" && blank(c.headerName)) return "filters.validation.headerName"
  return null
}

// ACTION_CHECKS names, per action type, the field that must be filled and the
// i18n key reported when it is not.
const ACTION_CHECKS: Partial<Record<FilterAction["type"], { missing: (a: FilterAction) => boolean; key: string }>> = {
  moveToFolder: { missing: (a) => blank(a.target), key: "filters.validation.targetFolder" },
  copyToFolder: { missing: (a) => blank(a.target), key: "filters.validation.targetFolder" },
  forward: { missing: (a) => blank(a.forwardTo), key: "filters.validation.destinationAddress" },
  forwardAsAttachment: { missing: (a) => blank(a.forwardTo), key: "filters.validation.destinationAddress" },
  redirect: { missing: (a) => blank(a.forwardTo), key: "filters.validation.destinationAddress" },
  reject: { missing: (a) => blank(a.message), key: "filters.validation.rejectMessage" },
  addHeader: { missing: (a) => blank(a.headerName) || blank(a.headerValue), key: "filters.validation.addHeaderFields" },
  deleteHeader: { missing: (a) => blank(a.headerName), key: "filters.validation.deleteHeaderName" },
  flag: { missing: (a) => blank(a.flagName), key: "filters.validation.flagName" },
}

// actionError returns the i18n key of the problem in one action row, if any.
function actionError(a: FilterAction): string | null {
  const check = ACTION_CHECKS[a.type]
  return check?.missing(a) ? check.key : null
}

// firstError returns the first non-null result of check over items.
function firstError<T>(items: T[], check: (item: T) => string | null): string | null {
  for (const item of items) {
    const err = check(item)
    if (err) return err
  }
  return null
}

// validateDraft returns the i18n key of the first problem that stops a draft
// from being saved, or null. Exceptions are optional, but any present row must
// be as complete as a condition.
export function validateDraft(draft: FilterInput): string | null {
  if (blank(draft.name)) return "filters.validation.nameRequired"
  if (draft.conditions.length === 0) return "filters.validation.conditionRequired"
  const rowError = firstError([...draft.conditions, ...(draft.exceptions ?? [])], conditionError)
  if (rowError) return rowError
  if (draft.actions.length === 0) return "filters.validation.actionRequired"
  return firstError(draft.actions, actionError)
}

function sieveQuote(raw: string): string {
  return `"${raw.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`
}

function escapeGlob(raw: string): string {
  return raw.replace(/\\/g, "\\\\").replace(/\*/g, "\\*").replace(/\?/g, "\\?")
}

function sieveMatchFor(op: FilterCondition["operator"], val: string): { tag: string; value: string; req?: string } {
  switch (op) {
    case "equals":
      return { tag: ":is", value: val }
    case "startsWith":
      return { tag: ":matches", value: `${escapeGlob(val)}*` }
    case "endsWith":
      return { tag: ":matches", value: `*${escapeGlob(val)}` }
    case "matches":
      return { tag: ":regex", value: val, req: "regex" }
    default:
      return { tag: ":contains", value: val }
  }
}

function condToSieve(c: FilterCondition, reqs: Set<string>): string | null {
  const m = sieveMatchFor(c.operator, c.value)
  if (m.req) reqs.add(m.req)
  const q = sieveQuote(m.value)
  switch (c.field) {
    case "subject":
      return `header ${m.tag} "Subject" ${q}`
    case "from":
    case "address":
      return `address :all ${m.tag} "From" ${q}`
    case "to":
      return `header ${m.tag} "To" ${q}`
    case "cc":
      return `header ${m.tag} "Cc" ${q}`
    case "body":
      reqs.add("body")
      return `body :text ${m.tag} ${q}`
    case "header":
      return c.headerName?.trim()
        ? `header ${m.tag} ${sieveQuote(c.headerName.trim())} ${q}`
        : null
    case "size": {
      const n = Number.parseInt(c.value.trim(), 10)
      return Number.isFinite(n) && n >= 0 ? `size :over ${Math.max(0, n - 1)}` : null
    }
    case "importance":
      return `header :is "Importance" ${sieveQuote(c.value || "normal")}`
    case "sensitivity":
      return `header :is "Sensitivity" ${sieveQuote(c.value || "normal")}`
    default:
      return null
  }
}

function actionToSieve(a: FilterAction, reqs: Set<string>, folderLabelById: Record<string, string>): string | null {
  const target = a.target ? (folderLabelById[a.target] ?? a.target) : ""
  switch (a.type) {
    case "moveToFolder":
    case "copyToFolder":
      if (!target) return null
      reqs.add("fileinto")
      if (a.type === "copyToFolder") {
        reqs.add("copy")
        return `fileinto :copy ${sieveQuote(target)};`
      }
      return `fileinto ${sieveQuote(target)};`
    case "markRead":
      reqs.add("imap4flags")
      return `addflag "\\\\Seen";`
    case "flag":
      reqs.add("imap4flags")
      return `addflag "\\\\Flagged";`
    case "forward":
    case "redirect":
    case "forwardAsAttachment":
      return (a.forwardTo || a.target) ? `redirect ${sieveQuote(a.forwardTo || a.target || "")};` : null
    case "reject":
      reqs.add("reject")
      return `reject ${sieveQuote(a.message || "Message refused")};`
    case "vacation":
      reqs.add("vacation")
      return `vacation ${sieveQuote(a.message || "Out of office")};`
    case "delete":
      return "discard;"
    case "stop":
      return "stop;"
    default:
      return null
  }
}

// draftToSievePreview generates an RFC 5228 Sieve script preview from a visual
// rule draft so users can inspect or test the equivalent Sieve script directly.
export function draftToSievePreview(draft: FilterInput, folderLabelById: Record<string, string> = {}): string {
  const reqs = new Set<string>()
  const conds = draft.conditions.map((c) => condToSieve(c, reqs)).filter((s): s is string => s !== null)
  const excs = (draft.exceptions ?? []).map((c) => condToSieve(c, reqs)).filter((s): s is string => s !== null)
  const acts = draft.actions.map((a) => actionToSieve(a, reqs, folderLabelById)).filter((s): s is string => s !== null)
  const parts: string[] = []
  if (conds.length === 1) parts.push(conds[0])
  else if (conds.length > 1) parts.push(`${draft.matchAll ? "allof" : "anyof"} (${conds.join(", ")})`)
  if (excs.length === 1) parts.push(`not ${excs[0]}`)
  else if (excs.length > 1) parts.push(`not anyof (${excs.join(", ")})`)
  const expr = parts.length === 0 ? "false" : parts.length === 1 ? parts[0] : `allof (${parts.join(", ")})`
  const reqLine = reqs.size > 0 ? `require [${Array.from(reqs).sort().map(sieveQuote).join(", ")}];\n` : ""
  const nameComment = draft.name.trim() ? `# ${draft.name.trim()}\n` : ""
  const body = acts.length > 0 ? acts.map((l) => `  ${l}`).join("\n") : "  keep;"
  return `${reqLine}${nameComment}if ${expr} {\n${body}\n}\n`
}
