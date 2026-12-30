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

const HEADER_COND_MAP: Record<string, string> = {
  subject: `header`,
  to: `header`,
  cc: `header`,
}
const HEADER_NAME_MAP: Record<string, string> = {
  subject: "Subject",
  to: "To",
  cc: "Cc",
  importance: "Importance",
  sensitivity: "Sensitivity",
}

function sizeCondToSieve(raw: string): string | null {
  const n = Number.parseInt(raw.trim(), 10)
  return Number.isFinite(n) && n >= 0 ? `size :over ${Math.max(0, n - 1)}` : null
}

function customHeaderCondToSieve(c: FilterCondition, tag: string, q: string): string | null {
  const hName = c.headerName?.trim()
  return hName ? `header ${tag} ${sieveQuote(hName)} ${q}` : null
}

function specialCondToSieve(c: FilterCondition, m: { tag: string; value: string }, q: string, reqs: Set<string>): string | null {
  if (c.field === "body") {
    reqs.add("body")
    return `body :text ${m.tag} ${q}`
  }
  if (c.field === "header") return customHeaderCondToSieve(c, m.tag, q)
  if (c.field === "size") return sizeCondToSieve(c.value)
  const headerName = c.field === "importance" || c.field === "sensitivity" ? HEADER_NAME_MAP[c.field] : ""
  return headerName ? `header :is "${headerName}" ${sieveQuote(c.value || "normal")}` : null
}

function condToSieve(c: FilterCondition, reqs: Set<string>): string | null {
  const m = sieveMatchFor(c.operator, c.value)
  if (m.req) reqs.add(m.req)
  const q = sieveQuote(m.value)
  if (HEADER_COND_MAP[c.field]) return `header ${m.tag} "${HEADER_NAME_MAP[c.field]}" ${q}`
  if (c.field === "from" || c.field === "address") return `address :all ${m.tag} "From" ${q}`
  return specialCondToSieve(c, m, q, reqs)
}

function folderActionToSieve(a: FilterAction, reqs: Set<string>, target: string): string | null {
  if (!target) return null
  reqs.add("fileinto")
  if (a.type === "copyToFolder") {
    reqs.add("copy")
    return `fileinto :copy ${sieveQuote(target)};`
  }
  return `fileinto ${sieveQuote(target)};`
}

const SIMPLE_ACTION_SIEVE: Record<string, { req?: string; line: string }> = {
  markRead: { req: "imap4flags", line: `addflag "\\\\Seen";` },
  flag: { req: "imap4flags", line: `addflag "\\\\Flagged";` },
  delete: { line: "discard;" },
  stop: { line: "stop;" },
}

const MESSAGE_ACTION_SIEVE: Record<string, { req: string; fallback: string }> = {
  reject: { req: "reject", fallback: "Message refused" },
  vacation: { req: "vacation", fallback: "Out of office" },
}

const FORWARD_ACTION_TYPES = new Set(["forward", "redirect", "forwardAsAttachment"])

function resolveActionTarget(target: string | undefined, folderLabelById: Record<string, string>): string {
  return target ? (folderLabelById[target] ?? target) : ""
}

function messageOrForwardActionToSieve(a: FilterAction, reqs: Set<string>): string | null {
  if (FORWARD_ACTION_TYPES.has(a.type)) {
    const dest = a.forwardTo || a.target || ""
    return dest ? `redirect ${sieveQuote(dest)};` : null
  }
  const msgAct = MESSAGE_ACTION_SIEVE[a.type]
  if (!msgAct) return null
  reqs.add(msgAct.req)
  return `${msgAct.req} ${sieveQuote(a.message || msgAct.fallback)};`
}

function actionToSieve(a: FilterAction, reqs: Set<string>, folderLabelById: Record<string, string>): string | null {
  if (a.type === "moveToFolder" || a.type === "copyToFolder") {
    return folderActionToSieve(a, reqs, resolveActionTarget(a.target, folderLabelById))
  }
  const simple = SIMPLE_ACTION_SIEVE[a.type]
  if (simple) {
    if (simple.req) reqs.add(simple.req)
    return simple.line
  }
  return messageOrForwardActionToSieve(a, reqs)
}

function combineCondList(items: string[], op: "allof" | "anyof", negate: boolean): string | null {
  if (items.length === 0) return null
  const body = items.length === 1 ? items[0] : `${op} (${items.join(", ")})`
  return negate ? `not ${body}` : body
}

// draftToSievePreview generates an RFC 5228 Sieve script preview from a visual
// rule draft so users can inspect or test the equivalent Sieve script directly.
export function draftToSievePreview(draft: FilterInput, folderLabelById: Record<string, string> = {}): string {
  const reqs = new Set<string>()
  const conds = draft.conditions.map((c) => condToSieve(c, reqs)).filter((s): s is string => s !== null)
  const excs = (draft.exceptions ?? []).map((c) => condToSieve(c, reqs)).filter((s): s is string => s !== null)
  const acts = draft.actions.map((a) => actionToSieve(a, reqs, folderLabelById)).filter((s): s is string => s !== null)
  const parts = [
    combineCondList(conds, draft.matchAll ? "allof" : "anyof", false),
    combineCondList(excs, "anyof", true),
  ].filter((p): p is string => p !== null)
  const expr = parts.length === 0 ? "false" : parts.length === 1 ? parts[0] : `allof (${parts.join(", ")})`
  const reqLine = reqs.size > 0 ? `require [${Array.from(reqs).sort().map(sieveQuote).join(", ")}];\n` : ""
  const nameComment = draft.name.trim() ? `# ${draft.name.trim()}\n` : ""
  const body = acts.length > 0 ? acts.map((l) => `  ${l}`).join("\n") : "  keep;"
  return `${reqLine}${nameComment}if ${expr} {\n${body}\n}\n`
}
