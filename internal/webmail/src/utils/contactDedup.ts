import type { ContactEnrichSuggestion } from "@/utils/api"

export function confidenceLabelKey(score: number): string {
  if (score >= 0.95) return "contacts.dedupConfidenceHigh"
  if (score >= 0.85) return "contacts.dedupConfidenceMedium"
  return "contacts.dedupConfidenceLow"
}

export function reasonLabelKey(reason: string): string {
  switch (reason) {
    case "exact_email":
      return "contacts.dedupReasonExactEmail"
    case "canonical_email":
      return "contacts.dedupReasonPlusEmail"
    case "vcard_uid":
      return "contacts.dedupReasonUID"
    case "exact_phone":
      return "contacts.dedupReasonExactPhone"
    case "normalized_phone":
      return "contacts.dedupReasonNormalizedPhone"
    default:
      return "contacts.dedupReasonSimilarName"
  }
}

export function secondaryIdsForCluster(contactIds: number[], primaryId: number): number[] {
  return contactIds.filter((id) => id !== primaryId)
}

export function enrichmentKey(contactId: number, field: string): string {
  return `${contactId}:${field}`
}

export function buildSelectedEnrichItems(
  suggestions: ContactEnrichSuggestion[],
  selected: Set<string>,
): { contact_id: number; changes: ContactEnrichSuggestion["changes"] }[] {
  const out: { contact_id: number; changes: ContactEnrichSuggestion["changes"] }[] = []
  for (const s of suggestions) {
    const picked = s.changes.filter((ch) => selected.has(enrichmentKey(s.contact_id, ch.field)))
    if (picked.length > 0) {
      out.push({ contact_id: s.contact_id, changes: picked })
    }
  }
  return out
}

export function defaultEnrichmentSelection(suggestions: ContactEnrichSuggestion[]): Set<string> {
  const set = new Set<string>()
  for (const s of suggestions) {
    for (const ch of s.changes) {
      set.add(enrichmentKey(s.contact_id, ch.field))
    }
  }
  return set
}
