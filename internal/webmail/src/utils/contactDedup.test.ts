import { describe, expect, it } from "vitest"
import {
  buildSelectedEnrichItems,
  confidenceLabelKey,
  defaultEnrichmentSelection,
  enrichmentKey,
  reasonLabelKey,
  secondaryIdsForCluster,
} from "./contactDedup"

describe("contactDedup helpers", () => {
  it("maps confidence thresholds and match reasons", () => {
    expect(confidenceLabelKey(1.0)).toBe("contacts.dedupConfidenceHigh")
    expect(confidenceLabelKey(0.9)).toBe("contacts.dedupConfidenceMedium")
    expect(confidenceLabelKey(0.75)).toBe("contacts.dedupConfidenceLow")
    expect(reasonLabelKey("exact_email")).toBe("contacts.dedupReasonExactEmail")
    expect(reasonLabelKey("normalized_phone")).toBe("contacts.dedupReasonNormalizedPhone")
    expect(reasonLabelKey("similar_name")).toBe("contacts.dedupReasonSimilarName")
  })

  it("computes secondary ids excluding primary", () => {
    expect(secondaryIdsForCluster([10, 20, 30], 20)).toEqual([10, 30])
  })

  it("builds enrichment apply payloads from selected keys", () => {
    const suggestions = [
      {
        contact_id: 7,
        folder_id: 1,
        name: "Bob",
        email: "bob@example.com",
        changes: [
          { field: "department", value: "Engineering", source: "gal" },
          { field: "mobile_phone", value: "+905321234567", source: "mail_signature" },
        ],
      },
    ]
    const all = defaultEnrichmentSelection(suggestions)
    expect(all.size).toBe(2)
    all.delete(enrichmentKey(7, "mobile_phone"))
    expect(buildSelectedEnrichItems(suggestions, all)).toEqual([
      {
        contact_id: 7,
        changes: [{ field: "department", value: "Engineering", source: "gal" }],
      },
    ])
  })
})
