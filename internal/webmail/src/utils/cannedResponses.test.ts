import { describe, it, expect } from "vitest"
import { filterCannedResponses, matchShortcutTrigger, renderCannedResponse } from "./cannedResponses"
import type { TemplateEntry } from "./api"

const baseEntry: TemplateEntry = {
  name: "Follow Up",
  category: "Support",
  shortcut: "fu",
  subject: "Re: {{subject}}",
  body: "<p>Hello {{sender_name}},</p><p>Regards, {{my_name}} on {{date}} at {{time}} ({{unknown}})</p>",
  is_html: true,
}

describe("cannedResponses utils", () => {
  it("substitutes variables and HTML-escapes values when target is HTML", () => {
    const out = renderCannedResponse(
      baseEntry,
      {
        senderName: "Alice <script>alert(1)</script>",
        senderEmail: "alice@example.com",
        myName: "Bob & Co",
        myEmail: "bob@example.com",
        subject: "Ticket #1",
        now: new Date(2026, 4, 10, 9, 5, 0),
      },
      true
    )
    expect(out.subject).toBe("Re: Ticket #1")
    expect(out.body).toContain("Alice &lt;script&gt;alert(1)&lt;/script&gt;")
    expect(out.body).toContain("Bob &amp; Co")
    expect(out.body).toContain("2026-05-10 at 09:05")
    expect(out.body).toContain("{{unknown}}")
  })

  it("converts HTML templates cleanly when target is plain text", () => {
    const out = renderCannedResponse(
      baseEntry,
      { senderName: "Alice", myName: "Bob", subject: "Hi", now: new Date(2026, 4, 10, 14, 30, 0) },
      false
    )
    expect(out.body).not.toContain("<p>")
    expect(out.body).toContain("Hello Alice,")
    expect(out.body).toContain("Bob on 2026-05-10 at 14:30")
  })

  it("filters by query and category", () => {
    const items: TemplateEntry[] = [
      baseEntry,
      { name: "Sales Quote", category: "Sales", shortcut: "quote", subject: "Quote", body: "Pricing", is_html: false },
    ]
    expect(filterCannedResponses(items, "", "Sales").map((x) => x.name)).toEqual(["Sales Quote"])
    expect(filterCannedResponses(items, "quote", "").map((x) => x.name)).toEqual(["Sales Quote"])
  })

  it("matches /shortcut trigger before cursor", () => {
    const items: TemplateEntry[] = [baseEntry]
    const text = "Hi team, /fu"
    const m = matchShortcutTrigger(text, text.length, items)
    expect(m).not.toBeNull()
    expect(m?.entry.name).toBe("Follow Up")
    expect(text.slice(0, m?.start)).toBe("Hi team, ")
    expect(matchShortcutTrigger("http://example.com/fu", 21, items)).toBeNull()
  })
})
