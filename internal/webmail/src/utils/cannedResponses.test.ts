import { describe, it, expect } from "vitest"
import { filterCannedResponses, matchShortcutTrigger, renderCannedResponse } from "./cannedResponses"
import type { TemplateEntry } from "./api"

const baseEntry: TemplateEntry = {
  name: "Follow Up",
  category: "Support",
  shortcut: "fu",
  subject: "Re: {{subject}}",
  body: "<p>Hello {first_name} {{last_name}} at {company},</p><p>Regards, {{my_name}} ({{my_company}}) on {date} at {{time}} ({unknown} {{also_unknown}})</p>",
  is_html: true,
  default_to: ["lead@example.com"],
  default_cc: ["mgr@example.com"],
}

describe("cannedResponses utils", () => {
  it("substitutes single and double brace variables and HTML-escapes values", () => {
    const out = renderCannedResponse(
      baseEntry,
      {
        firstName: "Alice <script>",
        lastName: "Kaya",
        company: "Acme & Co",
        senderName: "Alice Kaya",
        senderEmail: "alice@example.com",
        myName: "Bob & Co",
        myEmail: "bob@example.com",
        myCompany: "HermesDNS",
        subject: "Ticket #1",
        now: new Date(2026, 4, 10, 9, 5, 0),
      },
      true
    )
    expect(out.subject).toBe("Re: Ticket #1")
    expect(out.body).toContain("Alice &lt;script&gt; Kaya at Acme &amp; Co")
    expect(out.body).toContain("Bob &amp; Co (HermesDNS) on 2026-05-10 at 09:05")
    expect(out.body).toContain("{unknown}")
    expect(out.body).toContain("{{also_unknown}}")
    expect(out.defaultTo).toEqual(["lead@example.com"])
    expect(out.defaultCc).toEqual(["mgr@example.com"])
  })

  it("derives first_name from senderName when explicit firstName is absent", () => {
    const out = renderCannedResponse(
      { name: "Greet", subject: "", body: "Hi {first_name}!", is_html: false },
      { senderName: "Elif Arslan", senderEmail: "elif@example.com" },
      false
    )
    expect(out.body).toBe("Hi Elif!")
  })

  it("converts HTML templates cleanly when target is plain text", () => {
    const out = renderCannedResponse(
      baseEntry,
      { senderName: "Alice", myName: "Bob", company: "Acme", subject: "Hi", now: new Date(2026, 4, 10, 14, 30, 0) },
      false
    )
    expect(out.body).not.toContain("<p>")
    expect(out.body).toContain("Hello Alice  at Acme,")
    expect(out.body).toContain("Bob () on 2026-05-10 at 14:30")
  })

  it("filters by query, default recipients, and category", () => {
    const items: TemplateEntry[] = [
      baseEntry,
      { name: "Sales Quote", category: "Sales", shortcut: "quote", subject: "Quote", body: "Pricing", is_html: false },
    ]
    expect(filterCannedResponses(items, "", "Sales").map((x) => x.name)).toEqual(["Sales Quote"])
    expect(filterCannedResponses(items, "quote", "").map((x) => x.name)).toEqual(["Sales Quote"])
    expect(filterCannedResponses(items, "lead@example.com", "").map((x) => x.name)).toEqual(["Follow Up"])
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
