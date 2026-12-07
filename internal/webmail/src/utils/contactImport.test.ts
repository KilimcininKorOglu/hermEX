import { describe, it, expect } from "vitest"
import { detectContactsFileFormat, exportContactFilename } from "./contactImport"

describe("contactImport helpers", () => {
  it("detects vcf, vcard, and csv extensions case-insensitively", () => {
    expect(detectContactsFileFormat(new File(["a"], "team.VCF"))).toBe("vcf")
    expect(detectContactsFileFormat(new File(["a"], "list.vcard"))).toBe("vcf")
    expect(detectContactsFileFormat(new File(["a"], "outlook.csv"))).toBe("csv")
    expect(detectContactsFileFormat(new File(["a"], "notes.txt"))).toBeUndefined()
    expect(detectContactsFileFormat(null)).toBeUndefined()
  })

  it("maps bulk export formats to expected filenames", () => {
    expect(exportContactFilename("vcf")).toBe("contacts.vcf")
    expect(exportContactFilename("csv")).toBe("contacts.csv")
  })
})
