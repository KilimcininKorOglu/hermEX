export type ContactsBulkFormat = "vcf" | "csv"

export function detectContactsFileFormat(file: File | null): ContactsBulkFormat | undefined {
  if (!file) return undefined
  const lower = file.name.toLowerCase()
  if (lower.endsWith(".csv")) return "csv"
  if (lower.endsWith(".vcf") || lower.endsWith(".vcard")) return "vcf"
  return undefined
}

export function exportContactFilename(format: ContactsBulkFormat): string {
  return format === "csv" ? "contacts.csv" : "contacts.vcf"
}
