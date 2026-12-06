// safeNextPath ensures redirect targets stay on the same origin and rejects
// protocol-relative URLs, backslashes, or external hosts.
export function safeNextPath(raw: string | null | undefined, fallback = "/inbox"): string {
  if (!raw) return fallback
  const trimmed = raw.trim()
  if (!trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.includes("\\")) {
    return fallback
  }
  return trimmed
}

export function withNextParam(route: string, nextPath: string): string {
  const safe = safeNextPath(nextPath, "")
  if (!safe || safe === "/inbox") {
    return route
  }
  return `${route}?next=${encodeURIComponent(safe)}`
}
