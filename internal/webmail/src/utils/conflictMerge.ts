import type { ConflictFieldChoice } from "@/components/conflict-resolution-dialog"

/**
 * Merges conflicting field selections onto the server snapshot. Fields chosen
 * as "mine" take the caller's value; fields chosen as "server" keep the server
 * value.
 */
export function applyConflictMerge<T extends object>(
  server: T,
  yours: Partial<T>,
  choices: Record<string, ConflictFieldChoice>,
): T {
  const out = { ...server } as Record<string, unknown>
  const mine = yours as Record<string, unknown>
  for (const field of Object.keys(choices)) {
    if (choices[field] === "mine" && Object.prototype.hasOwnProperty.call(mine, field)) {
      out[field] = mine[field]
    }
  }
  return out as T
}
