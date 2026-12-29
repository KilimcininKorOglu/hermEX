---
title: IMAP UIDONLY, INPROGRESS, LIST-MYRIGHTS, and LITERAL-
---

# IMAP UIDONLY, INPROGRESS, LIST-MYRIGHTS, and LITERAL-

hermEX supports four modern IMAP extensions in `internal/imap` across both STARTTLS (`143`) and implicit TLS (`993`) listeners.

## UIDONLY (RFC 9586)

- Advertised as `UIDONLY` in `CAPABILITY` and enabled per session via `ENABLE UIDONLY`.
- Rejects message-sequence commands (`FETCH`, `STORE`, `SEARCH`, `SORT`, `THREAD`, `COPY`, `MOVE`, and `REPLACE`) with tagged `BAD [UIDREQUIRED]`.
- Rejects bare `<sequence-set>` criteria in `UID SEARCH`, `ESEARCH`, `UID SORT`, and `UID THREAD` (including inside `NOT`, `OR`, and parentheses) with tagged `BAD [UIDREQUIRED]`, while allowing `UID <sequence-set>` and saved search `$`.
- Rejects the 4th `QRESYNC` parameter (message sequence match data) on `SELECT` / `EXAMINE` with tagged `BAD [UIDREQUIRED]`.
- Emits `* <uid> UIDFETCH (...)` in place of `* <seq> FETCH (...)` for `UID FETCH`, `UID STORE`, `QRESYNC`, and `NOTIFY` updates.
- Emits `* VANISHED <uid-set>` in place of `* <seq> EXPUNGE` for `EXPUNGE`, `UID EXPUNGE`, `UID MOVE`, `UID REPLACE`, mailbox polling, and `NOTIFY` expunges.

## INPROGRESS (RFC 9585)

- Advertised as `INPROGRESS` in `CAPABILITY`.
- Emits `* OK [INPROGRESS ("<tag>" <progress> <goal>)] Processing` during long-running `FETCH`, `STORE`, `SEARCH`, `ESEARCH`, `SORT`, `THREAD`, `COPY`, `MOVE`, and `EXPUNGE` loops.
- Uses a 10-second notification cadence (within the RFC 9585 §4 10 to 15 second recommendation).
- Replaces empty tags or tags containing `]` with `NIL`.
- Never emits `INPROGRESS` when `progress >= goal` or inside a final tagged response.

## LIST-MYRIGHTS (RFC 8440)

- Advertised as `LIST-MYRIGHTS` in `CAPABILITY`.
- Supports `LIST ... RETURN (MYRIGHTS)` across personal folders, Online Archive folders, shared `Other Users` folders, and local or remote public folders.
- Emits `* MYRIGHTS <mailbox> <rights>` immediately after each matching `* LIST ...` line.
- Skips non-selectable namespace container roots and non-direct `RECURSIVEMATCH` ancestors.

## LITERAL- and LITERAL+ (RFC 7888)

- Defaults to `LITERAL-` (`imap_literal_plus = false`), restricting non-synchronizing literals (`{n+}` and `~{n+}`) to `4096` bytes.
- Never advertises `LITERAL-` and `LITERAL+` at the same time (RFC 7888 §5).
- Rejects non-synchronizing literals over `4096` bytes under `LITERAL-`:
  - Authenticated `APPEND` commands within the server literal limit receive tagged `BAD [TOOBIG]` and keep the connection open after draining the payload.
  - All other commands (and unauthenticated or over-limit literals) receive untagged `BYE [TOOBIG]` and close the connection.
- Operators can switch dynamically between `LITERAL-` and `LITERAL+` without restarting `cmd/imap`:
  - **Admin UI:** Limits page, `Enable IMAP LITERAL+` checkbox.
  - **CLI:** `hermex-admin set-size-limits --imap-literal-plus=on|off`
  - **MCP:** `set_size_limits` with `{"settings": {"imap_literal_plus": true}}`

## Live Flag Refresh on FETCH (RFC 9051 §5.2)

- `FETCH` and `UID FETCH` refresh in-memory flags from the mailbox store whenever the request reads `FLAGS`, `MODSEQ`, uses `CHANGEDSINCE`, or performs a non-peek body fetch (`BODY[...]`).
- External flag mutations (for example from Webmail follow-up flags, EWS, MAPI, or ActiveSync) appear immediately without requiring a prior `NOOP`.
- Non-peek `BODY[...]` fetches preserve external flags instead of overwriting them when setting `\Seen`.
- Sequence numbers stay stable during `FETCH`: untagged `EXPUNGE` and `EXISTS` updates remain deferred to `NOOP`, `CHECK`, or `IDLE` (RFC 9051 §7.5.1).
