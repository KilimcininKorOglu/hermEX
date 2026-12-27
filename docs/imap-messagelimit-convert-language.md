---
title: IMAP MESSAGELIMIT, CONVERT, and LANGUAGE / I18NLEVEL=2
---

# IMAP MESSAGELIMIT, CONVERT, and LANGUAGE / I18NLEVEL=2

hermEX implements three additional IMAP extensions in `internal/imap` across both STARTTLS (`143`) and implicit TLS (`993`) listeners.

> Note on RFC numbering: **RFC 9738** (March 2025, Experimental) defines IMAP `MESSAGELIMIT`. **RFC 9755** (March 2025) defines IMAP Support for UTF-8 (`UTF8=ACCEPT`), which hermEX also supports.

## MESSAGELIMIT (RFC 9738)

- Defaults to `0` (disabled) in `size_limits.imap_message_limit` so existing clients with large mailboxes are unaffected until an operator enables it.
- When set to a positive integer `N`, `CAPABILITY` advertises `MESSAGELIMIT=N`. Changes take effect dynamically without restarting `cmd/imap`.
- Atomic commands:
  - `COPY` / `UID COPY` exceeding `N` messages fail with `NO [MESSAGELIMIT N <lastUID>]` and copy zero messages.
  - `APPEND` (including `MULTIAPPEND`) with more than `N` message groups fails with `NO [MESSAGELIMIT N]` and stores zero messages.
- Partial descending commands (RFC 9738 section 3.1):
  - `FETCH` / `UID FETCH` (without `PARTIAL`), `SEARCH` / `UID SEARCH`, `STORE` / `UID STORE`, `MOVE` / `UID MOVE`, and `UID EXPUNGE` process at most the `N` highest-UID messages in descending UID order and return `OK [MESSAGELIMIT N <lastUID>]`.
  - `FETCH` / `UID FETCH` with a `PARTIAL` range larger than `N` fails with `NO [MESSAGELIMIT N]`.
  - `SEARCH RETURN (SAVE)` truncates saved `SEARCHRES` (`$`) results to the processed subset (RFC 9738 section 3.4).
  - `SORT` / `THREAD` fail with `NO [MESSAGELIMIT N]` when the mailbox holds more than `N` messages (RFC 9738 section 3.3).
- `EXPUNGE`, `CLOSE`, and `STATUS UNSEEN` are never limited (RFC 9738 section 3.1).
- Adds `UIDAFTER <uid>` and `UIDBEFORE <uid>` `SEARCH` keys (RFC 9738 section 3.2), valid under both regular sessions and `UIDONLY`.
- Operator controls:
  - **Admin UI:** Limits page, `IMAP message limit per command (0 = off)`.
  - **CLI:** `hermex-admin set-size-limits --imap-message-limit=<N>`
  - **MCP:** `set_size_limits` with `{"settings": {"imap_message_limit": N}}`

## CONVERT (RFC 5259)

- Advertised as `CONVERT` alongside `BINARY` in `CAPABILITY`.
- Never modifies stored messages and never sets the `\Seen` flag.
- `CONVERSIONS <src-mime> <dst-mime>` supports exact and wildcard (`*`, `type/*`) discovery and returns untagged `CONVERSION` lines with supported parameters (`"charset"` and `"unknown-character-replacement"`).
- `CONVERT` and `UID CONVERT` support:
  - `BINARY[part]<partial>`, `BINARY.SIZE[part]`, `BODYPARTSTRUCTURE[part]`, and `AVAILABLECONVERSIONS[part]`.
  - `BODY[HEADER]`, `BODY[part.HEADER]`, and `BODY[part.MIME]` (requires `NIL` target and `CHARSET` parameter; decodes and re-encodes RFC 2047 encoded-words while leaving unrecognized words intact).
  - Default target `NIL` (converts `text/html` to `text/plain`; keeps other text subtypes as-is).
- Supported pure-Go conversions:
  - `text/plain` -> `text/plain` (including ISO-8859-1 through ISO-8859-8, ISO-8859-15, Windows-1254, US-ASCII, UTF-8, and other IANA charsets).
  - `text/html` -> `text/plain` (strips `<script>`/`<style>`, preserves line and table breaks, decodes entities) and `text/html` -> `text/html`.
  - Charset transcoding for `text/csv`, `text/css`, `text/enriched`, and `text/xml`.
- Strict error semantics:
  - Unrepresentable target characters without `unknown-character-replacement`, or a replacement longer than 4 bytes, emit `(ERROR ... BADPARAMETERS ...)`.
  - Missing `CHARSET` on header conversions emits `(ERROR ... MISSINGPARAMETERS ...)`.
  - `UID CONVERT` emits `UID` first and `BODYPARTSTRUCTURE` before `BINARY`.
  - When `MESSAGELIMIT=N` is active, requesting more than `N` messages fails with `NO [MAXCONVERTMESSAGES N]`.

## LANGUAGE and I18NLEVEL=2 (RFC 5255)

- Advertised as `LANGUAGE` and `I18NLEVEL=2` in `CAPABILITY`.
- `LANGUAGE` is valid in all connection states (including pre-authentication):
  - Without arguments: emits `* LANGUAGE (EN TR i-default)`.
  - With RFC 4647 language ranges (or `"default"`): switches the session language, emits `* LANGUAGE (<tag>)`, and in authenticated/selected states emits `* NAMESPACE` with RFC 5255 section 3.4 `TRANSLATION` entries (Modified UTF-7 in rev1, UTF-8 when `UTF8=ACCEPT` or `IMAP4rev2` is enabled).
  - Translates human-readable status text while preserving `[RESP-CODE]` tokens verbatim.
- `COMPARATOR` (`I18NLEVEL=2`, RFC 4790) is valid in authenticated and selected states:
  - Supports `i;unicode-casemap` (default, RFC 5051), `i;ascii-casemap`, and `i;octet`.
  - Supports `"default"` and wildcard patterns (for example `"i;*"`).
  - Returns `NO [BADCOMPARATOR]` when no comparator matches.
  - Applied across `SEARCH`, `ESEARCH`, `SORT`, and `THREAD` after RFC 2047 MIME header decoding (RFC 5255 section 4.6).
