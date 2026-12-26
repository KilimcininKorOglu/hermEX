---
title: Sieve Extensions (enotify, extlists, foreverypart/mime, mailboxid, fcc)
---

# Sieve Extensions

hermEX advertises and evaluates the following Sieve extensions consistently across ManageSieve, MTA delivery, IMAPSieve, JMAP, and the mail-flow simulator.

## Supported Capabilities

| Capability                                                  | Standard           | Highlights                                                                                                                                                                                                                                                    |
|-------------------------------------------------------------|--------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `enotify`                                                   | RFC 5435, RFC 5436 | `notify`, `valid_notify_method`, `notify_method_capability`, `:encodeurl` modifier on `set`. Supports `mailto:`, SSRF-guarded `https://` webhooks (disabled by default), and internal `push:` targets.                                                        |
| `extlists`                                                  | RFC 6134           | `:list` match type on `address`, `envelope`, `header`, and `string`, `redirect :list`, `valid_ext_list`, and ManageSieve `EXTLISTS "urn tag"`.                                                                                                                |
| `foreverypart`, `mime`, `replace`, `enclose`, `extracttext` | RFC 5703           | Depth-first MIME part iteration (`foreverypart` / `break`), `:mime` / `:anychild` / `:type` / `:subtype` / `:contenttype` / `:param` tests, part and whole-message `replace` (protecting `Original-Subject` / `Original-From`), `enclose`, and `extracttext`. |
| `mailboxid`                                                 | RFC 9042           | Rename-safe `fileinto :mailboxid` and `mailboxidexists`, backed by RFC 8474 `MAILBOXID` values. Mutually exclusive with `:specialuse`.                                                                                                                        |
| `fcc`                                                       | RFC 8580           | Optional `:fcc` (plus `:mailboxid`, `:specialuse`, `:create`, `:flags`) on `vacation` and `notify` to archive generated messages.                                                                                                                             |

## Notification Methods (`enotify`)

- `mailto:<addr>` (mandatory RFC 5436 method): generates an `Auto-Submitted: auto-generated` notification email with loop prevention headers (`X-Hermex-Forward`).
- `https://<host>/...`: disabled by default. Enable in Admin Panel under **Limits -> Sieve** (`ENotifyWebhookEnabled`), or via CLI `set-sieve-settings --enotify-webhook-enabled=on`. Private/loopback destinations remain blocked by `ssrfguard` unless `ENotifyWebhookAllowInternal` is explicitly enabled.
- `push:<target>`: emits an internal push notification event when configured.
- Per-message limit: controlled by `ENotifyMaxPerMessage` (default `5`, allowed `1..32`).

## External Lists (`extlists`)

ManageSieve advertises `EXTLISTS "urn tag"`.

| URI                                                        | Source                                                                                |
|------------------------------------------------------------|---------------------------------------------------------------------------------------|
| `:addrbook:default` / `:addrbook:personal`                 | User's personal Contacts folder                                                       |
| `:addrbook:company`                                        | Organization / domain GAL                                                             |
| `tag:hermex:mlist:<name>`                                  | Mailing list members (bare name resolves in user's domain)                            |
| `tag:hermex:list:allow` / `tag:hermex:list:block`          | Operator sender allow/block rules                                                     |
| `tag:hermex:extlist:<name>` or `urn:hermex:extlist:<name>` | Centrally managed `sieve_ext_lists` table (domain override with system-wide fallback) |

Manage central external lists via Admin Panel (**Limits -> External Sieve lists**), REST (`/admin/sieve-ext-lists`), CLI (`list-sieve-ext-lists`, `get-sieve-ext-list`, `set-sieve-ext-list`, `set-sieve-ext-list-members`, `delete-sieve-ext-list`), or MCP (`list_sieve_ext_lists`, `get_sieve_ext_list`, `set_sieve_ext_list`, `set_sieve_ext_list_members`, `delete_sieve_ext_list`).

## Example Script

```sieve
require ["enotify", "extlists", "foreverypart", "mime", "replace", "mailboxid", "fcc", "fileinto"];

if header :list "from" "tag:hermex:extlist:vip" {
    notify :fcc "Sent" :importance "1" :message "VIP message arrived" "mailto:alice@example.com";
    fileinto :mailboxid "F0123456789abcdef_2" "VIP";
    stop;
}

foreverypart {
    if header :mime :param "filename" :matches "Content-Disposition" "*.exe" {
        replace "Executable attachment stripped by policy.";
        break;
    }
}
```
