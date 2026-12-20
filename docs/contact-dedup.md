# Contact Deduplication & Enrichment

hermEX provides lossless duplicate contact detection, local profile enrichment, one-click merging, and undo recovery across CardDAV, Exchange ActiveSync (EAS), MAPI/ROP, EWS, JMAP, and Webmail.

## Capabilities

- **Duplicate detection:** Matches contacts using normalized email addresses (slots 1 to 3 and RFC 5233 `+tag` canonical forms), `VCardUID`, normalized phone numbers (full digits and trailing 10-digit suffix), and Turkish/diacritic-folded Jaro-Winkler and token-sorted name similarity. Personal distribution lists (`IPM.DistList`) are always excluded.
- **Cross-folder scanning:** Scans the default `Contacts` folder by default, or all user-created `IPF.Contact` subfolders when `cross_folder` is enabled and permitted by operator policy.
- **Local enrichment only:** Suggests missing contact fields strictly from org-scoped visible GAL entries (respecting `HideFromGAL`) and recent `Inbox` / `Sent Items` headers and plain-text signatures. Existing populated fields are never overwritten, and no external API calls are made.
- **Lossless merge:** Applies optional field overrides, fills empty scalar MAPI properties, deduplicates emails into slots 1 to 3 (overflow preserved in `NOTE`), preserves conflicting phone numbers in `NOTE`, unions categories and notes, copies missing client-specific properties, transfers contact photos when missing, and soft-deletes secondary contacts.
- **One-click undo:** Persists merge snapshots in MariaDB (`contact_merge_history`). Undoing restores the primary contact properties and photo and recovers secondary contacts directly via `RecoverObject` without adding IMAP index rows or EML cache files.

## Webmail

Open **Contacts** and click **Deduplicate & Enrich**. The wizard provides three tabs:

1. **Duplicates:** Review clusters, choose the primary record, resolve conflicting fields, merge one cluster, or batch-merge high-confidence clusters (`>= 0.90`).
2. **Enrichment:** Review proposed missing fields from GAL and recent emails, select the fields to apply, and save.
3. **Merge History:** View recent merges and undo any active record within the retention window.

Shared and Team Workspace contact books (`?owner=`) respect existing folder permissions.

## Admin Panel, REST, CLI, and MCP

- **Operator Policy:** Configure `enabled`, `allow_gal_enrichment`, `allow_mail_enrichment`, `allow_cross_folder`, `name_similarity_threshold` (`0.60-1.00`), `max_mail_scan_messages` (`10-1000`), and `undo_retention_days` (`1-365`) in **Limits / Settings** (`POST /admin/ui/limits/contact-dedup`, `GET/PUT /admin/contact-dedup-settings`).
- **Admin UI:** `/admin/ui/contact-dedup` (multi-pod aware via internal pod bridge).
- **CLI (`hermex-admin`):** `contact-dedup-settings`, `scan-contact-duplicates`, `merge-contact-duplicates`, `contact-merge-history`, `undo-contact-merge`, and `enrich-contacts`.
- **MCP Tools:** `show_contact_dedup_settings`, `set_contact_dedup_settings`, `scan_contact_duplicates`, `merge_contact_duplicates`, `batch_merge_contact_duplicates`, `list_contact_merge_history`, `undo_contact_merge`, `scan_contact_enrichment`, and `apply_contact_enrichment`.
