# Personal Contact Groups (`IPM.DistList`) Multi-Protocol Sync

hermEX synchronizes personal contact groups (`IPM.DistList`) losslessly across Webmail, CardDAV (`KIND:group`), EWS (`[MS-OXWSDLIST]`), and MAPI (`[MS-OXOCNTC]`), while preserving protocol fidelity on Exchange ActiveSync (`[MS-ASCNTC]`).

## Canonical Data Model (`[MS-OXOCNTC]`)

All protocols read and write the standard `[MS-OXOCNTC]` Section 2.2.2 MAPI properties in the Contacts folder:

- `PidTagDisplayName`, `PidTagSubject`, `PidTagNormalizedSubject`, `PidLidDistributionListName` (`PSETID_Address/0x8053`), `PidLidFileUnder` (`0x8005`), `PidLidFileUnderId` (`0x8006` = `0xFFFFFFFF`).
- `PidLidDistributionListMembers` (`0x8055`) and `PidLidDistributionListOneOffMembers` (`0x8054`) storing synchronized Unicode One-Off EntryIDs (`[MS-OXCDATA]` Section 2.2.5.1, flag bytes `0x01 0x80`) or opaque `WrappedEntryId` entries linking to contacts, GAL entries, or nested lists.
- `PidLidDistributionListChecksum` (`0x804C`) computed with IEEE 802.3 CRC-32 polynomial `0xEDB88320` and initial seed `0x00000000` (`[MS-OXOCNTC]` Section 3.1.5.11).
- `PidLidDistributionListStream` (`0x8064`) used automatically when inline member arrays reach or exceed 15,000 bytes, and cleared when shrunk back below the threshold.
- `PidTagBody` holds human-readable group notes only (never overwritten with JSON). Legacy JSON `{"members":[...]}` bodies created by older releases remain readable via a read-only fallback and are hidden from exported vCard `NOTE:` fields.

## Protocol Behavior

- **Webmail API**: `GET /api/v1/contacts`, `POST /api/v1/contacts`, `PUT /api/v1/contacts/{id}`, and `GET /api/v1/contacts/{id}/expand` read/write canonical `[MS-OXOCNTC]` properties, return `members` alongside `member_entries` (`name`, `email`), preserve existing `WrappedEntryId` bytes and Outlook `PidTagBody` notes on partial updates, and export RFC 6350 `KIND:group` vCards.
- **CardDAV**: `PUT`, `GET`, and `REPORT` round-trip RFC 6350 `KIND:group` (vCard 4.0) and `X-ADDRESSBOOKSERVER-KIND:group` (vCard 3.0) with `MEMBER`/`CN`, `NOTE`, `CATEGORIES`, and `UID`, preserving opaque `WrappedEntryId` bytes on matching member emails.
- **EWS (`[MS-OXWSDLIST]`)**: Supports `CreateItem`, `GetItem`, `FindItem`, `SyncFolderItems`, and `UpdateItem` (`SetItemField`, `AppendToItemField`, `DeleteItemField`) for `<t:DistributionList>`, including `DisplayName`, `Members`, `Body`, `Categories`, extended properties, and `KIND:group` `MimeContent`.
- **MAPI / RPC / `.msg` / `.pst`**: Reads and writes the native `[MS-OXOCNTC]` properties directly from the mailbox store.
- **Exchange ActiveSync (`[MS-ASCNTC]`)**: Because `[MS-ASCNTC]` defines no distribution list or contact group schema, `IPM.DistList` items are omitted from EAS `Contacts` `Sync`, `GetItemEstimate`, and `ItemOperations` `Fetch`. They remain stored untouched in the Contacts folder for all other protocols.
- **Bulk Export/Import (Admin UI, CLI, MCP)**: `export-contacts` and `import-contacts` use the canonical `[MS-OXOCNTC]` and RFC 6350 `KIND:group` representation automatically.
