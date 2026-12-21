---
id: mapi-outlook-sync
title: MAPI / Outlook SearchFolder, QuickSteps, and Category Sync
sidebar_label: MAPI / Outlook Sync
description: Bidirectional synchronization of persistent Search Folders, Quick Steps, and Master Category Lists across Outlook (MAPI/HTTP, RPC/HTTP), EWS, and Webmail.
keywords: [MAPI, Outlook, SearchFolder, SFInfo, QuickSteps, CategoryList, MS-OXOSRCH, MS-OXOCFG, MS-OXOSFLD]
---

# MAPI / Outlook SearchFolder, QuickSteps, and Category Sync

hermEX synchronizes persistent search folders, Quick Steps, and master color categories bidirectionally across desktop Outlook clients (MAPI/HTTP and RPC/HTTP), Exchange Web Services (EWS), and Webmail using standard Exchange mailbox storage structures.

## Persistent Search Folders (`[MS-OXOSRCH]`)

- Search folder definitions are persisted as Folder Associated Information (FAI) messages of class `IPM.Microsoft.WunderBar.SFInfo` inside the mailbox's `Common Views` folder.
- Active search folder containers under `Finder` carry `PidTagExtendedFolderFlags` (`0x36DA0102`) with matching `SearchFolderID` (16-byte GUID) and `SearchFolderTag` (4-byte revision counter).
- Binary `PidTagSearchFolderDefinition` (`0x68450102`) encodes the version (`0x04100000`), storage type flags, `FolderList2` (`EntryList`), and 32-bit `SearchRestriction`.
- Creating, renaming, updating, or deleting a search folder in Webmail or EWS updates both the `Finder` container and its `Common Views` `SFInfo` definition automatically.
- Inactive `SFInfo` definitions uploaded by Outlook are automatically materialized into active `Finder` containers when listed through EWS or Webmail.

## Quick Steps (`IPM.Microsoft.CustomAction`)

- Quick Steps are stored inside the hidden `Quick Step Settings` folder (`IPF.Configuration`, `PidTagAttrHidden = true`) discovered through `PidTagAdditionalRenEntryIdsEx` (`0x36D90102`) under persist ID `0x8007` (`RSF_PID_COMBINED_ACTIONS`).
- Each Quick Step is an associated FAI message with class `IPM.Microsoft.CustomAction` and a UTF-8 `<CombinedAction>` XML document in `PidTagRoamingXmlStream` (`0x7C080102`).
- Unrecognized XML attributes, child elements, and MAPI properties written by Outlook are preserved verbatim across edits.
- Webmail exposes `/api/v1/quick-steps` (`GET`, `POST`, `PUT /{id}`, `DELETE /{id}`, `POST /{id}/run`) for managing and executing multi-step action chains (`move`, `copy`, `mark_read`, `mark_unread`, `flag`, `clear_flag`, `categorize`, `archive`, `delete`, `reply`, `forward`).
- `reply` and `forward` actions create a prefilled server-side draft in `Drafts` and open the composer directly.

## Master Category List (`[MS-OXOCFG]` 2.2.5.2.2)

- Categories are persisted in the `Calendar` folder as an associated FAI message of class `IPM.Configuration.CategoryList` with `xmlns="CategoryList.xsd"` in `PidTagRoamingXmlStream`.
- The Webmail editor supports Outlook's fixed 25-color palette (`0..24`), "No color" (`-1`), and keyboard shortcuts (`Ctrl+F2` through `Ctrl+F12`, values `1..11`).
- Names are validated against `[MS-OXOCFG]` rules (non-empty, max 255 characters, no commas). Missing GUIDs, timestamps, and session counters are generated automatically while existing Outlook bookkeeping is preserved.

## MAPI ROP Enhancements

- `RopGetContentsTable` supports `TableFlags` `0x02` (`MAPI_ASSOCIATED`) and tracks row-level notifications for associated tables.
- `RopSetProperties`, `RopDeleteProperties`, and `RopOpenStream` support folder (`FrightsOwner`) and private mailbox owner store objects while denying access (`ecAccessDenied`) to protected internal server properties (`0x666A`, `0x666E`, `0x6672`, `0x6772..0x677F`).
- `RopEmptyFolder` and `RopHardDeleteMessagesAndSubfolders` honor `WantDeleteAssociated`.
- `RopSetSearchCriteria` emits `fnevSearchComplete` (`0x0080`) notifications to matching subscriptions when `RESTART_SEARCH` is set.

## Admin Panel, CLI, and MCP Management

Administrators can inspect and manage a user's persistent search folders, Quick Steps, and master category list across local and multi-pod mailboxes (via internal podbridge RPC):

- **RBAC**: `SystemAdmin` and the target user's `DomainAdmin` have full read/write access. `SystemAdminRO`, the target domain's `DomainAdminRO`, and `Helpdesk` (`ResetPasswd`) have read-only access.
- **Admin REST API**:
  - `GET/POST /admin/users/{email}/search-folders`, `PUT/DELETE /admin/users/{email}/search-folders/{id}`
  - `GET/POST /admin/users/{email}/quick-steps`, `PUT/DELETE /admin/users/{email}/quick-steps/{id}`
  - `GET/PUT /admin/users/{email}/categories`
- **Admin Web UI**: Integrated in the user detail mail tab (`/admin/ui/users/{email}/outlook-sync`) with CSRF protection and role-gated write forms.
- **CLI (`hermex-admin`)**: `list-user-search-folders`, `create-user-search-folder`, `update-user-search-folder`, `delete-user-search-folder`, `list-user-quick-steps`, `create-user-quick-step`, `update-user-quick-step`, `delete-user-quick-step`, `list-user-categories`, `set-user-categories`.
- **MCP tools**: `list_user_search_folders`, `create_user_search_folder`, `update_user_search_folder`, `delete_user_search_folder`, `list_user_quick_steps`, `create_user_quick_step`, `update_user_quick_step`, `delete_user_quick_step`, `list_user_categories`, `set_user_categories`.
