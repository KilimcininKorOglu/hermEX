---
title: Mail-Enabled Public Folders
---

# Mail-Enabled Public Folders

Selected public folders can accept direct SMTP delivery via a primary email address and optional aliases, support explicit `Send As` grants for authorized users, and participate as distribution list members.

## Behavior

- **Direct delivery:** Mail sent to the folder's primary SMTP address, any configured alias, or an active domain alias is filed directly into the public folder (including across cluster pods via internal bridge append).
- **Sender authentication:** Defaults to `require_auth: true` so unauthenticated external SMTP delivery is rejected with `550 5.7.1`. Disable `require_auth` per folder to accept external mail.
- **Global collision protection:** Primary addresses and aliases share uniqueness checks with mailboxes, aliases, alternative names, masked emails, and spam traps.
- **Explicit Send As:** Only addresses listed in `send_as_users` (within the same organization) may send as the folder address across Webmail, SMTP MSA, EWS, and ActiveSync. Folder ACL roles (`Owner`, `Author`) do not grant `Send As` implicitly.
- **Sent copy behavior:** Replies sent as a public folder are always saved to the sender's own `Sent Items`. Enable `copy_sent_to_folder` to also store a read copy inside the public folder.
- **Distribution lists:** Add the folder's primary SMTP address as a member of any normal distribution list. Restricted (`require_auth: true`) folders skip unauthenticated list posts without bouncing the list.

## Admin API & CLI

- REST endpoints (SystemAdmin): `GET /admin/public-folders/{fid}/mail`, `PUT /admin/public-folders/{fid}/mail`, `DELETE /admin/public-folders/{fid}/mail`.
- CLI commands: `show-public-folder-mail`, `set-public-folder-mail`, `disable-public-folder-mail`.
- MCP tools: `show_public_folder_mail`, `set_public_folder_mail`, `disable_public_folder_mail`.
