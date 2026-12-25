# Canned Responses and Template Library

hermEX provides a unified template library shared across the Admin Panel, CLI, MCP server, and Webmail SPA. Templates live in MariaDB (`domain_canned_responses`, `canned_response_teams`, and `canned_response_attachments`) so changes apply dynamically across all cluster pods without restarting services or copying files.

## Sharing Scopes

- **Domain (`domain`)**: Managed by system or domain administrators. Visible to every active user in the domain as a read-only shared template.
- **Team (`team`)**: Shared with members of one or more linked `team_workspaces`. Administrators can assign any workspace in the same domain. Webmail users can create and edit team templates only for workspaces they belong to.
- **Personal (`personal`)**: Private to the owner email address. Existing Webmail personal templates stored in `PrWebmailSettings` migrate into MariaDB automatically on the first template listing request.

Cross-domain workspace IDs are rejected with `400 Bad Request`. Users cannot create or edit `domain` templates, modify another user's template, or attach files to workspaces they do not own.

## Default Recipients

Templates support optional pre-filled recipient lists:

- `default_to`
- `default_cc`
- `default_bcc`

Each field accepts up to 20 unique email addresses (validated with `net/mail.ParseAddress`, control characters and line breaks rejected). When a template is inserted in Webmail Compose, defaults merge into the current recipient fields without duplicates and reveal the `Cc` or `Bcc` rows when populated.

## Dynamic Placeholders

Both single-brace (`{key}`) and double-brace (`{{key}}`) tokens are substituted for known keys only; unknown tokens remain untouched so JSON snippets and CSS blocks stay intact.

| Key             | Description                                                                      |
|-----------------|----------------------------------------------------------------------------------|
| `first_name`    | Recipient first name (contact `firstName`, fallback first word of `sender_name`) |
| `last_name`     | Recipient last name                                                              |
| `company`       | Recipient company name                                                           |
| `title`         | Recipient job title                                                              |
| `email`         | Primary recipient email address                                                  |
| `sender_name`   | Contact or display name of the recipient/sender                                  |
| `sender_email`  | Email address of the recipient/sender                                            |
| `my_name`       | Current user's display name                                                      |
| `my_email`      | Current user's email address                                                     |
| `my_first_name` | Current user's first name                                                        |
| `my_company`    | Current user's company (`PrCompanyName`)                                         |
| `subject`       | Current message subject                                                          |
| `date`          | Local date (`YYYY-MM-DD`)                                                        |
| `time`          | Local time (`HH:MM`)                                                             |

In HTML compose mode, substituted values are HTML-escaped to prevent injection.

## Reusable Attachments

Templates can store up to **5 attachments**, each up to **5 MiB**, with a **10 MiB** combined cap per template.

- Uploads run through `mta.ScanStored` (ClamAV, fail-open when unreachable). Infected payloads are rejected with `422 Unprocessable Entity`.
- Downloads stamp `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and sniffed safe content types (`application/pdf` or verified `image/*`, otherwise `application/octet-stream`).
- Inserting a template with attachments in Webmail Compose downloads each file through the authenticated session and attaches it to the draft.

## API, Admin UI, CLI, and MCP

- **Webmail API**:
  - `GET /api/v1/templates` returns `templates` (personal), `teamTemplates`, and `sharedTemplates` (domain).
  - `POST /api/v1/templates` creates or updates personal/team templates with `default_to`, `default_cc`, `default_bcc`, `scope`, and `workspace_ids`.
  - `DELETE /api/v1/templates?id=<n>` or `?name=<str>` deletes an owned template.
  - `POST /api/v1/templates/{id}/attachments`, `GET /api/v1/templates/{id}/attachments/{attID}`, `DELETE /api/v1/templates/{id}/attachments/{attID}`.
- **Admin REST**:
  - `GET/POST /admin/domains/{domainID}/canned-responses`, `PUT/DELETE /admin/domains/{domainID}/canned-responses/{id}`.
  - `POST/GET/DELETE /admin/domains/{domainID}/canned-responses/{id}/attachments[/{attID}]`.
- **Admin UI**: Domain detail page -> **Shared Canned Responses** panel (supports scope, team workspace checkboxes, default recipients, attachment upload/download/delete).
- **CLI**: `list-canned-responses`, `create-canned-response`, `update-canned-response`, `delete-canned-response` (`--scope=`, `--owner=`, `--to=`, `--cc=`, `--bcc=`, `--workspaces=`), plus `list-canned-attachments`, `add-canned-attachment`, `delete-canned-attachment`.
- **MCP**: `list_canned_responses`, `create_canned_response`, `update_canned_response`, `delete_canned_response`, `list_canned_response_attachments`, `add_canned_response_attachment`, `delete_canned_response_attachment`.
