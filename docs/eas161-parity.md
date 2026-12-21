---
id: eas161-parity
title: ActiveSync (EAS) 16.1 Parity
sidebar_label: EAS 16.1 Parity
description: ActiveSync 16.1 calendar attachments, SmartForward calendar forwarding, Tasks/Notes recurrence parity, and ResolveRecipients certificate/photo resolution.
keywords: [ActiveSync, EAS 16.1, calendar attachments, SmartForward, Tasks recurrence, Notes, ResolveRecipients, S/MIME]
---

# ActiveSync (EAS) 16.1 Parity

hermEX supports the Exchange ActiveSync 16.0 and 16.1 extensions for calendar attachments, calendar forwarding, full Tasks and Notes recurrence fields, and recipient S/MIME certificate and portrait resolution.

## Calendar Attachments (`Sync`, `GetAttachment`, `ItemOperations`)

Clients negotiating `MS-ASProtocolVersion: 16.0` or `16.1` can manage attachments on calendar items through the existing mailbox managed-attachment store:

- `Sync` `Add` and `Change` accept `airsyncbase:Attachments` containing `Add` (`ClientId`, `DisplayName`, `Content`, optional `ContentType`) and `Delete` (`FileReference`).
- Responses map each uploaded `ClientId` to its server `FileReference` (`cal:<collectionId>:<objectId>:<managedId>`).
- `GetAttachment` and `ItemOperations` `Fetch` resolve `cal:` references scoped to the authenticated mailbox and owning calendar folder.
- `ItemOperations` `Fetch` also retrieves object-store items (`Calendar`, `Contacts`, `Tasks`, `Notes`) with `Options/Schema` filtering and `airsyncbase:BodyPreference` support.
- Attachment uploads enforce `AttachmentsEnabled` and `MaxAttachmentSize` from the active device `SyncPolicy`, require protocol `16.0+`, validate base64 payloads, verify ownership on `Delete`, and roll back partial writes on error (Sync Status `6` or `8`).

## Calendar Forward (`SmartForward`)

`SmartForward` supports EAS 16.0/16.1 structured calendar forwarding without client-composed MIME:

- Clients send `Source` (`FolderId`, `ItemId`, or `LongId`, plus optional `InstanceId`), `Forwardees/Forwardee` (`Name`, `Email`), and optional `airsyncbase:Body`.
- Validation enforces protocol `16.0+` (Status `103`), mutual exclusion against `Mime`/`SaveInSentItems`/`ReplaceMime`/`rm:TemplateID` (Status `178`), non-empty valid `Forwardees` (Status `179`), valid `InstanceId` datetime (Status `104`), recurring source when `InstanceId` is set (Status `146`), source existence (Status `150`), and calendar item class (Status `121`).
- hermEX exports an RFC 5546 iTIP `text/calendar; charset=utf-8; method=REQUEST` MIME alternative via `oxcmail.Options`, copies managed calendar attachments, delivers via the outbound mail pipeline, stamps `PidTagLastVerbExecuted` (`NoteVerbForward`), saves a copy in `Sent Items`, and sends a best-effort Meeting Forward Notification to the organizer when forwarded by an attendee.

## Tasks & Notes Recurrence Parity

- **Tasks (`[MS-ASTASK]`)**: Recurrence types `0` (daily), `1` (weekly), `2` (monthly), `3` (monthly nth-weekday), `5` (yearly), and `6` (yearly nth-weekday) round-trip cleanly alongside `Start`, `Regenerate`, `DeadOccur` (`PidLidTaskDeadOccurrence`), `CalendarType`, `IsLeapMonth`, `FirstDayOfWeek` (emitted on weekly `Type=1`), `OrdinalDate`, `SubOrdinalDate`, and `PidLidTaskFRecurring`. Invalid `Type`, `WeekOfMonth` outside `1..5` or on non-nth types, and `CalendarType` outside `2,3,5,6` return Sync Status `6`.
- **Notes (`[MS-ASNOTE]`)**: Supports `IPM.StickyNote` and `IPM.StickyNote.*` subclasses, HTML and plain `airsyncbase:Body` preferences/truncation, compact `LastModifiedDate` (`YYYYMMDDThhmmssZ`), and clearing stored categories when an empty `<notes:Categories/>` element is sent.

## `ResolveRecipients` Certificates & GAL Photo Parity

- Supports `[MS-ASWBXML]` code page `0x0A` tokens `Certificates`, `Certificate`, `MiniCertificate`, `CertificateRetrieval` (`1` none, `2` full DER, `3` mini-certificate), `MaxCertificates` (`0..9999`), and `CertificateCount`.
- Certificates are resolved from the recipient's mailbox `SmimeIdentity`, falling back to managed directory `SMIMEUserCert` records (`active` status), and across pods via `podbridge.GetSmimeCert` (including `Homeserver` fallback for both photos and certificates).
- Expired or unparseable certificates return Status `7`; reaching `MaxCertificates` returns Status `8` with `CertificateCount`. Certificates are returned only for unambiguous (`total == 1`) matches.
