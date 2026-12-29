---
id: message-recall
title: Message Recall (Webmail, EWS, and MAPI)
sidebar_label: Message Recall
sidebar_position: 42
description: Retract unread same-organization messages through Webmail, EWS, or Outlook MAPI/HTTP IPM.Outlook.Recall requests with unified litigation-hold and cross-pod support.
keywords: [hermEX message recall, IPM.Outlook.Recall, IPM.Recall.Report, EWS recall, MAPI recall]
---

# Message Recall (Webmail, EWS, and MAPI)

hermEX runs message recall through one shared server-side engine across Webmail, Exchange Web Services (EWS), and MAPI/HTTP (`RopSubmitMessage` and `RopTransportSend`). Local and cross-pod recalls share the same authorization, organization scoping, and litigation-hold checks.

## How Recall Works

| Surface     | Entry Point                                                                                        | Target Message-ID Source                                                                                            | Result                                                             |
|-------------|----------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------|
| Webmail API | `POST /api/v1/mail/recall?id=<folder:uid>`                                                         | Stored `PrInternetMessageID` of the sent message                                                                    | JSON `{recalled, total, results}`                                  |
| EWS         | `CreateItem` (`SendOnly` / `SendAndSaveCopy`) and `SendItem` with `ItemClass` `IPM.Outlook.Recall` | `PidTagOriginalMessageId` (`0x1046`), `PidTagInReplyToId` (`0x1042`), or MIME `Original-Message-ID` / `In-Reply-To` | Intercepted server-side; `IPM.Recall.Report` filed in sender Inbox |
| MAPI/HTTP   | `RopSubmitMessage` and `RopTransportSend` with `PrMessageClass` `IPM.Outlook.Recall`               | `PrOriginalMessageID` (`0x1046`) or `PrInReplyToID` (`0x1042`)                                                      | Intercepted server-side; `IPM.Recall.Report` filed in sender Inbox |

Report message classes such as `IPM.Outlook.Recall.Report` are never intercepted as recall requests and continue through normal mail delivery.

## Authorization and Store Semantics

- **Sender verification:** Only the original author (or an authorized `Send As` / `Send on Behalf` delegate) may recall a message. Spoofed `From` or `PrSentRepresentingSmtpAddress` values are refused (`403` in Webmail, `ErrorSendAsDenied` in EWS, `ecAccessDenied` in MAPI).
- **Missing target ID:** EWS refuses an `IPM.Outlook.Recall` request without a target `Message-ID` using `ErrorInvalidPropertySet`. MAPI refuses it using `ecInvalidParam`. Refused requests leave drafts and recipient mailboxes unchanged.
- **Organization boundary:** Recalls apply only inside the same organization. Cross-organization and external recipients return `unavailable`.
- **Recipient Inbox matching:** Target copies must match both `PrInternetMessageID` and original sender address (case-insensitive trimmed equality).
- **Read state:** Unread copies are removed and reported as `recalled`. Already-read copies stay untouched and are reported as `read`.
- **Litigation and In-Place Holds:** When an active hold applies to the recipient mailbox or maildir, unread recalled copies are soft-deleted into Recoverable Items instead of hard-deleted. Hold lookup errors fail closed and return `unavailable` without deleting the copy.
- **Control command handling:** EWS and MAPI `IPM.Outlook.Recall` requests are never delivered to recipients and file no copy in `Sent Items`. Saved recall drafts are deleted after execution.
- **Cross-pod execution:** When a recipient mailbox lives on another pod, recall executes over the signed internal `podbridge` endpoint (`POST /_internal/cluster/pod/recall`).

## Outcome Report (`IPM.Recall.Report`)

After EWS or MAPI processes an `IPM.Outlook.Recall` request, hermEX renders an unread report via `oxcmail.Export` and files it in the submitting mailbox's Inbox with:

- `PrMessageClass`: `IPM.Recall.Report`
- `PrOriginalMessageID`: target internet `Message-ID`
- `Subject`: `Message Recall Report: <original subject>`
- Body: summary count (`recalled` of total recipients) and one status line per recipient (`recalled`, `read`, or `unavailable`)
