---
id: voting-buttons
title: Exchange Voting Buttons (PidLidVerbStream)
sidebar_label: Voting Buttons
description: Send Outlook-compatible voting buttons via Webmail, MAPI, and EWS with TNEF interoperability, fallback MIME headers, and automatic Sent Items response aggregation.
keywords: [voting buttons, PidLidVerbStream, PidLidVerbResponse, TNEF, winmail.dat, Outlook, MS-OXOMSG]
---

# Exchange Voting Buttons (`PidLidVerbStream`)

hermEX implements `[MS-OXOMSG]` voting buttons (`PidLidVerbStream` `0x8520`, `PidLidVerbResponse` `0x8524`, `PidLidAutoProcessState` `0x851A`, and `PidLidUseTnef` `0x8582` under `PSETID_Common`). Users can send preset or custom voting options from Webmail, Outlook (MAPI/HTTP or RPC/HTTP), or EWS, and track responses automatically.

## Wire Format and Interoperability

- **Binary `PidLidVerbStream` (`0x8520`)**: Encodes `Version = 0x0102`, `Count`, `VoteOption` entries (`VerbType = 0x00000004`, `SendBehavior` `1` auto-send or `2` prompt before sending, 1-based `ID`), followed by `Version2 = 0x0104` and UTF-16LE `VoteOptionExtras` for full Unicode support. Unknown `VerbType` entries are ignored when decoding.
- **Internal vs. external delivery**: Hosted recipients receive `application/ms-tnef` (`winmail.dat`) carrying `PidLidVerbStream` / `PidLidVerbResponse`. External recipients receive plain MIME with `X-Hermex-Voting-Options`, `X-Hermex-Voting-Behavior`, and `X-Hermex-Voting-Response` fallback headers unless `allow_external_tnef` is enabled.
- **Response crafting**: Voting replies follow `[MS-OXOMSG]` `3.2.4.6.3`: `Subject` prefixed with `<Option>: `, `In-Reply-To` / `References` linked to the original message, and `PidLidVerbResponse` set to the chosen label.

## Automatic Aggregation

On inbound delivery (`runInboxDecorations`), the MTA inspects `PidLidVerbResponse` (or `X-Hermex-Voting-Response`) and correlates replies against the organizer's original message (`In-Reply-To`, `References`, or `ConversationId`):

1. Validates the selected label against the original `PidLidVerbStream` options. Unrecognized values are ignored.
2. Upserts the voter's latest response in MariaDB (`voting_responses`). Subsequent votes from the same recipient overwrite the previous choice.
3. Updates the organizer's Sent Items recipient row with `PidTagRecipientTrackStatus` (`0x5FFF0003`, option ID `1..N`) and `PidTagRecipientTrackStatusTime` (`0x5FFB0040`).

If an Outlook-sent voting message has no database row yet, delivery imports it automatically from the organizer's Sent Items copy.

## Webmail Usage

- **Compose**: Open **Mail options** in Compose to pick a preset (`Approve / Reject`, `Yes / No`, `Yes / No / Maybe`) or enter semicolon-separated custom options, and choose whether recipients prompt for an optional note or send immediately.
- **Receive**: Recipients see an action bar above the message body with the voting buttons and a badge displaying their recorded vote.
- **Track**: In Sent Items, organizers see a live summary card with response counts, percentages, per-recipient notes, timestamps, and pending recipients.

## Admin API, CLI, and MCP Parity

| Surface        | Endpoint / Command / Tool                                                                              |
|----------------|--------------------------------------------------------------------------------------------------------|
| Admin UI       | Limits and Settings (`voting-buttons-panel`, `POST /admin/ui/limits/voting-buttons`)                   |
| Admin REST API | `GET/PUT /admin/voting-button-settings`, `GET /admin/voting-messages`                                  |
| CLI            | `hermex-admin voting-button-settings [flags]`, `hermex-admin list-voting-messages [organizer] [limit]` |
| MCP            | `show_voting_button_settings`, `set_voting_button_settings`, `list_voting_messages`                    |
| Webmail API    | `GET /api/v1/voting/policy`, `POST /api/v1/mail/vote`, `GET /api/v1/mail/voting-summary?id=...`        |
