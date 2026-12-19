---
id: meeting-polls
title: Meeting Polls (FindTime)
sidebar_label: Meeting Polls
description: Send scheduling poll links with multiple candidate time slots to internal and external participants, collect 3-state votes, manage tentative holds, and finalize into RFC 5546 iTIP invites.
keywords: [hermEX, meeting polls, FindTime, scheduling, iTIP, calendar holds, Webmail]
---

# Meeting Polls (FindTime)

Meeting Polls let organizers propose multiple candidate time slots to internal and external participants, collect availability votes (`Available`, `If needed`, `Unavailable`), optionally hold tentative blocks on the organizer calendar, and convert the winning slot into an RFC 5546 / RFC 6047 iTIP `METHOD:REQUEST` calendar invitation.

## Voting and Security

- Every invited participant receives a unique cryptographic `voter_token` link (`/poll/<token>?p=<voterToken>`).
- Optional open voting (`allow_open_voting`) lets anyone with the poll link submit their name and email, bounded by policy quotas and external domain restrictions (`allow_external_voters`).
- Tentative calendar holds (`BusyStatus=1`) are removed automatically when a poll is finalized, canceled, or deleted.
- When `auto_schedule` is enabled, the poll finalizes automatically as soon as every required participant votes `yes` on the same slot.

## Management Surfaces

- **Webmail**: `Meeting Polls` (`/meeting-polls`, also linked from the Calendar toolbar) with built-in `/api/v1/calendar/find-time` suggestions, plus the external voting view `/poll/:token`.
- **Admin Panel**: `Limits` and `Settings` pages include **Meeting polls (FindTime)** (`POST /admin/ui/limits/meeting-polls`).
- **Admin REST API**: `GET /admin/meeting-poll-settings`, `PUT /admin/meeting-poll-settings`, and `GET /admin/meeting-polls` (system admin only).
- **CLI**: `hermex-admin meeting-poll-settings`, `hermex-admin list-meeting-polls`, and `meeting_poll_settings` inside `show-system-settings`.
- **MCP**: `show_meeting_poll_settings`, `set_meeting_poll_settings`, `list_meeting_polls`, and `meeting_poll_settings` inside `show_system_settings`.
