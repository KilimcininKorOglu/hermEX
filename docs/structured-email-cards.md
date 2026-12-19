---
id: structured-email-cards
title: Structured Email Cards (schema.org)
sidebar_label: Structured Email Cards
description: Extract flight, hotel, parcel, event, and invoice summary cards from schema.org JSON-LD and Microdata markup in Webmail with authentication warnings and policy controls.
keywords: [hermEX, schema.org, JSON-LD, Microdata, Webmail, summary cards, flight, parcel, invoice]
---

# Structured Email Cards (`schema.org`)

hermEX dynamically extracts `schema.org` JSON-LD (`<script type="application/ld+json">`) and HTML Microdata (`itemscope` / `itemtype`) markup when a user opens an HTML message in Webmail. Extracted summaries render as interactive cards directly above the message body, including messages decrypted server-side via S/MIME or OpenPGP.

## Supported Card Types

- **Flight (`FlightReservation`)**: Airline, flight number, PNR copy button, departure/arrival airports and times, gate, terminal, seat, and one-click Add to Calendar.
- **Hotel Stay (`LodgingReservation`)**: Hotel name, confirmation code copy button, check-in/check-out dates, address, phone, and one-click Add to Calendar.
- **Package Delivery (`ParcelDelivery`)**: Carrier, tracking number copy button, status, estimated arrival, origin/destination, and safe tracking link.
- **Event Ticket (`EventReservation`)**: Event name, ticket code copy button, start/end times, location, seat, and one-click Add to Calendar.
- **Invoice / Order (`Invoice`, `Order`)**: Provider, amount and currency, due date, invoice/order number copy button, and safe view/pay link.

## Security Model

- Cards are always suppressed in the Spam folder and on messages flagged with a BEC warning.
- Only credential-free `https://` action URLs are accepted; `http://`, `javascript:`, `data:`, and `file:` schemes are rejected. No server-side automatic HTTP POST actions are executed.
- On external mail that has not passed SPF, DKIM, or DMARC verification, cards display an unverified-sender warning badge, show the target domain on every action button, and require confirmation before opening external links.
- System administrators can enable strict mode (`require_auth_pass=true`) to suppress cards completely on unverified external messages.
- Extraction bounds (`max_cards_per_message`, `max_html_bytes`), JSON-LD block count, nesting depth, and control-character scrubbing protect the server against hostile payloads.

## Management Surfaces

- **Admin Panel**: `Limits` and `Settings` pages include the **Structured email cards (schema.org)** form (`POST /admin/ui/limits/structured-cards`).
- **Admin REST API**: `GET /admin/structured-card-settings` and `PUT /admin/structured-card-settings` (system admin only).
- **CLI**: `hermex-admin structured-card-settings` (and `structured_card_settings` inside `show-system-settings`).
- **MCP**: `show_structured_card_settings`, `set_structured_card_settings`, and `structured_card_settings` inside `show_system_settings`.
- **Webmail User Preference**: Users can toggle **Show structured summary cards** under `Settings > Privacy` (`PrWebmailSettings`, key `showStructuredCards`).
