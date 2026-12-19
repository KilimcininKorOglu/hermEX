---
id: meeting-polls
title: Toplantı Zamanı Anketleri (FindTime)
sidebar_label: Toplantı Anketleri
description: İç ve harici katılımcılara aday zaman dilimi oylama linki gönderin, 3 seviyeli oyları toplayın, geçici tentative takvim bloklarını yönetin ve kazanan zamanı tek tıkla RFC 5546 iTIP davetine dönüştürün.
keywords: [hermEX, toplantı anketi, FindTime, iTIP, takvim, oylama, Webmail]
---

# Toplantı Zamanı Anketleri (FindTime)

Toplantı Zamanı Anketleri, organizatörlerin iç ve harici katılımcılara birden fazla aday saat önermesine, 3 seviyeli oyları (`Uygun`, `Gerekirse`, `Uygun değil`) toplamasına, isteğe bağlı geçici `Tentative` takvim blokları açmasına ve kazanan zamanı RFC 5546 / RFC 6047 iTIP `METHOD:REQUEST` davetine dönüştürmesine olanak tanır.

## Oylama ve Güvenlik

- Her davetli katılımcıya özel kriptografik `voter_token` linki (`/poll/<token>?p=<voterToken>`) üretilir.
- İsteğe bağlı açık oylama (`allow_open_voting`), linke sahip katılımcıların ad ve e-posta girerek oy vermesini sağlar ve `allow_external_voters` ile politika kotalarıyla sınırlandırılır.
- Geçici takvim blokları (`BusyStatus=1`), anket kesinleştiğinde, iptal edildiğinde veya silindiğinde otomatik temizlenir.
- `auto_schedule` etkinken tüm zorunlu katılımcılar aynı aday saate `yes` verdiğinde anket otomatik olarak kesinleşir.

## Yönetim Yüzeyleri

- **Webmail**: `Toplantı Anketleri` (`/meeting-polls`, Takvim araç çubuğundan da erişilir) içinde `/api/v1/calendar/find-time` önerileri ve harici `/poll/:token` oylama sayfası.
- **Admin Panel**: `Limitler` ve `Ayarlar` sayfalarında **Toplantı zamanı anketleri (FindTime)** kartı (`POST /admin/ui/limits/meeting-polls`).
- **Admin REST API**: `GET /admin/meeting-poll-settings`, `PUT /admin/meeting-poll-settings` ve `GET /admin/meeting-polls` (yalnızca sistem yöneticisi).
- **CLI**: `hermex-admin meeting-poll-settings`, `hermex-admin list-meeting-polls` ve `show-system-settings` içinde `meeting_poll_settings`.
- **MCP**: `show_meeting_poll_settings`, `set_meeting_poll_settings`, `list_meeting_polls` ve `show_system_settings` içinde `meeting_poll_settings`.
