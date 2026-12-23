# Otomatik IP Engelleme ve Dinamik SMTP/Auth Tarpitting

hermEX; `IMAP`, `POP3`, `SMTP` (gelen ve submission), `EAS`, `EWS`, `JMAP`, `DAV`, `MAPI/HTTP`, `ManageSieve`, `Webmail`, `Admin` ve `Gateway` ön kapısı genelinde paylaşılan dahili bir fail2ban savunma katmanı içerir.

## Mimari

- **Paylaşılan MariaDB Durumu**: Politika ayarları, aktif engeller, izin listesi önekleri, ortak pencere sayaçları ve olay günlükleri `ip_defense_settings`, `ip_defense_bans`, `ip_defense_allowlist`, `ip_defense_counters` ve `ip_defense_events` tablolarında tutulur.
- **Kilit Gerektirmeyen Hot Path**: İstemci kabul eden her daemon, ayarları, izin listesini ve aktif engelleri 5 saniyelik atomik bir snapshot olarak önbellekler. Engelli HTTP istekleri `403 Forbidden` alır; engelli TCP bağlantıları protokole uygun yanıtla kapatılır (IMAP için `* BYE`, POP3 için `-ERR`, ManageSieve için `BYE`, SMTP için `421`).
- **Asenkron Kayıt**: Hata ve engelleme olayları sınırlı arka plan kuyruğuyla yazıldığı için normal trafiğe veritabanı gecikmesi eklenmez.
- **Sağlık ve Küme Güvenliği**: `/healthz`, `/metrics` ve imzalı pod-arası `/_internal/cluster/` yolları HTTP IP engellemesinden muaftır. Loopback adresleri (`127.0.0.0/8`, `::1/128`) varsayılan olarak muaftır ve manuel engellenemez.

## Algılama ve Kademeli Ceza

- **İstemci Anahtarlama**: IPv4 adresleri `/32`, IPv6 adresleri `/64` öneki (RFC 6177) üzerinden sayılır. Manuel engel ve izin listesi kayıtları tekil IP veya CIDR öneki kabul eder.
- **Olay Türleri**:
  - `auth_fail`: 11 kimlik doğrulamalı protokolde art arda başarısız girişler.
  - `smtp_rcpt_enum`: Bilinmeyen alıcı veya relay reddi dönen `RCPT TO` taramaları.
  - `smtp_enum`: `VRFY` ve `EXPN` tarama komutları.
  - `web_user_enum`: Webmail veya Admin üzerinde var olmayan hesaplara yapılan başarısız giriş denemeleri.
- **Kademeli Engel Süreleri**: 24 saatlik artış penceresinde varsayılan süreler 15 dakika (`900s`), 1 saat (`3600s`) ve 24 saattir (`86400s`). Tekrarlayan ihlaller kalıcı engelleri bozmadan üst kademeye çıkar.
- **İzin Listesi Önceliği**: İzin listesi kayıtları ile etkin loopback/private muafiyetleri otomatik engel, manuel engel ve tarpit kurallarından her zaman önceliklidir.

## Dinamik SMTP ve Auth Tarpit

Etkinleştirildiğinde başarısız kimlik doğrulama, bilinmeyen `RCPT TO` ve `VRFY`/`EXPN` komutlarında `tarpit_base_ms` (varsayılan `500ms`) ile başlayıp `tarpit_max_ms` (varsayılan `5000ms`) değerine ulaşan üstel gecikme uygulanır. Eşzamanlı tarpit beklemeleri `tarpit_max_concurrent` (varsayılan `64`) ile sınırlandırılır ve daemon kapanışında anında iptal edilir.

## Yönetim Yüzeyleri

- **Admin UI**: `/admin/ui/ip-defense` (politika ayarları, aktif engeller, izin listesi, son olaylar, temizlik).
- **Admin REST API**: `/admin/ip-defense/{settings,stats,bans,allowlist,events,prune,test}`.
- **CLI (`hermex-admin`)**: `show-ip-defense-settings`, `set-ip-defense-settings`, `ip-defense-stats`, `list-ip-bans`, `ban-ip`, `unban-ip`, `list-ip-allowlist`, `add-ip-allowlist`, `delete-ip-allowlist`, `list-ip-defense-events`, `prune-ip-defense`, `test-ip-defense`.
- **MCP Araçları**: `show_ip_defense_settings`, `set_ip_defense_settings`, `get_ip_defense_stats`, `list_ip_bans`, `ban_ip`, `unban_ip`, `list_ip_allowlist`, `add_ip_allowlist`, `delete_ip_allowlist`, `list_ip_defense_events`, `prune_ip_defense`, `test_ip_defense`.
- **Metrikler ve Webhook**: `hermex_ip_defense_failures_total`, `hermex_ip_defense_bans_total`, `hermex_ip_defense_blocks_total`, `hermex_ip_defense_tarpits_total` ve `hermex_ip_defense_active_bans` metriklerini üretir; `security.ip.banned` / `security.ip.unbanned` webhook olaylarını yayınlar.
