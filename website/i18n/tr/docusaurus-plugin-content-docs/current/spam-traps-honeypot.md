---
title: SMTP Honeypot ve Spam Tuzakları
---

# SMTP Honeypot ve Spam Tuzakları

hermEX, barındırılan domain'lerde kullanılmayan (**pristine**) veya emekliye ayrılmış (**recycled**) adresleri SMTP spam trap olarak tanımlamanızı sağlar. Aktif bir tuzağa düşen iletiler hiçbir posta kutusuna teslim edilmez ve catch-all yönlendirmesinden önce yakalanır.

## Çalışma Mantığı

1. **MAIL FROM IP blok kontrolü**: `spam_trap_blocked_ips` tablosundaki IP adreslerinden gelen kimlik doğrulamasız SMTP oturumları `550 5.7.1` ile reddedilir. Kimlik doğrulamalı submission (`587`/`465`), loopback adresleri ve `exempt_ips` (IP veya CIDR) listesi asla engellenmez.
2. **RCPT TO yakalama**: `routeRecipient`, aktif spam trap adreslerini aktif hesap ve alias kontrolünden sonra, catch-all kontrolünden önce yakalar. Mevcut hesap/alias/liste/masked email üzerine tuzak oluşturulamaz; mevcut tuzak üzerine de yeni hesap veya alias açılamaz.
3. **DATA eylemi**:
   - **Saf tuzak oturumları**: `sink` (varsayılan) iletiyi teslim etmeden ve bounce üretmeden `250 OK` ile sessizce yutar; `reject` ise `550 5.7.1` döndürür.
   - **Karma alıcı oturumları**: `drop_mixed_recipients` açıksa tüm alıcılar düşürülür/reddedilir; kapalıysa gerçek alıcılar için ileti kesin spam olarak Junk klasörüne yönlendirilir.
4. **Otomatik Bayes eğitimi (zehirlenme korumalı)**:
   - 20 karakterden kısa metinler atlanır; metin uzunluğu 256 KiB ile sınırlandırılır.
   - Ham ileti SHA-256 özeti `bayes_dedup_hours` (varsayılan `24`) penceresinde tekilleştirilir.
   - Dağıtık `hermex_bayes_update` kilidi alınır, MariaDB içindeki paylaşımlı `bayes_model` `bayes_weight` (1..5) kez eğitilip kaydedilir ve yerel scorer anında güncellenir.
5. **Otomatik IP ve gönderen/domain engelleme**:
   - Son penceredeki hit sayısı `block_ip_threshold` değerine ulaştığında istemci IP adresi `block_ip_ttl_hours` boyunca engellenir.
   - Son penceredeki hit sayısı `block_domain_threshold` değerine ulaştığında gönderen domain'i `sender_access` içine eklenir. `protect_free_providers` açıkken Gmail/Outlook gibi ücretsiz sağlayıcılarda tüm domain yerine yalnızca tam gönderen adresi engellenir. Yerel domain'ler ve `exempt_domains` listesi asla engellenmez.
6. **SIEM alarmı, uyarı hedefi, webhook ve metrikler**:
   - Her hit, yapılandırılmış tüm SIEM sink'lerine otomatik akan `audit_events` tablosuna `security.spam_trap.hit` olarak yazılır. Otomatik engeller `security.spam_trap.sender_blocked` kaydı üretir.
   - Webhook olayları `security.spam_trap.hit` ve `security.spam_trap.blocked` olarak yayınlanır.
   - `alert_target_ids` tanımlıysa yüksek öncelikli alert hedef bildirimi gönderilir.
   - Prometheus üzerinde `hermex_spam_trap_hits_total`, `hermex_spam_trap_bayes_trained_total` ve `hermex_spam_trap_blocks_total` metrikleri yayınlanır.

## Yönetim Yüzeyleri

- **Admin Panel**: **Mail akışı -> Spam tuzakları ve honeypot** (`/admin/ui/spam-traps`).
- **REST API**: `/admin/spam-traps/settings`, `/admin/spam-traps`, `/admin/spam-traps/hits`, `/admin/spam-traps/stats`, `/admin/spam-traps/blocked-ips`, `/admin/spam-traps/prune`, `/admin/spam-traps/test`.
- **CLI (`hermex-admin`)**: `show-spam-trap-settings`, `set-spam-trap-settings`, `list-spam-traps`, `create-spam-trap`, `update-spam-trap`, `delete-spam-trap`, `list-spam-trap-hits`, `spam-trap-stats`, `list-spam-trap-blocked-ips`, `block-spam-trap-ip`, `unblock-spam-trap-ip`, `prune-spam-traps`, `test-spam-trap`.
- **MCP**: Aynı 13 işlemin `show_spam_trap_settings`, `set_spam_trap_settings`, `list_spam_traps`, `create_spam_trap`, `update_spam_trap`, `delete_spam_trap`, `list_spam_trap_hits`, `spam_trap_stats`, `list_spam_trap_blocked_ips`, `block_spam_trap_ip`, `unblock_spam_trap_ip`, `prune_spam_traps`, `test_spam_trap` araçları.
- **Mail Akışı Simülatörü**: Dry-run sırasında `spam_trap` aşamasında IP engel ve tuzak eşleşmesini raporlar.
