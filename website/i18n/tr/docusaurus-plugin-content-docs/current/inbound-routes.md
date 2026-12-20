# Gelen E-postadan Webhook / Ticket Otomasyonu

Gelen E-postadan Webhook / Ticket Otomasyonu, kurala uyan gelen e-postaları (`support+ticket@ornek.com`, `support+*@ornek.com`, `invoices@ornek.com` gibi) yapılandırılmış ve HMAC imzalı JSON olarak Jira, Linear, GitHub, ERP veya özel HTTP `endpoint`'lerine aktarır.

## Temel Özellikler

- **Teslimat modları:**
  - `copy` (varsayılan): iletiyi alıcı posta kutusuna teslim eder ve aynı anda asenkron webhook kuyruğuna ekler.
  - `consume`: posta kutusu açılmamış sanal adresleri (`invoices@`, `support+ticket@` gibi) SMTP `RCPT TO` ve yerel `DeliverAndRelay` aşamasında kabul eder; posta kutusuna yazmadan yalnızca webhook kuyruğuna aktarır.
- **Eşleşme filtreleri:** Kurallar domain bazlıdır ve artan `priority` sırasıyla değerlendirilir. Tam adres, RFC 5233 plus-tag (`support+*@domain`), domain wildcard (`*@domain`), gönderen deseni (glob veya `re:` RE2 regex), konu deseni (alt-dize veya `re:` RE2 regex), `require_attachment`, `skip_spam` (varsayılan `true`) ve `stop_processing` desteklenir.
- **Güvenlik sırası:** Kurallar ClamAV antivirüs taraması, DMARC reject politikası, DLP ve Anti-BEC denetimlerinden sonra çalışır. `skip_spam` açıkken spam iletiler atlanır.
- **Hazır payload şablonları:**
  - `generic`: çözümlenmiş başlıklar, `subaddress_tag`, `clean_text` (alıntı ve imza temizlenmiş), `text`, `html`, ek metadata ve spam skoru içeren tam zarf.
  - `github_issue`: GitHub REST v3 issue formatı (`title`, `body`, `labels`, `assignees`).
  - `jira_issue`: Jira REST v3 Atlassian Document Format (`doc` v1) açıklamalı format (`project_key`, `issue_type`, `labels`).
  - `linear_issue`: Linear GraphQL `issueCreate` mutation formatı (`team_id` zorunlu).
  - `erp_invoice`: `INV-`, `FAT-`, `FTR-`, `PO-`, `REF-` referanslarını çıkaran fatura formatı.
- **Hibrit ek yönetimi:**
  - `metadata_only` (varsayılan): `id`, `filename`, `content_type`, `size_bytes`, `sha256`, `content_id` ve `inline` alanlarını gönderir.
  - `signed_url`: geçici eki MariaDB'de AES-GCM ile şifreleyip saklar ve `GET /inbound-attachments/{uid}?exp=...&sig=...` altında süreli HMAC imzalı indirme URL'si üretir (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`). `key_secret` yapılandırılmış olmalıdır.
  - `inline_base64`: eki `inline_max_bytes` sınırına kadar (varsayılan `2 MiB`, üst sınır `5 MiB`) Base64 olarak payload içine ekler.
- **İmza ve güvenilirlik:** Gönderimler MariaDB outbox (`inbound_route_deliveries`) üzerinden üstel backoff, `Retry-After` desteği, Dead-Letter Queue (DLQ) inceleme/tekrar gönderim, HTTP 410 veya 20 ardışık hatada otomatik duraklatma, geçiş süreli secret rotasyonu ve `ssrfguard` korumasıyla asenkron yürütülür. İstekler Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`) ve `X-Hermex-Signature-256` başlıkları taşır.

## Yönetim Yüzeyleri

- **Admin Panel:** **Gelen Yönlendirmeler** (`/admin/ui/inbound-routes`) ekranından kural oluşturma, test, secret yenileme, duraklatma/sürdürme, teslimat inceleme ve DLQ tekrar gönderimi yapılır. Sistem yöneticileri ve kendi domain'i kapsamındaki domain yöneticileri erişebilir; `allow_internal` yalnızca tam sistem yöneticisine açıktır.
- **REST API:** `/admin/inbound-routes`, `/admin/inbound-routes/{id}`, `/rotate-secret`, `/pause`, `/resume`, `/test`, `/simulate`, `/deliveries`, `/deliveries/{id}/replay`, `/replay-dead-letters`, `/dispatch`.
- **CLI (`hermex-admin`):** `list-inbound-routes`, `show-inbound-route`, `create-inbound-route`, `update-inbound-route`, `delete-inbound-route`, `rotate-inbound-route-secret`, `pause-inbound-route`, `resume-inbound-route`, `test-inbound-route`, `simulate-inbound-route`, `list-inbound-route-deliveries`, `replay-inbound-route-delivery`, `replay-inbound-route-dead-letters` ve `dispatch-inbound-routes`.
- **MCP Araçları:** `list_inbound_routes`, `show_inbound_route`, `create_inbound_route`, `update_inbound_route`, `delete_inbound_route`, `rotate_inbound_route_secret`, `pause_inbound_route`, `resume_inbound_route`, `test_inbound_route`, `simulate_inbound_route`, `list_inbound_route_deliveries`, `replay_inbound_route_delivery`, `replay_inbound_route_dead_letters` ve `dispatch_inbound_routes`.
