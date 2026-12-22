# Transactional Mail API Anahtarları ve Scoped SMTP Relay

hermEX, uygulamaların ve CI/CD hatlarının tam posta kutusu açmadan e-posta göndermesini sağlar. Yöneticiler domain veya kurum kapsamlı, gönderen kısıtlı, ortak saatlik alıcı kotalı ve varsayılan `MT-PRIORITY` değerine sahip `hxtx_...` API anahtarları oluşturur.

## Kimlik Doğrulama

Veritabanında yalnızca anahtarın SHA-256 hash değeri tutulur. Ham anahtar oluşturma sırasında bir kez gösterilir.

- **HTTP Send API (`POST /api/v1/transactional/send`):** `Authorization: Bearer hxtx_...` veya `X-API-Key: hxtx_...` başlığı gönderilir. Tarayıcı cookie'leri kabul edilmez.
- **Scoped SMTP Submission (`587` / `465` / `25` STARTTLS):** TLS üzerinden `AUTH PLAIN` veya `AUTH LOGIN` ile kullanıcı adı `apikey` ve parola `hxtx_...` kullanılır.

## Gönderen Kısıtları ve Kapsam

- `scope_type: "domain"` yalnızca belirtilen aktif domain (`domain_status = 0`) üzerinden gönderim izni verir.
- `scope_type: "org"` kuruma bağlı tüm aktif domain'ler üzerinden gönderim izni verir. Bir domain kurumdan ayrıldığında yetki yeniden başlatma olmadan anında kalkar.
- `allowed_senders` tam adres (`noreply@example.com`) veya wildcard (`*@alerts.example.com`) kabul eder. Boş bırakılırsa kapsamdaki tüm adresler serbesttir. Kapsam dışı domain eklenmesi reddedilir.

## Ortak Saatlik Kota ve Idempotency

Her alıcı (yerel, harici veya genişletilmiş mail listesi üyesi) HTTP Send API, SMTP submission ve tüm küme pod'larında ortak MariaDB `transactional_key_usage` tablosundan düşülür.

- Kota dolduğunda HTTP `429 Too Many Requests` (`Retry-After` ve `X-RateLimit-*` başlıklarıyla) döner.
- Kota dolduğunda SMTP `452 4.7.4 transactional hourly quota exceeded` yanıtı döner.
- `idempotency_key` aynı HTTP isteğini 24 saat boyunca tekrar göndermez ve kotayı ikinci kez tüketmez.

## HTTP Payload Biçimleri

`POST /api/v1/transactional/send` yapılandırılmış JSON veya `raw` RFC 5322 MIME metnini kabul eder (ikisi aynı anda kullanılamaz).

Yapılandırılmış JSON örneği:

```json
{
  "from": "noreply@example.com",
  "from_name": "CI Alerts",
  "to": ["ops@example.org"],
  "reply_to": "support@example.com",
  "subject": "Build #412 başarılı",
  "text": "Dağıtım tamamlandı.",
  "html": "<p>Dağıtım tamamlandı.</p>",
  "headers": { "X-Pipeline": "main" },
  "attachments": [
    { "filename": "report.txt", "contentType": "text/plain", "content": "b2s=" }
  ],
  "priority": 4,
  "idempotency_key": "deploy-412"
}
```

Ham RFC 5322 örneği:

```json
{
  "raw": "From: noreply@example.com\r\nTo: ops@example.org\r\nSubject: Ping\r\n\r\nMerhaba",
  "idempotency_key": "ping-1"
}
```

`raw` modunda `Bcc` başlığı teslimattan önce silinir; gönderen izin kontrolü hem zarf hem `From` başlığında uygulanır.

## Yönetim Yüzeyleri

- **Admin UI:** `/admin/ui/transactional`
- **Admin REST API:** `GET/POST /admin/transactional-keys`, `GET/PATCH/DELETE /admin/transactional-keys/{id}`, `GET /admin/transactional-keys/{id}/usage`, `POST /admin/transactional-keys/prune`
- **CLI (`hermex-admin`):** `list-transactional-keys`, `create-transactional-key`, `show-transactional-key`, `update-transactional-key`, `set-transactional-key-status`, `delete-transactional-key`, `prune-transactional-state`
- **MCP Araçları:** `list_transactional_keys`, `create_transactional_key`, `show_transactional_key`, `update_transactional_key`, `set_transactional_key_status`, `get_transactional_key_usage`, `delete_transactional_key`, `prune_transactional_state`
