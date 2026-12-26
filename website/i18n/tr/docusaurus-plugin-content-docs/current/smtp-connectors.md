# Gelişmiş Exchange SMTP Connector'ları (Partner Connectors ve Direct Send)

SMTP connector'lar, `hermex-mta` servisini yeniden başlatmadan giden ve gelen SMTP taşıma politikalarını dinamik olarak yönetir.

## Connector Türleri

- **`outbound_partner`**: Alıcı domain'leriyle (`match_domains`, tam ad veya `*.altdomain`) eşleşir, gönderen bazlı `smtp_gateways` ayarlarının önüne geçer ve isteğe bağlı özel smarthost veya doğrudan MX üzerinden `require_tls` ile `require_cert` sertifika sabitlemeyi (SHA-256 leaf fingerprint ve/veya izin verilen DNS SAN adları) zorlar.
- **`inbound_partner`**: Gelen SMTP bağlantılarında `source_cidrs` veya gönderen `match_domains` ile eşleşir; `require_tls`, isteğe bağlı `require_auth` ve istemci sertifikası sabitlemeyi (`require_cert`) zorlar. SMTP dinleyicisi `ClientAuth = RequestClientCert` kullandığından sertifika sunmayan normal internet MTA'ları etkilenmez.
- **`direct_send`**: Yazıcı, tarayıcı ve yerel cihazlar için port 25 üzerinde (veya `require_auth=true` ile port 587'de) kısıtlı gönderim sağlar. Anonim `direct_send` en az bir `source_cidrs` girişi gerektirir. Alıcılar varsayılan olarak yerel domain kapsamıyla sınırlıdır; harici relay yalnız `allow_external_relay=true` ve açık `allowed_recipients` listesiyle çalışır. İsteğe bağlı `hourly_quota` kötüye kullanımı sınırlar.

Harici relay kullanan Direct Send cihaz IP'lerini ilgili domain'in SPF kaydına ekleyin.

## Sertifika Sabitleme

- `cert_fingerprints`: Leaf DER sertifikasının SHA-256 özeti (iki nokta veya boşluk otomatik temizlenir). Fingerprint sabitleme özel/self-signed sertifikaları özet üzerinden kesin olarak doğrular.
- `cert_sans`: Tam veya joker DNS adları (`*.partner.example`). Yalnız `cert_sans` verilirse tam CA zincir doğrulaması ile birlikte SAN kontrolü yapılır.

## Arayüzler

- **Admin UI**: `/admin/ui/smtp-connectors` (SystemAdmin yazma, SystemRead okuma).
- **Admin REST**: `GET /admin/smtp-connectors`, `GET /admin/smtp-connectors/{id}`, `POST /admin/smtp-connectors`, `PUT /admin/smtp-connectors/{id}`, `DELETE /admin/smtp-connectors/{id}`.
- **CLI**: `list-smtp-connectors`, `show-smtp-connector`, `create-smtp-connector`, `update-smtp-connector`, `delete-smtp-connector`.
- **MCP**: `list_smtp_connectors`, `show_smtp_connector`, `create_smtp_connector`, `update_smtp_connector`, `delete_smtp_connector`.
