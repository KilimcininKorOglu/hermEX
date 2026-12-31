---
title: security.txt (RFC 9116)
sidebar_label: security.txt (RFC 9116)
---

# `security.txt` (RFC 9116)

hermEX, RFC 9116 zafiyet bildirim dosyalarını doğrudan `hermex-gateway` TLS ön kapısında yayınlar. Global varsayılan ayar (`domain_id = 0`), isteğe bağlı domain override kayıtları (`domain_id > 0`) ve OpenPGP clearsign imzalama desteği sunar.

## Yayınlanan Endpoint'ler

- `GET/HEAD /.well-known/security.txt`: `text/plain; charset=utf-8`, `Cache-Control: no-cache` ve `X-Content-Type-Options: nosniff` başlıklarıyla yanıt döner. Kapalıysa, süresi dolduysa veya bilinmeyen bir `Host` ile istendiyse `404` döner. Diğer HTTP metodları `405` döner.
- `GET/HEAD /security.txt`: etkin olduğunda `301 Moved Permanently` ile `/.well-known/security.txt` adresine yönlendirir (RFC 9116 Bölüm 3), kapalıysa `404` döner.
- `GET/HEAD /.well-known/security-pgp-key.asc`: açık imza anahtarını (`application/pgp-keys; charset=utf-8`) yayınlar. Private key hiçbir zaman sunulmaz.

## İmzalama Modları (RFC 9116 Bölüm 2.3)

- `unsigned` (varsayılan): oluşturulan RFC 9116 düz metnini sunar.
- `managed`: `key_secret` ile şifreli saklanan bir OpenPGP imza anahtarını otomatik üretir (`curve25519` veya `rsa4096`) ya da parola korumalı bir anahtarı içe aktarır, belgeyi `Hash: SHA256` ve CRLF ile clearsign imzalar ve istenirse `Encryption: https://<host>/.well-known/security-pgp-key.asc` satırını ekler.
- `presigned`: çevrimdışı (air-gapped) imzalanmış bir OpenPGP clearsign bloğunu RFC 9116 Bölüm 5.4 sınırları (32 KB, 1000 satır, satır başına 2048 bayt), zorunlu `Contact:` ve tek gelecek tarihli RFC 3339 `Expires:` alanları ile doğrular ve eşleşen açık anahtar verilmişse imzayı doğrulayarak birebir sunar.

## Host Çözümleme ve Doğrulama Kuralları

- Barındırılan domain'ler (ve etkin domain alias'ları) kendi override kaydı varsa onu kullanır (`enabled: false` olsa bile); yoksa global ayara düşer.
- `cfg.Hostname` ve `cfg.AdminHostname` global ayarı sunar ve `auto_canonical` açıksa `Canonical: https://<host>/.well-known/security.txt` satırını üretir.
- `Contact` alanında `mailto:`, `tel:` veya `https://` zorunludur. `Canonical`, `Encryption`, `Policy`, `Acknowledgments` ve `Hiring` içindeki web URI değerleri `https://` olmalıdır (`Encryption` ayrıca `openpgp4fpr:` ve `dns:` destekler). `Encryption` içinde satır içi PGP anahtarı reddedilir.
- `Expires` gelecekteki bir RFC 3339 zaman damgası olmalı ve `366` günü aşmamalıdır. Süresi dolmuş dosyalar otomatik olarak `404` döner.

## Yönetim (UI, REST, CLI, MCP)

- **Yönetim Paneli**: Global ayarları, domain override kayıtlarını, imza anahtarlarını ve canlı önizlemeyi **Güvenlik Merkezi** (`/admin/ui/security-center`) sayfasından yönetin. (Salt-okunur sistem yöneticileri görüntüleyebilir; tam sistem yöneticileri düzenleyebilir.)
- **REST API** (`domain_id=0` için sistem yetkisi, `domain_id>0` için domain yetkisi):
  - `GET /admin/security-txt?domain_id=0|N`, `PUT /admin/security-txt`, `DELETE /admin/security-txt?domain_id=N`
  - `GET /admin/security-txt/overrides`
  - `POST /admin/security-txt/key/generate`, `POST /admin/security-txt/key/import`, `DELETE /admin/security-txt/key?domain_id=0|N`
  - `GET /admin/security-txt/preview?domain_id=0|N&host=<fqdn>`
- **CLI (`hermex-admin`)**: `show-security-txt`, `list-security-txt-overrides`, `set-security-txt`, `delete-security-txt-override`, `generate-security-txt-key`, `import-security-txt-key`, `delete-security-txt-key`, `preview-security-txt`.
- **MCP**: `show_security_txt`, `list_security_txt_overrides`, `set_security_txt`, `delete_security_txt_override`, `generate_security_txt_key`, `import_security_txt_key`, `delete_security_txt_key`, `preview_security_txt`.
