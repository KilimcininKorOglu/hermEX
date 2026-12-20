---
id: smime-lifecycle-and-gateway-encryption
title: Otomatik S/MIME Yaşam Döngüsü ve Gateway Şifreleme
sidebar_label: S/MIME Yaşam Döngüsü ve Gateway
description: Kullanıcı S/MIME sertifikalarının RFC 8823 ACME email-reply-00, RFC 7030 EST ve RFC 8894 SCEP ile otomatik üretilip yenilenmesi ve iş ortağı kurallarına göre giden gateway şifreleme rehberi.
keywords: [S/MIME, RFC 8823, ACME email-reply-00, EST, RFC 7030, SCEP, RFC 8894, SMIMEA, OPENPGPKEY, WKD, gateway şifreleme]
---

# Otomatik S/MIME Yaşam Döngüsü ve Gateway Şifreleme

hermEX, kullanıcı S/MIME sertifikalarını otomatik üretip yeniler ve belirlenen iş ortağı domain veya e-posta adreslerine giden iletileri sunucu katmanında S/MIME veya OpenPGP ile şifreler.

## Desteklenen Sertifika Protokolleri

| Protokol     | RFC                         | Kimlik Doğrulama ve Akış                                                                                                                                                                                                                                                                                        |
|--------------|-----------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `acme_email` | RFC 8823 (`email-reply-00`) | ECDSA P-256 JWS (isteğe bağlı External Account Binding) ile ACME order açar; gelen `Subject: ACME: <token-part1>` ve `Auto-Submitted: auto-generated` iletisini kullanıcı gelen kutusuna düşürmeden MTA katmanında yakalar, DKIM imzalı `-----BEGIN ACME RESPONSE-----` yanıtını gönderir ve sertifikayı kurar. |
| `est`        | RFC 7030                    | PKCS#10 CSR isteğini `none`, HTTP `basic` veya `mtls` istemci sertifikası ile `/simpleenroll` veya `/simplereenroll` `endpoint`'ine iletir ve PKCS#7 CertsOnly yanıtını ayrıştırır.                                                                                                                             |
| `scep`       | RFC 8894                    | `?operation=GetCACert` üzerinden CA sertifikasını alır, RSA-2048 CSR ve isteğe bağlı `challengePassword` değerini imzalı ve zarflı `PKIOperation` PKCSReq içine sarar ve `CertRep` sonucunu işler.                                                                                                              |

Sunucu modu sertifikaları `PrSmimeIdentity` içinde `smime-p12-at-rest-v2` türetmesi (`HMAC-SHA256(webmail_secret, "smime-p12-at-rest-v2" || mailboxGUID)`) ile saklanır ve Webmail ile doğrudan uyumludur. Mevcut tarayıcı kasası kimlikleri (`Mode: "browser"`), `force=true` verilmediği sürece korunur (`status: "skipped_browser"`).

Tüm özel anahtarlar, EAB HMAC değerleri, EST parolaları, SCEP challenge parolaları ve bekleyen üretim özel anahtarları `key_secret` ile AES-GCM şifreli tutulur ve API, CLI ve MCP çıktılarında gizlenir.

## Gateway Otomatik Giden Şifreleme

Yöneticiler genel (`domain_id: 0`) veya domain bazlı `gateway_encryption_rules` kuralları ile `partner_domain` veya tam `partner_email` eşleştirmesi yapabilir:

- **Mod**: `smime`, `openpgp` veya `auto` (önce S/MIME, ardından OpenPGP denenir).
- **Politika**: `require` (anahtar yoksa `5.7.1` ile fail-closed reddeder) veya `opportunistic` (düz metin gönderir ve olayı kaydeder).
- **Ek Seçenekler**: `auto_sign` (şifreleme öncesi sunucu modu kimliğiyle imzalar), `encrypt_sent_copy` (Gönderilenler kopyasının gönderen tarafından okunabilmesini sağlar) ve şifre seçimi (`aes-256-gcm` veya `aes-256-cbc`).

### Anahtar Keşif Sırası

1. `gateway_partner_keys` tablosunda sabitlenen yönetici anahtarları (`partner_store`).
2. Yerel kullanıcıların yayınladığı S/MIME sertifikaları veya OpenPGP açık anahtarları (`local_user`).
3. DNS `SMIMEA` (RFC 8162, `._smimecert.<domain>`) veya `OPENPGPKEY` (RFC 7929, `._openpgpkey.<domain>`) kayıtları (`dns_smimea`, `dns_openpgpkey`).
4. `ssrfguard.Client(false)` üzerinden çekilen OpenPGP Web Key Directory (`wkd`).

## Yönetim Yüzeyleri

- **Admin Panel**: `/admin/ui/smime-gateway` sayfasından issuer profilleri, elle sertifika üretimi, gateway kuralları, sabit iş ortağı anahtarları ve şifreleme olayları yönetilir.
- **Webmail Ayarları**: `GET /api/v1/smime/lifecycle` ve `POST /api/v1/smime/lifecycle/renew` `endpoint`'leri `localStorage` kullanmadan durum gösterir ve yenileme başlatır.
- **CLI**: `hermex-admin` altında `list-smime-issuers`, `create-smime-issuer`, `update-smime-issuer`, `delete-smime-issuer`, `list-smime-user-certs`, `enroll-smime-user`, `list-gateway-encryption-rules`, `create-gateway-encryption-rule`, `update-gateway-encryption-rule`, `delete-gateway-encryption-rule`, `list-gateway-partner-keys`, `upsert-gateway-partner-key`, `delete-gateway-partner-key` ve `list-gateway-encryption-events` komutları bulunur.
- **MCP**: `/admin/mcp` üzerinde aynı 14 araç (`list_smime_issuers` .. `list_gateway_encryption_events`) yer alır.

## Gözlemlenebilirlik

- `hermex_smime_enrollments_total{protocol,outcome}`
- `hermex_gateway_encryptions_total{protocol,outcome}`
- `hermex_smime_expiring_certs`

`hermex-admin` içindeki yenileme worker'ı her saat `hermex_smime_lifecycle` dağıtık kilidi altında `renew_before_days` penceresine giren aktif sertifikaları yeniler.
