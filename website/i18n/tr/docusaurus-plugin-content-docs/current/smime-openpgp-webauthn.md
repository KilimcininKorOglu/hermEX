---
id: smime-openpgp-webauthn
title: Uçtan Uca Şifreleme ve Güçlü Kimlik Doğrulama (S/MIME, OpenPGP, 2FA ve WebAuthn)
sidebar_label: S/MIME, OpenPGP ve WebAuthn
sidebar_position: 16
description: hermEX içinde CRL/OCSP doğrulamalı S/MIME 4.0, OpenPGP RFC 9580 ve WKD anahtar dağıtımı, TOTP 2FA ile uygulama parolaları ve Webmail + Admin Panel FIDO2 WebAuthn passkey yapılandırmasını öğrenin.
keywords: [hermEX SMIME, SMIME 4.0, OpenPGP, RFC 9580, WKD, TOTP 2FA, uygulama parolası, WebAuthn, FIDO2 passkey, Admin passkey]
---

# Uçtan Uca Şifreleme ve Güçlü Kimlik Doğrulama (S/MIME, OpenPGP, 2FA ve WebAuthn)

hermEX; Webmail üzerinde uçtan uca ileti kriptografisini (**S/MIME 4.0** ve **OpenPGP + WKD**) sunarken tüm istemci ve yönetim yüzeylerinde donanım destekli çok faktörlü kimlik doğrulamayı (**TOTP 2FA**, **App Passwords** ve Webmail/Admin Panel arasında ayrı Relying Party kimliği yöneten **FIDO2/WebAuthn Passkeys**) sağlar.

---

## 1. S/MIME 4.0 İmzalama ve Şifreleme (`RFC 8551`, `[MS-OXOSMIME]`)

Webmail hem ayrık (`multipart/signed`) hem de sarmalanmış (`application/pkcs7-mime`) S/MIME iletilerini destekler; içerikleri **AES-256-GCM** (S/MIME 4.0) veya eski **AES-256-CBC** ile şifreler:

- **Şifreli Anahtar Kasası**: Kullanıcılar PKCS#12/PEM sertifikalarını (`POST /api/v1/smime/certificate`) sunucu tarafında kimlik bilgileriyle korunan kasaya (`GET /api/v1/smime/vault`) yükleyebilir veya tarayıcı anahtarlarını kullanabilir.
- **Alıcı Sertifika Keşfi**: `GET /api/v1/smime/recipient` endpoint'i yayınlanmış kullanıcı sertifikalarından ve önceki imzalı yazışmalardan alıcı ortak anahtarlarını bulur.
- **Canlı İptal Kontrolü (CRL / OCSP)**: `POST /api/v1/smime/verify-signer` sertifika zincirini, özet imzasını, OCSP (AIA) ve CRL noktalarını doğrular.
- **Şifreleme Politikası**: Yöneticiler **Admin -> Settings / TLS** veya MCP `set_tls_mode` ile `SMIMECipher` değerini (`aes-256-gcm` veya `aes-256-cbc`) seçebilir.
- **Değiştirilmemiş Orijinal Yük**: Depo katmanı imzalı gövdeyi `PrSmimeOriginal` içinde ham biçimde korur; MIME dönüşümleri imzayı bozmaz.

---

## 2. OpenPGP (`RFC 9580`) ve Web Key Directory (WKD)

- **Anahtar Yaşam Döngüsü**: Tarayıcıda veya sunucu destekli anahtar çifti üretme (`POST /api/v1/openpgp/generate`), zırhlı anahtar yükleme (`POST /api/v1/openpgp/key`), iptal sertifikası alma (`GET /api/v1/openpgp/revocation`) ve harici güvenilir anahtarlık yönetimi (`GET`/`POST`/`DELETE /api/v1/openpgp/keyring`).
- **Web Key Directory (`GET /.well-known/openpgpkey/`)**: Domain üzerinde WKD etkinleştirildiğinde (`openpgp_wkd`), hermEX kullanıcıların ortak anahtarlarını HTTPS WKD üzerinden otomatik sunar; Thunderbird ve GPG manuel anahtar paylaşmadan şifreleme yapabilir.
- **Yönetici Kurtarma İşlemleri**: Yöneticiler özel anahtarı görmeden PGP durumunu inceleyebilir veya parolasını unutan kullanıcının kaydını sıfırlayabilir:

```bash
hermex-admin show-user-openpgp alice@example.com
hermex-admin clear-user-openpgp alice@example.com
```

---

## 3. TOTP 2FA, Kurtarma Kodları ve İstemci App Passwords (`RFC 6238`)

### Tarayıcı Oturumları (Webmail ve Admin Panel)

1. Kullanıcılar **Webmail Settings -> Security -> Two-Factor Authentication** altından TOTP (`RFC 6238`) kurulumu yapar (`/api/v1/account/2fa/begin`, `activate`, `disable`) ve tek kullanımlık kurtarma kodları (`/api/v1/account/2fa/recovery-codes`) alır.
2. Hem **Webmail** (`/api/v1/auth/login` -> `/api/v1/auth/2fa/verify`) hem **Admin Panel** (`/admin/login` -> `/admin/2fa/verify`) bekleyen HTTP-only oturumu doğrulama bitene kadar korumalı tüm endpoint'lere kapatır (fail-closed).

### Yerel İstemci Protokolleri (`AuthenticateClient`)

Bir hesapta 2FA açık olduğunda:
- Tüm eski parola protokolleri (`IMAP`, `POP3`, `SMTP Submission`, `ManageSieve`, `CalDAV`/`CardDAV`, `JMAP`, `EWS`, `ActiveSync`, `MAPI/HTTP`, `RPC/HTTP`) kullanıcının ana parolasını fail-closed reddeder (`directory.AuthenticateClient`).
- İstemciler Webmail'de oluşturulan **App Passwords** veya **OAuth2 / OIDC** (`XOAUTH2` / `OAUTHBEARER` / HTTP Bearer) ile bağlanır.
- Yöneticiler kilitlenen bir hesabın 2FA'sını `/admin/ui/users/{email}`, REST (`DELETE /admin/users/{email}/2fa`), CLI (`hermex-admin clear-user-2fa alice@example.com`) veya MCP (`clear_user_2fa`) üzerinden temizleyebilir.

---

## 4. WebAuthn / FIDO2 Passkeys (Webmail ve Admin Panel)

hermEX; W3C WebAuthn Level 2/3 kayıt doğrulamasını (`ES256`/`RS256` attestation), şifresiz girişi (`UserVerification: required`) ve 2FA doğrulamasını (`signCount` klon/rollback tespiti dahil) destekler.

### Ayrı Relying Party Kimlikleri (`mail_hostname` ve `admin_hostname`)

WebAuthn credential'ları tarayıcının etkin **Relying Party ID (`rpId`)** alanına bağlıdır. `admin_hostname` (`admin.example.com`) Webmail alanından (`mail.example.com`) ayrı olduğunda RP uyuşmazlığı yaşanmaması için her iki yüzeyde bağımsız kayıt akışları bulunur:

| Yüzey | Kayıt Endpoint'leri | Giriş ve 2FA Endpoint'leri | Durum ve Yönetim |
|---|---|---|---|
| **Webmail** | `POST /api/v1/account/webauthn/register/begin`, `finish` | `POST /api/v1/auth/webauthn/login/begin\|finish`, `2fa/begin\|finish` | `GET /api/v1/account/webauthn`, `PATCH`/`DELETE /api/v1/account/webauthn/{id}` |
| **Admin Panel** | `POST /admin/webauthn/register/begin`, `finish` | `POST /admin/webauthn/login/begin\|finish`, `2fa/begin\|finish` | `GET /admin/webauthn/credentials`, `PATCH`/`DELETE /admin/webauthn/credentials/{id}`, `POST /admin/webauthn/recovery-codes` |

### Admin Panel Self-Enrollment Güvenlik Modeli

Admin oturumu açıkken **Admin Panel -> Change Password & Passkeys** (`/admin/ui/change-password`) ekranını açın:

1. **CSRF ve Parola Doğrulama (Step-Up)**: `/admin/webauthn/register/begin`, `DELETE /admin/webauthn/credentials/{id}` ve `POST /admin/webauthn/recovery-codes` çağrıları geçerli oturumun yanında `X-CSRF-Token` header'ı ve mevcut parolanın yeniden doğrulanmasını zorunlu kılar (yanlış parolada `401`, CSRF eksikliğinde `403`).
2. **RP ID Uyumu (`matchesCurrentRp`)**: `GET /admin/webauthn/credentials` yanıtı etkin `currentRpId` değerini ve her anahtar için `rpId` ile `matchesCurrentRp` bayrağını döndürür.
3. **Şifresiz Giriş ve Klon Koruması**: Şifresiz girişler (`/admin/webauthn/login/finish` ve `/api/v1/auth/webauthn/login/finish`) authenticator `UV` (User Verified) bitini zorunlu tutar (`UV=0` için `401`) ve artmayan `signCount` sayaçlarını (`rollback`) `401` ile reddeder.
4. **Yönetici Kurtarma Araçları**: Yetkili yöneticiler hesapların kayıtlı donanım anahtarlarını `/admin/users/{email}/webauthn`, CLI (`list-user-webauthn`, `delete-user-webauthn`) veya MCP (`list_user_webauthn`, `delete_user_webauthn`) üzerinden denetleyip silebilir.
