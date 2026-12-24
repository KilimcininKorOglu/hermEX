---
title: Autocrypt v1.1 ve HKP Keyserver
---

# Autocrypt v1.1 ve Salt-Okunur HKP OpenPGP Keyserver

hermEX; Thunderbird, Delta Chat ve K-9 Mail uyumlu otomatik OpenPGP anahtar değişimi için `Autocrypt` ve `Autocrypt-Gossip` başlıklarını (Autocrypt Level 1.1) ve salt-okunur yerel HKP keyserver (`draft-shaw-openpgp-hkp-00`) desteğini sunar.

## Domain ve Kullanıcı Kontrolleri

Her iki özellik de WKD ile aynı biçimde domain bazında varsayılan kapalıdır (`autocrypt_enabled = 0`, `hkp_enabled = 0`):

- **Giden `Autocrypt` başlığı**: domain'de `autocrypt_enabled = true` ve kullanıcının `autocryptEnabled` ayarı açıkken kimliği doğrulanmış gönderimlere eklenir.
- **`prefer-encrypt`**: varsayılan `nopreference` olup `mutual` değerine alınabilir.
- **`Autocrypt-Gossip`**: yalnızca şifreli `multipart/encrypted` içerik içinde ve yalnızca `To`, `Cc`, `Reply-To` alıcıları için eklenir (`Bcc` ve düz metin iletilere asla eklenmez).

## Gelen Peer Durumu ve Öncelik Sırası

Gelen iletilerdeki peer anahtarları `PrAutocryptPeers` (`0x678B001F`) özelliğinde saklanır:

- `multipart/report`, çoklu `From` ve spam/Junk teslimatları yok sayılır.
- Birden fazla geçerli `Autocrypt` başlığı varsa tümü atılır.
- 10 KiB boyut sınırı, gelecek tarih kırpması ve `effective date` tekdüzelik kuralı uygulanır.
- `gossip_key` / `gossip_timestamp` alanları doğrudan `Autocrypt` durumundan ayrı tutulur.

Alıcı anahtar çözümleme sırası: kişisel keyring (`PrOpenPGPKeyStore`), yerel yayınlanmış anahtarlar (`publishedOpenPGPKey`), ardından `PrAutocryptPeers`.

## Salt-Okunur HKP Keyserver

Gateway `/.well-known/pks/` ve `/pks/` yollarını Webmail servisine yönlendirir:

- `POST /pks/add` isteği `403 Forbidden` ile reddedilir.
- `GET /pks/lookup` ve `GET /.well-known/pks/lookup` yalnızca `hkp_enabled = true` olan domain anahtarlarını sunar.
- `op=get`, `op=index`, `op=vindex`, `options=mr` (`application/pgp-keys` / `text/plain`), `fingerprint=on|off` ve `exact=on|off` desteklenir; bilinmeyen `op` `501 Not Implemented` döner.

İsteğe bağlı `_hkp._tcp.<domain>` SRV kaydı (`0 1 443 <hostname>`) `hkp` DNS sync grubu (`DNSSyncGroupHKP`) altındadır.

## Yönetim, Webmail ve Doğrulama

- **Admin Panel / CLI / MCP / GitOps**: domain ayarları, `update-domain <domain> --autocrypt=on|off --hkp=on|off`, domain MCP araçları ve GitOps domain YAML.
- **Webmail API ve Arayüz**: `PUT /api/v1/openpgp/autocrypt/settings`, `GET /api/v1/openpgp/autocrypt/peers`, `DELETE /api/v1/openpgp/autocrypt/peers`, `POST /api/v1/openpgp/autocrypt/recommend`; Ayarlar ekranı kontroller ve peer listesi, Compose ekranı şifreleme öneri bandı (`encrypt`, `available`, `discourage`, `disable`) gösterir.
- **Canlı E2E**: `scripts/e2e/autocrypt_hkp_test.py`.
