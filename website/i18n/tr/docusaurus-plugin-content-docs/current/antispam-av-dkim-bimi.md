---
id: antispam-av-dkim-bimi
title: Antispam, Antivirus, DKIM, BIMI, DANE ve Giden IP Havuzları
sidebar_label: Antispam, AV, DKIM ve BIMI
sidebar_position: 15
description: hermEX üzerinde SPF, RSA/Ed25519 DKIM, DMARC, ARC, SRS0, BIMI VMC, DANE TLSA, MTA-STS, REQUIRETLS, SpamAssassin/URIBL/Bayes kuralları, ClamAV karantina portalları, phishing ARF raporları ve IP warmup yapılandırın.
keywords: [hermEX DKIM, BIMI VMC, DANE TLSA, DMARC, ARC, REQUIRETLS, URIBL, ClamAV karantina, phishing ARF, egress IP havuzu, warmup]
---

# Antispam, Antivirus, DKIM, BIMI, DANE ve Giden IP Havuzları

hermEX; modern SMTP aktarım güvenliğini, kriptografik marka doğrulamasını, çok katmanlı antispam analizini, ClamAV karantina ve phishing bildirim iş akışlarını ve domain bazlı giden IP havuzu yönetimini tek bir boru hattında birleştirir.

---

## 1. E-posta Kimlik Doğrulama ve SMTP Aktarım Güvenliği

### Gelen ve Giden Güvenlik Yığını

| Standart               | Referans                | hermEX Davranışı                                                                                                                                                                                                         |
|------------------------|-------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **SPF**                | RFC 7208                | HAProxy/nginx arkasında `PROXY protocol` desteğiyle gerçek istemci IP adresini `MAIL FROM` ve `HELO` alanlarına göre sınırlı DNS timeout'larıyla doğrular.                                                               |
| **DKIM**               | RFC 6376, RFC 8463      | Yetkili giden iletileri alan adı başına **RSA-2048**, **Ed25519** veya eşzamanlı **çift (RSA + Ed25519)** çoklu selector anahtarlarıyla (`dkim_keys`, `key_secret` ile şifreli) imzalar; gelen imzaları doğrular.        |
| **DMARC**              | RFC 7489                | Alan adı DMARC hizalamasını (`p=none`, `quarantine`, `reject`) uygular. `p=reject` allowlist kurallarının önündedir. Gelen `rua`/`ruf` raporlarını işler ve isteğe bağlı giden toplu rapor üretir (`set-dmarc-sending`). |
| **ARC**                | RFC 8617                | Yönlendirilen iletileri RSA tabanlı `ARC-Seal`, `ARC-Message-Signature` ve `ARC-Authentication-Results` ile mühürler.                                                                                                    |
| **SRS0**               | Sender Rewriting Scheme | Kimlik doğrulamasız yönlendirmelerde zarf gönderenini HMAC ve `srs.MaxAge` ile yeniden yazar.                                                                                                                            |
| **MTA-STS ve TLS-RPT** | RFC 8461, RFC 8460      | `/.well-known/mta-sts.txt` politikasını (`off`, `testing`, `none`, `enforce`) yayınlar, giden teslimatlarda karşı sunucuyu doğrular ve `POST /tlsrpt` ile `postmaster@` raporlarını kaydeder.                            |
| **DANE TLSA**          | RFC 6698, RFC 7672      | Domain için `dane_enabled` açıldığında `_25._tcp.<mx>` (`3 1 1 <sha256>`) kaydını tarif eder ve giden relay bağlantılarında DANE sertifika doğrulamasını uygular.                                                        |
| **REQUIRETLS**         | RFC 8689                | Submission ve giden relay'de ESMTP `REQUIRETLS` bayrağını korur; doğrulanmış TLS olmayan karşı sunuculara düşürmeyi reddeder.                                                                                            |
| **PROXY Protocol**     | v1 ve v2                | L4 proxy/HAProxy arkasında SPF, rate limit ve audit için gerçek kaynak IP bilgisini korur.                                                                                                                               |

```bash
# RSA veya Ed25519 DKIM selector üret ve etkinleştir
hermex-admin generate-dkim example.com sel2026 --key-type=ed25519
hermex-admin list-dkim example.com
hermex-admin enable-dkim example.com sel2026
hermex-admin activate-dkim example.com sel2026
hermex-admin export-dkim example.com

# Eşzamanlı RFC 8463 çift imzalama (RSA + Ed25519) aç
hermex-admin set-dkim-mode example.com dual
hermex-admin show-dkim-mode example.com

# MTA-STS ve giden DMARC raporlaması
hermex-admin set-mtasts enforce 86400 --confirm-enforce
hermex-admin set-dmarc-sending --enabled=on
```

### Çift DKIM İmzalama (RFC 8463 Ek A.3)

RSA'dan Ed25519'a geçiş yapan domain'ler her giden iletiyi ayrı `selector` kullanarak her iki algoritmayla eşzamanlı imzalayabilir:

- **Açık İmzalama Modu**: Bir domain'i Admin Panel DKIM bölümü, REST (`GET`/`PUT /admin/domains/{id}/dkim/mode`), CLI (`show-dkim-mode`, `set-dkim-mode`) veya MCP (`show_dkim_mode`, `set_dkim_mode`) üzerinden `single` (varsayılan) ve `dual` arasında geçirin. `dual` modda aktivasyon ve rotasyon yalnızca aynı algoritmadaki (`rsa` veya `ed25519`) eski anahtarları devre dışı bırakır veya emekliye ayırır.
- **Bağımsız Başlık Sırası ve Fail-Open**: MTA, Webmail, DAV, JMAP ve IMAP giden postalarında `a=ed25519-sha256` imzası `a=rsa-sha256` üstünde yer alır ve iki imza da özgün ileti üzerinde bağımsız hesaplanır (RFC 8463 Ek A.3). Bir anahtar başarısız olursa hata loglanır ve diğer geçerli imza yine de eklenir.
- **ARC Mühürleme**: Yönlendirme sırasındaki ARC imzalaması (`internal/mta/forward.go`) tek anahtarla çalışır; alıcı uyumluluğu için önce RSA seçilir, yoksa Ed25519 kullanılır.
- **DNS Reçetesi ve Denetimi**: `dns-records`, Admin Panel DNS tablosu, DNS Sync ve `check-dns` tüm aktif selector'ları birlikte listeler ve canlı olarak doğrular.
- **Zamanlanmış Çift Rotasyon**: Küresel veya domain politikasında `key_type=dual` seçildiğinde `<prefix>-rsa-YYYYMM` ve `<prefix>-ed25519-YYYYMM` selector'ları eşzamanlı hazırlanır, doğrulanır, yükseltilir ve emekliye ayrılır. Açıkça `signing_mode` belirlenmediyse `key_type=dual` otomatik olarak `dual` modunu etkinleştirir.

### Zamanlanmış DKIM Anahtar Rotasyonu (RFC 6376 / RFC 5863)

`hermex-admin serve`, küme kilidi (`LockDKIMRotation`) ile korunan arka plan zamanlayıcısı üzerinden hibrit DNS ortamlarında otomatik DKIM anahtar yaşam döngüsünü yönetir:

- **Küresel Varsayılanlar ve Domain Bazlı Politika**: Varsayılan olarak kapalıdır (`enabled=false`, `90` gün rotasyon aralığı, `14` gün grace period, `rsa` algoritma, `hermex` selector öneki, `delete` emeklilik modu, `5` dakika DNS denetim sıklığı). Sistem yöneticileri **Ayarlar -> Teslimat** (`PUT /admin/dkim/rotation-defaults`, CLI `set-dkim-rotation-defaults`, MCP `set_dkim_rotation_defaults`) üzerinden varsayılanları ayarlar; domain yöneticileri alan adı bazında geçersiz kılabilir veya sıfırlayabilir (`PUT/DELETE /admin/domains/{id}/dkim/rotation`, CLI `set-dkim-rotation`, MCP `set_dkim_rotation`).
- **Aşamalı Üretim ve Selector Tekilliği**: Rotasyon vakti gelen alan adları için mevcut `active` anahtar imzalamaya devam ederken `<prefix>-YYYYMM` biçiminde benzersiz yeni bir `pending_dns` selector hazırlanır (RFC 6376 Bölüm 3.1 uyarınca `retired` olmuş hiçbir selector yeniden kullanılmaz).
- **Hibrit DNS Yayınlama ve Yayılım Kapısı**: `auto_publish_dns=true` açıkken eşleşen bir DNS sağlayıcısı (`acme-dns` hariç Cloudflare, Route 53, Hetzner, DigitalOcean, PowerDNS, RFC 2136, Webhook) varsa TXT kaydı otomatik eklenir; yoksa operatör `DKIM (Pending)` kaydını DNS Reçetesi / Denetimi (`dns-records`, `check-dns`) ekranında görüp manuel ekler. Geçiş yalnızca canlı DNS TXT `p=` değeri doğrulandıktan (`VerifyPublishedDKIMTXT`) sonra yapılır.
- **Güvenli Geçiş ve Grace Period Emekliliği**: Yeni selector aktif edildiğinde MariaDB üzerinde atomik geçiş yapılır (MTA, relay, webmail ve EAS yeniden başlatma olmadan yeni anahtarla imzalar), eski anahtarın private key verisi anında silinir ve kayıt `grace_period_days` boyunca `retiring` durumunda bekletilir. Süre dolunca kayıt `retired` durumuna çekilir ve politika seçimine göre DNS TXT kaydı silinir (`delete`) veya boş `p=` revocation kaydı yazılır (`empty_p`, RFC 6376 Bölüm 3.6.1).

```bash
hermex-admin show-dkim-rotation-defaults
hermex-admin set-dkim-rotation-defaults --enabled=true --interval-days=90 --grace-days=14 --revoke-mode=delete
hermex-admin set-dkim-rotation example.com --enabled=true --key-type=ed25519 --auto-publish-dns=true
hermex-admin show-dkim-rotation example.com
hermex-admin rotate-dkim example.com
hermex-admin retire-dkim example.com hermex-202609
```

---

## 2. BIMI ve VMC Kriptografik Doğrulaması

Gelen bir ileti sıkı DMARC politikasından (`p=quarantine` veya `p=reject`) geçtiğinde `cmd/mta`, `default._bimi.<domain>` TXT kaydını sorgular; SVG Tiny P/S marka logosunu ve isteğe bağlı VMC (Verified Mark Certificate) X.509 sertifika zincirini doğrulayarak `Authentication-Results: ... bimi=pass` başlığını ekler.

- **Varsayılan ve Özel Root CA Yönetimi**: Operatörler `/admin/ui/tls`, REST (`/admin/bimi-roots`), CLI (`list-bimi-roots`, `add-bimi-root`, `delete-bimi-root`) veya MCP (`list_bimi_roots`, `add_bimi_root`, `delete_bimi_root`) üzerinden özel BIMI Root CA sertifikası ekleyebilir.
- **Webmail Logo Gösterimi**: Doğrulanmış BIMI logoları Webmail üzerinden `GET /api/v1/bimi/logo` ile güvenli şekilde sunulur.

---

## 3. DNS Reçetesi ve Canlı Kontrol

CLI ve Admin UI aynı DNS reçete motorunu (`PrescribeDomainDNSWithOptions`) ve canlı kontrol mantığını (`checkDomainDNS`) paylaşır:

- `MX`, `SPF` (domain/org'a bağlı giden IP'ler dahil), `DKIM`, `DMARC`, `BIMI`, `DANE TLSA` (`dane_enabled` açıkken `_25._tcp.<mx>`), `MTA-STS`, `TLSRPT`, OpenPGP `WKD` (`openpgpkey.<domain>`) ve `SRV` kayıtlarını otomatik hesaplar.

```bash
hermex-admin dns-records example.com
hermex-admin check-dns example.com
```

REST/MCP: `GET /admin/domains/{domainID}/dnscheck`, `dns_records`, `check_dns`.

---

## 4. Antispam Katmanları (Bayes, SA Kuralları, URIBL/SURBL ve Sender Kuralları)

Gelen her ileti `internal/antispam` içinde birden çok bağımsız bileşenden puan alır:

- **SpamAssassin Kuralları (`sarules`)**: Başlık, MIME ve içerik kuralları.
- **URIBL / SURBL Gövde Domain Kontrolü**: HTML/metin içindeki bağlantılardan domain çıkarıp DNS zaman aşımı sınırlarıyla RBL listelerinde sorgular (`uribl_hit`, `uribl_zones`).
- **Bayes Sınıflandırıcı**: Otomatik eğitim ve operatör tetiklemeli (`retrain_bayes`) istatistiksel sınıflandırıcı.
- **Greylisting ve Limitler**: DB tabanlı dinamik greylisting (`set-greylist`), hız ve bağlantı sınırları.
- **Gönderici Allow/Block Kuralları**: `add-sender-rule`, `list-sender-rules`, `delete-sender-rule` ile yönetilir (DMARC `p=reject` sahtecilik önlemek için allowlist'ten önce gelir).
- **Eşikler ve Spam Geçmişi**: Domain veya kullanıcı bazlı spam eşikleri ve `/admin/ui/spam-history` geçmiş ekranı.

---

## 5. ClamAV Antivirus, AV Karantina ve Phishing Bildirim Portalı

### Tarama Politikası ve Karantina Aksiyonları

ClamAV (`clamd:3310`) geçici tarayıcı kesintilerinde postayı kaybetmemek için SMTP `DATA`, `DeliverAndRelay` ve `fetchmail` noktalarında fail-open çalışır. Domain ayarı `hermex-admin set-av-scan <domain> --inbound=on --outbound=on` ile yapılır.

Karantinadaki iletiler canlı posta kutularından izole edilir ve **Admin -> AV Quarantine** (`/admin/ui/avquarantine`) üzerinden yönetilir:

| Yetenek                                 | HTTP Endpoint                                                                                    | CLI (`hermex-admin`)                                                                | MCP Tool                                                                            |
|-----------------------------------------|--------------------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------|-------------------------------------------------------------------------------------|
| Listeleme / Ayarlar / Domain politikası | `GET /admin/av-quarantine`, `/admin/av-quarantine/settings`, `PUT /admin/domains/{id}/av-policy` | `show-av-quarantine-settings`, `set-av-quarantine-settings`, `set-domain-av-policy` | `show_av_quarantine_settings`, `set_av_quarantine_settings`, `set_domain_av_policy` |
| Güvenli metadata ve metin önizleme      | `GET /admin/av-quarantine/{id}`                                                                  | `show-av-quarantine <id>`                                                           | `show_av_quarantine`                                                                |
| Ham `.eml` veya şifreli ZIP indirme     | `GET /admin/av-quarantine/{id}/download?format=zip\|eml&password=...`                            | `download-av-quarantine <id> <out> [--format=zip\|eml] [--password=P]`              | `download_av_quarantine`                                                            |
| Anti-loop başlıklarıyla serbest bırakma | `POST /admin/av-quarantine/{id}/release`                                                         | API / MCP üzerinden                                                                 | `release_quarantine`                                                                |
| Talebi reddetme / Kalıcı silme          | `POST /admin/av-quarantine/{id}/deny-request`, `DELETE /admin/av-quarantine/{id}`                | `deny-av-quarantine-request <id>`, `delete-av-quarantine <id>`                      | `deny_av_quarantine_request`, `delete_av_quarantine`                                |

Serbest bırakılan iletilere `X-Hermex-Quarantine-Released: id=<id>` ve `X-Forefront-Antispam-Report: SFV:SKQ;` başlıkları eklenir; böylece yeniden tarama döngüsü oluşmaz. İçerik inceleme, ZIP indirme, serbest bırakma ve silme yalnızca `SystemAdmin` ve `QuarantineOperator` rollerine açıktır (`SystemAdminRO` `403 Forbidden` alır).

### Kullanıcı Karantina Portalı ve Report Phishing (`RFC 5965` ARF)

`user_av_policy` ayarına göre (`admin_only` veya `request_release`), oturum açmış Webmail kullanıcıları `/api/v1/quarantine/summary`, `/api/v1/quarantine/spam` ve `/api/v1/quarantine/av` üzerinden kendi karantina kayıtlarını yönetebilir:

- Kullanıcılar kendi spam öğelerini serbest bırakabilir veya AV kayıtları için ham zararlı içeriği indirmeden serbest bırakma talebi gönderebilir (`POST /api/v1/quarantine/av/{id}/request-release`).
- Webmail'de **Report Phishing** (`POST /api/v1/mail/report-phishing`) veya **Not Spam** (`POST /api/v1/mail/report-not-spam`) seçildiğinde `/admin/ui/phishing-reports` kuyruğunda triyaj kaydı açılır ve `phishing_arf_enabled` etkinse güvenlik ekibine **RFC 5965 Abuse Reporting Format (`Feedback-Type: fraud`)** iletisi gider.
- Operatörler `POST /admin/phishing-reports/{id}/decide` (`hermex-admin decide-phishing-report <id> confirmed_phishing --block-sender --retrain-bayes`, MCP `decide_phishing_report`) ile karar verip tek adımda göndereni engelleyebilir ve Bayes'i eğitebilir.

---

## 6. Giden IP Havuzları ve Kademeli IP Warmup

Yüksek itibar gerektiren domain ve kurumlar `cmd/relay` çıkış trafiğini `net.Dialer.LocalAddr` ve IP başına `HELO`/`EHLO` eşlemesiyle ayrılmış IP adreslerine bağlayabilir:

1. **Havuz ve Atama**: İsimli havuzlar (`strict_local`, isteğe bağlı `overflow_pool_id`) oluşturup organizasyon (`set-org-egress-pool`) veya domain (`set-domain-egress-pool`) düzeyinde atayın. `dns-records` otomatik olarak SPF kaydına ilgili `ip4:`/`ip6:` adreslerini ve PTR kayıtlarını ekler.
2. **FCrDNS Doğrulaması**: İleri `A`/`AAAA` ve ters `PTR` kayıtlarının `helo_name` ile uyumunu `GET /admin/egress-ips/{ipID}/check-fcrdns` (`check-egress-fcrdns <id>`) ile kontrol edin.
3. **Warmup Takvimi ve Otomatik Duraklatma**: `conservative`, `standard`, `aggressive` veya `custom` günlük hacim takvimleri, saatlik hız dengeleme (`warmup_hourly_pacing`) ve hata eşiğinde otomatik duraklatma (`warmup_auto_pause`, `warmup_error_threshold_pct`) uygulayın.

```bash
hermex-admin create-egress-pool --name="transactional-eu" --strict-local=false --enabled=on
hermex-admin add-egress-ip 1 --ip=203.0.113.25 --helo=mta1.example.com --warmup=on --warmup-profile=standard
hermex-admin check-egress-fcrdns 1
hermex-admin set-domain-egress-pool example.com 1
hermex-admin pause-egress-ip 1 --reason="DNS maintenance"
hermex-admin resume-egress-ip 1
hermex-admin reset-egress-warmup 1
```

REST/UI/MCP kapsamı: `/admin/egress-pools`, `/admin/egress-ips/*`, `/admin/domains/{domainID}/egress-pool`, `/admin/orgs/{orgID}/egress-pool`, `/admin/ui/egress-pools` ve `*_egress_*` MCP tool'ları (`SystemAdmin` yanında `QueueOperator` duraklatma, devam ettirme ve FCrDNS kontrolü yapabilir).
