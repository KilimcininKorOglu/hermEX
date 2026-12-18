---
id: install
title: Tek Sunucu Kurulumu
sidebar_label: Tek Sunucu Kurulumu
sidebar_position: 2
description: hermEX'i install.sh ile tek bir Linux sunucusuna kurun, Cloudflare DNS kayıtlarını yayınlayın, DKIM imzalamayı açın ve 14 servisi doğrulayın.
keywords: [hermEX kurulum, tek sunucu mail, install.sh, DKIM, MTA-STS, Linux e-posta sunucusu]
---

import Tabs from '@theme/Tabs';
import TabItem from '@theme/TabItem';

# Tek Sunucu Kurulumu

Bu kılavuz hermEX'i tek bir temiz Linux sunucuya baştan sona nasıl kuracağınızı anlatır: sunucu gereksinimleri, SSH bağlantısı, interaktif `install.sh` adımları, DNS paneli yapılandırması, DKIM etkinleştirme ve servis doğrulaması. Paylaşımlı MariaDB üzerinde çok sunuculu kurulum için **[Çoklu Sunucu Kurulumu](./multi-node-install.md)** rehberini kullanın.

## 1. Kurulum Öncesi Gereksinimler

Sunucuya bağlanmadan önce şu üç öğeyi hazırlayın:

1. **Temiz bir Linux VPS veya fiziksel sunucu** (aşağıdaki donanım ve OS özelliklerine uygun).
2. **Kayıtlı bir alan adı** (örneğin `example.com`).
3. **DNS paneli erişimi** (Cloudflare, Hetzner DNS, Route 53 veya alan adı kayıt firmanızın paneli).

### Sunucu Donanım Gereksinimleri

| Bileşen      | Minimum                        | Önerilen                                              |
|--------------|--------------------------------|-------------------------------------------------------|
| CPU          | 2 vCPU (`x86_64` veya `arm64`) | 4 vCPU                                                |
| Bellek (RAM) | 4 GB                           | 8 GB                                                  |
| Disk         | 20 GB SSD                      | 50 GB+ SSD (posta kutularıyla büyür)                  |
| IP Adresi    | 1 adet sabit genel IPv4        | 1 sabit genel IPv4 + sunucu adıyla eşleşen PTR (rDNS) |

:::note Bellek kapasitesi
`install.sh` sunucuya MariaDB 11.8 (dizin, politikalar, giden relay kuyruğu ve merkezi `system_logs` deposu), ClamAV (`clamd` + `freshclam`) ve 14 hermEX daemon'ını kurar. ClamAV imza veritabanı tek başına yaklaşık 1.2 GB RAM kullanır; 4 GB altındaki sunucularda imza yükleme sırasında bellek yetersizliği yaşanabilir.
:::

### Desteklenen İşletim Sistemleri

`install.sh` kurulum öncesinde dağıtımı ve işlemci mimarisini kontrol eder:

- **RHEL 9, AlmaLinux 9, Rocky Linux 9** (`amd64` / `arm64`)
- **Debian 12** (`amd64` / `arm64`)
- **Ubuntu 22.04 LTS, Ubuntu 24.04 LTS** (`amd64` / `arm64`)

### Açık Olması Gereken Firewall Portları

`install.sh` etkin bir `firewalld` veya `ufw` bulduğunda bu TCP portlarını otomatik açar. Bulut sağlayıcınızda harici firewall veya security group varsa tüm bu portlara gelen trafiğe izin verin:

| Port (TCP)   | Servis          | Açıklama                                                                    |
|--------------|-----------------|-----------------------------------------------------------------------------|
| `25`         | SMTP            | Sunucular arası gelen posta (VPS sağlayıcısı tarafından engellenmemelidir)  |
| `465`        | SMTPS           | Doğrudan TLS ile posta gönderimi                                            |
| `587`        | SMTP Submission | STARTTLS kimlik doğrulamalı posta gönderimi                                 |
| `110`, `995` | POP3 / POP3S    | Standart ve TLS korumalı POP3                                               |
| `143`, `993` | IMAP / IMAPS    | STARTTLS ve TLS korumalı IMAP                                               |
| `80`, `443`  | HTTP / HTTPS    | Tek ön kapı (`gateway`), Webmail, EWS, ActiveSync, DAV, JMAP, MTA-STS, ACME |
| `4190`       | ManageSieve     | Sunucu tarafı posta filtresi yönetimi                                       |

:::warning 25 numaralı port ve PTR kaydı
Birçok bulut sağlayıcı yeni hesaplarda TCP `25` portunu varsayılan olarak kapatır. Dış sağlayıcılara sorunsuz posta göndermek için TCP `25` engelini açtırın ve sunucu IP adresiniz için mail hostname'inize (örneğin `mail.example.com`) işaret eden bir PTR (reverse DNS) record oluşturun.
:::

## 2. Kurulum Öncesi İlk DNS Kayıtlarını Açın

Kurulum sırasında Let's Encrypt TLS sertifikasının otomatik alınabilmesi için sunucu hostname'ini önceden IP adresinize yönlendirin.

DNS panelinizde bir `A` record oluşturun:

- **Type**: `A`
- **Name**: `mail` (`mail.example.com` oluşturur)
- **Value**: Sunucunuzun genel IPv4 adresi
- **Proxy status** (Cloudflare): **DNS only** (gri bulut)

Admin Panel'i ayrı bir hostname üzerinden yayınlayacaksanız (SSH tüneline göre önerilir), bir `CNAME` record da ekleyin:

- **Type**: `CNAME`
- **Name**: `admin` (`admin.example.com` oluşturur)
- **Target**: `mail.example.com`
- **Proxy status** (Cloudflare): **DNS only** (gri bulut)

Devam etmeden önce 1 veya 2 dakika bekleyip `mail.example.com` adresinin sunucu IP'nize çözüldüğünü doğrulayın.

## 3. Sunucuya SSH ile Bağlanın ve Kurulumu Başlatın

Sunucuya `root` olarak SSH bağlantısı kurun:

```bash
ssh root@SUNUCU_IP_ADRESI
```

`install.sh` dosyasını indirin ve sunucunuzun tam hostname değerini vererek çalıştırın:

```bash
curl -fsSLO https://raw.githubusercontent.com/KilimcininKorOglu/hermEX/main/install.sh
chmod +x install.sh
sudo ./install.sh install --hostname mail.example.com
```

### Kurulum Sırasında Sorulan Bilgiler

`install.sh` çalıştırıldığında en başta beş soru sorar, ardından kalan kurulumu otomatik tamamlar:

1. **First mail domain (empty to skip) [`example.com`]**: E-posta hesaplarının açılacağı ilk alan adını girin (`example.com` varsayılanını kabul etmek için Enter'a basın).
2. **Publish the admin panel under this host name (empty: SSH tunnel only) [`admin.example.com`]**: Admin Panel için web adresini girin (örneğin `admin.example.com`) ya da Admin Panel'e yalnızca SSH tüneli (`ssh -L 8608:127.0.0.1:8608`) ile erişmek için alanı silip Enter'a basın.
3. **Let's Encrypt contact email (empty to keep the self-signed certificate) [`postmaster@example.com`]**: Let's Encrypt sertifika bildirimlerinin gideceği e-posta adresi.
4. **Accept the Let's Encrypt terms (`https://letsencrypt.org/repository/`)? yes/no [`no`]**: Otomatik ACME TLS sertifikası almak için `yes` yazın (`mail.example.com` kaydının sunucuya çözülüyor olması gerekir).
5. **Publish MTA-STS in testing mode for `example.com`? yes/no [`no`]**: `mta-sts.example.com` zaten sunucuya yönlendirilmişse `yes` yazın; değilse `no` bırakıp DNS kayıtlarını ekledikten sonra açın.

:::tip Tek komutla parametreli kurulum
İsterseniz tüm seçimleri baştan flag olarak verebilirsiniz:
```bash
sudo ./install.sh install \
  --hostname mail.example.com \
  --domain example.com \
  --admin-hostname admin.example.com \
  --acme-email postmaster@example.com \
  --agree-tos
```
:::

## 4. Kurulum Bittiğinde Verilen Ekran ve Bilgiler

Kurulum MariaDB, ClamAV, 14 systemd servisini (`hermex-*`), firewall kurallarını, ilk alan adını ve `postmaster@example.com` yöneticisini oluşturduktan sonra ekrana üç önemli çıktı basar:

1. **Tek sefer gösterilen `postmaster` parolası**:
```text
postmaster@example.com password (shown once, stored nowhere): <uretilen-parola>
```
Bu parolayı parola yöneticinize kaydedin.

2. **Eklenmesi gereken DNS kayıtlarının tam listesi** (ayrıca `/root/hermex-dns-<domain>.txt` dosyasına kaydedilir):
```text
TYPE   NAME                           VALUE
MX     example.com                    10 mail.example.com
TXT    example.com                    v=spf1 mx ~all
TXT    hermex._domainkey.example.com  v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF...
TXT    _dmarc.example.com             v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com
TXT    default._bimi.example.com      v=BIMI1; l=https://example.com/bimi/logo.svg
CNAME  autodiscover.example.com       mail.example.com
CNAME  autoconfig.example.com         mail.example.com
SRV    _autodiscover._tcp.example.com 0 0 443 mail.example.com
SRV    _imaps._tcp.example.com        0 0 993 mail.example.com
SRV    _pop3s._tcp.example.com        0 0 995 mail.example.com
SRV    _submission._tcp.example.com   0 0 587 mail.example.com
SRV    _caldavs._tcp.example.com      0 0 443 mail.example.com
SRV    _carddavs._tcp.example.com     0 0 443 mail.example.com
TXT    _caldavs._tcp.example.com      path=/dav
TXT    _carddavs._tcp.example.com     path=/dav
SRV    _sieve._tcp.example.com        0 0 4190 mail.example.com
SRV    _jmap._tcp.example.com         0 0 443 mail.example.com
CNAME  admin.example.com              mail.example.com
```
MTA-STS etkinleştirildiyse çıktı şu üç satırı da içerir:
```text
CNAME  mta-sts.example.com            mail.example.com
TXT    _mta-sts.example.com           v=STSv1; id=<policy-id>
TXT    _smtp._tls.example.com         v=TLSRPTv1; rua=mailto:postmaster@example.com,https://mail.example.com/tlsrpt
```

3. **Sonraki adımlar özeti**: DKIM etkinleştirme komutu, SSH tüneli bilgisi ve `/etc/hermex/config.json` yedekleme uyarısı.

## 5. DNS Kayıtlarını Panelinize Ekleyin

Kullandığınız DNS sağlayıcısına göre aşağıdaki sekmeyi seçip `/root/hermex-dns-<domain>.txt` içindeki tüm kayıtları tanımlayın.

<Tabs>
  <TabItem value="cloudflare" label="Cloudflare" default>

1. **Cloudflare Dashboard** üzerinden alan adınızı (`example.com`) seçip **DNS -> Records** sayfasına girin.
2. Postayla ilgili **tüm** `A` ve `CNAME` kayıtlarında (`mail`, `admin`, `autodiscover`, `autoconfig`, `mta-sts`) **Proxy status** ayarını mutlaka **DNS only** (gri bulut) yapın. Turuncu proxy açık kalırsa SMTP/IMAP/POP3 bağlantıları ve Let's Encrypt TLS-ALPN-01 doğrulaması çalışmaz.
3. Ekrandaki her kayıt türünü sırayla ekleyin:
   - **MX**: Name `@`, Mail server `mail.example.com`, Priority `10`.
   - **TXT**:
     - SPF: Name `@`, Content `v=spf1 mx ~all`.
     - DKIM: Name `hermex._domainkey`, Content `v=DKIM1; k=rsa; p=...` (tam satırı tırnaksız kopyalayın).
     - DMARC: Name `_dmarc`, Content `v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com`.
     - DAV discovery path: `_caldavs._tcp` ve `_carddavs._tcp` için `path=/dav` içerikli iki TXT record.
     - MTA-STS açıksa: `_mta-sts` (`v=STSv1; id=...`) ve `_smtp._tls` (`v=TLSRPTv1; rua=...`).
   - **CNAME** (tamamı **DNS only** / gri bulut): `autodiscover`, `autoconfig`, `admin` ve açıksa `mta-sts` hedeflerini `mail.example.com` yapın. İleride ikinci bir alan adı (`other.com`) eklerseniz `CNAME mail.other.com -> mail.example.com` kaydını da ekleyin.
   - **SRV**: Tür olarak **SRV** seçin; **Name** (örneğin `_imaps._tcp`), **Priority** `0`, **Weight** `0`, **Port** (`993`, `995`, `587`, `443` veya `4190`) ve **Target** `mail.example.com` değerlerini girin.
4. Geçerli bir SVG Tiny PS logonuz yoksa BIMI (`default._bimi`) kaydını isteğe bağlı olarak atlayabilirsiniz.

  </TabItem>
  <TabItem value="generic" label="Diğer DNS Sağlayıcıları">

Kullandığınız DNS panelinin standart arayüzünden `/root/hermex-dns-<domain>.txt` tablosundaki her kaydı ekleyin:

1. **MX**: Host `@` (kök alan adı), Priority `10`, Target `mail.example.com`.
2. **TXT**: `@` (SPF), `hermex._domainkey` (DKIM), `_dmarc` (DMARC), `_caldavs._tcp` (`path=/dav`), `_carddavs._tcp` (`path=/dav`), açıksa `_mta-sts` ve `_smtp._tls`. Bazı paneller hedef sonuna otomatik nokta ekler veya noktayı kendisi temizler.
3. **CNAME**: `autodiscover`, `autoconfig`, `admin` ve `mta-sts` kayıtlarını `mail.example.com` adresine yönlendirin.
4. **SRV**: Her `_service._tcp` kaydını Priority `0`, Weight `0`, çıktıdaki port (`443`, `993`, `995`, `587` veya `4190`) ve Target `mail.example.com` ile oluşturun.
5. **CDN / HTTP proxy'yi kapatın**: Posta subdomain'leri önünde HTTP proxy açıksa kapatın ki `443` portu üzerinden TLS-ALPN-01 doğrulaması ve istemci protokolleri doğrudan sunucunuza ulaşsın.

  </TabItem>
</Tabs>

## 6. DKIM İmzasını Açın ve Kurulumu Doğrulayın

DKIM TXT kaydı DNS'te çözülmeye başladığında (Cloudflare'de genellikle 1 veya 2 dakika içinde) DKIM imzalamayı etkinleştirin ve sunucuyu doğrulayın:

```bash
# hermex._domainkey çözüldükten sonra giden DKIM imzasını aç
sudo hermex-admin enable-dkim example.com

# Canlı DNS doğrulamasını çalıştır (MX, SPF, DKIM, DMARC, SRV, MTA-STS)
sudo hermex-admin check-dns example.com

# 14 daemon'ın tamamının active ve healthy olduğunu gör
sudo hermex-admin status

# Alınan ACME TLS sertifikalarını kontrol et
sudo hermex-admin list-tls-certs
```

Kurulum sırasında `mta-sts.example.com` henüz çözülmediği için MTA-STS'yi atladıysanız, `mta-sts.example.com CNAME mail.example.com` kaydını ekledikten sonra şimdi açabilirsiniz:

```bash
sudo hermex-admin set-mtasts testing
sudo systemctl restart hermex-gateway.service
sudo hermex-admin dns-records example.com
```

Son komutun bastığı `_mta-sts` ve `_smtp._tls` TXT kayıtlarını DNS panelinize ekleyin.

## 7. İsteğe Bağlı: ACME DNS-01 ve Wildcard Sertifikalar (`*.domain.tld`)

Sunucu `443` portu dış internete açık değilse (örneğin iç ağ veya güvenlik duvarı arkasında) ya da `mail`, `autodiscover`, `autoconfig`, `mta-sts`, `openpgpkey` ve `admin` adlarının tamamını tek bir wildcard sertifikayla (`*.example.com`) karşılamak istiyorsanız, ACME modunu `dns-01` veya `auto` doğrulamasına geçirip bir DNS-01 sağlayıcı profili tanımlayabilirsiniz:

- **Yerleşik 8 sağlayıcı**: `cloudflare`, `route53`, `hetzner`, `digitalocean`, `powerdns`, `rfc2136` (BIND/Knot TSIG), `acmedns` ve SSRF korumalı `webhook`.
- **CNAME delegasyonu**: Sağlayıcı profilinde `override_domain` (veya `acmedns` için `fulldomain`) tanımlayıp `hermex-admin dns-records <domain>` çıktısındaki `_acme-challenge.<domain> CNAME` kaydını yayımlayın.
- **Canlı güncelleme**: `hermex-gateway`, `tls_settings`, `acme_dns_providers` ve domain bazlı ayarları yeniden başlatma gerektirmeden 15 saniye içinde okur; üretilen `*.<domain>` sertifikasını tüm posta servislerine (`tls_certs`) yansıtır.

```bash
# Cloudflare DNS-01 sağlayıcı profili ekle (kimlik bilgileri key_secret ile şifrelenir)
sudo hermex-admin create-acme-dns-provider cf-main cloudflare \
  --patterns="*.example.com" \
  --creds-json='{"api_token":"<token>"}' \
  --default

# Sağlayıcıyı canlı doğrula ve ACME'yi DNS-01 + wildcard moduna geçir
sudo hermex-admin test-acme-dns-provider 1
sudo hermex-admin set-tls-mode acme --email=postmaster@example.com --ca-url=https://acme-v02.api.letsencrypt.org/directory --agree-tos --challenge=dns-01 --wildcard=true
sudo hermex-admin reconcile-tls-acme
```

:::danger `/etc/hermex/config.json` dosyasını mutlaka yedekleyin
`/etc/hermex/config.json` dosyası, MariaDB içindeki DKIM private key ve TLS sertifikalarını şifreleyen `key_secret` değerini ve veritabanı parolasını taşır. Bu dosyanın şifreli bir kopyasını sunucu dışında güvenli bir yerde saklayın.
:::

## Sonraki Adım

Sunucunuz ve ilk yönetici hesabınız (`postmaster@example.com`) hazır. Admin Panel üzerinden bir kuruluş, domain ayarları, kullanıcılar, delegate'ler, alias'lar, posta listeleri, toplantı odaları, harici kişiler ve genel klasörler kurmak için **[Hızlı Exchange Kurulumu](./quick-exchange-setup.md)** rehberine geçin.

Birden fazla sunucu ile paylaşımlı MariaDB kümesi kurmak için **[Çoklu Sunucu Kurulumu](./multi-node-install.md)** rehberine geçin. Mevcut bir tek sunucu kurulumunu sonradan çoklu sunucuya çevirmek ve dolu posta kutularını canlı taşımak için **[Tek Sunucudan Çokluya Geçiş](./single-to-multi-node-migration.md)** rehberini kullanın. Aktif-Pasif failover pod'ları ve Expand-and-Contract kesintisiz güncelleme adımları için **[Yüksek Erişilebilirlik, Aktif-Pasif Pod ve Rolling Update](./high-availability-and-rolling-updates.md)** kılavuzunu inceleyin.
