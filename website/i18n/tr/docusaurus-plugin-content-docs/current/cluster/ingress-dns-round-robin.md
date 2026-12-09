---
id: ingress-dns-round-robin
title: "Giriş Seçeneği 1: Doğrudan DNS Round-Robin"
sidebar_label: DNS Round-Robin (Ek Proxy Yok)
sidebar_position: 2
description: Ayrı bir load balancer olmadan çoklu A kaydı, eşit öncelikli MX, SPF, PTR ve BIND 9 zone dosyasıyla çok pod'lu hermEX kümesini yayınlayın.
keywords: [DNS round-robin mail, çoklu MX kurulumu, BIND 9 zone, Cloudflare DNS only, mail SPF]
---

# Giriş Seçeneği 1: Doğrudan DNS Round-Robin (Ön Servis Olmadan)

Her hermEX backend pod'u (`Pod 0`, `Pod 1`, `Pod N`) tam proxy yetenekli yığını (`gateway`, `imap`, `pop3`, `sieve`, `mta`) kendi üzerinde çalıştırır. Bir istemci veya dış posta sunucusu hangi pod'a bağlanırsa bağlansın, o pod MariaDB üzerinden `users.homeserver` ve `domains.homeserver` bilgisini okuyup trafiği asıl sahip pod'a şeffaf biçimde yönlendirir. Bu sayede küçük ve orta ölçekli kümelerde önüne ayrı bir load balancer kurmadan **doğrudan DNS Round-Robin** ile çoklu sunucu çalıştırabilirsiniz.

İstemci DNS cache süresini beklemeden milisaniyeler içinde otomatik sağlık kesintisi istediğinizde **[Durumsuz Edge Proxy Düğümü](./ingress-edge-proxy.md)** veya **[L4 TCP Load Balancer](./ingress-l4-load-balancer.md)** seçeneklerine geçebilirsiniz.

---

## 1. Mimari Özeti

```text
               İnternet / Posta İstemcileri / Dış MTA'lar
     DNS yanıtı A = [203.0.113.10, 203.0.113.11, 203.0.113.12]
     MX önceliği 10 -> mx0, mx1, mx2
                       |                        |
                       v                        v
            +---------------------+  +---------------------+
            | Pod 0 (node_id: 0)  |  | Pod 1 (node_id: 1)  |
            | Genel 203.0.113.10  |  | Genel 203.0.113.11  |
            | Özel 10.0.0.10      |  | Özel 10.0.0.11      |
            +----------+----------+  +----------+----------+
                       \                        /
                        \  Pod Bridge (10.0.0) /
                         +--------------------+
                         | Paylaşımlı MariaDB |
                         +--------------------+
```

---

## 2. Eksiksiz DNS Kayıt Matrisi (2 veya 3 Pod)

Aşağıdaki örnek `example.com` alan adını barındıran 2 pod'lu küme içindir:

- `Pod 0` (`node_id: 0`): genel IP `203.0.113.10`, özel IP `10.0.0.10`
- `Pod 1` (`node_id: 1`): genel IP `203.0.113.11`, özel IP `10.0.0.11`

DNS sağlayıcınızda aşağıdaki kayıtların **tamamını** yayınlayın (acil değişikliklerin hızlı yayılması için TTL değerini `60` ile `300` saniye arasında tutun):

### Altyapı ve Ortak Posta Host Kayıtları

| Tür | Ad | Değer | TTL | Amaç |
|---|---|---|---|---|
| `A` | `mx0` | `203.0.113.10` | `300` | `Pod 0` SMTP host adı (PTR kaydını aşağıdaki modellere göre eşleyin) |
| `A` | `mx1` | `203.0.113.11` | `300` | `Pod 1` SMTP host adı (PTR kaydını aşağıdaki modellere göre eşleyin) |
| `A` | `mail` | `203.0.113.10` | `120` | Webmail, IMAP, POP3, Exchange, DAV için DNS round-robin hedefi 1 |
| `A` | `mail` | `203.0.113.11` | `120` | `mail.example.com` için DNS round-robin hedefi 2 |
| `A` | `admin` | `203.0.113.10` | `300` | Admin Panel adresi (`hermex-admin serve` çalıştıran pod) |
| `CNAME` | `autodiscover` | `mail.example.com` | `300` | Outlook / Exchange Autodiscover |
| `CNAME` | `autoconfig` | `mail.example.com` | `300` | Thunderbird / Autoconfig |
| `CNAME` | `mta-sts` | `mail.example.com` | `300` | MTA-STS HTTPS politika sunucusu |

:::danger Cloudflare üzerinde tüm posta kayıtlarını "DNS only" (gri bulut) tutun
Cloudflare kullanıyorsanız `mx0`, `mx1`, `mail`, `admin`, `autodiscover`, `autoconfig` ve `mta-sts` kayıtlarında proxy özelliğini kapatın (**DNS only**). Turuncu bulut proxy SMTP (`25`, `465`, `587`), IMAP (`143`, `993`), POP3 (`110`, `995`), ManageSieve (`4190`) ve TLS-ALPN-01 ACME trafiğini engeller.
:::

### Alan Adı E-posta Kayıtları (`example.com`)

| Tür | Ad | Değer / Hedef | Öncelik | Amaç |
|---|---|---|---|---|
| `MX` | `@` | `mx0.example.com` | `10` | `Pod 0` için eşit ağırlıklı gelen SMTP hedefi |
| `MX` | `@` | `mx1.example.com` | `10` | `Pod 1` için eşit ağırlıklı gelen SMTP hedefi (dış sunucular otomatik yedekler) |
| `TXT` | `@` | `v=spf1 mx ip4:203.0.113.10 ip4:203.0.113.11 -all` | `n/a` | Giden `hermex-mta` çalıştıran **tüm** pod IP adreslerini yetkilendirir |
| `TXT` | `hermex._domainkey` | *(`hermex-admin dns-records example.com` çıktısından alın)* | `n/a` | DKIM public key (MariaDB + `key_secret` üzerinden tüm pod'larda ortak) |
| `TXT` | `_dmarc` | `v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com` | `n/a` | DMARC politikası ve özet rapor adresi |
| `TXT` | `_mta-sts` | `v=STSv1; id=2026120601` | `n/a` | MTA-STS sürüm kimliği |
| `TXT` | `_smtp._tls` | `v=TLSRPTv1; rua=mailto:postmaster@example.com,https://mail.example.com/tlsrpt` | `n/a` | TLS-RPT rapor hedefleri (e-posta + HTTPS `/tlsrpt`) |
| `SRV` | `_imaps._tcp` | `0 1 993 mail.example.com` | `0` | Implicit-TLS IMAP keşfi |
| `SRV` | `_pop3s._tcp` | `0 1 995 mail.example.com` | `0` | Implicit-TLS POP3 keşfi |
| `SRV` | `_submission._tcp` | `0 1 587 mail.example.com` | `0` | SMTP submission keşfi |
| `SRV` | `_sieve._tcp` | `0 1 4190 mail.example.com` | `0` | ManageSieve keşfi |
| `SRV` | `_jmap._tcp` | `0 1 443 mail.example.com` | `0` | JMAP servis keşfi |
| `SRV` | `_autodiscover._tcp` | `0 1 443 mail.example.com` | `0` | Exchange Autodiscover SRV |
| `SRV` | `_caldavs._tcp` / `_carddavs._tcp` | `0 1 443 mail.example.com` | `0` | CalDAV ve CardDAV SSL servis keşfi |
| `TXT` | `_caldavs._tcp` / `_carddavs._tcp` | `path=/dav` | `n/a` | CalDAV ve CardDAV keşif yolu |

### Yeni VPS Üzerinde Kurulum Öncesi Ağ Kontrolleri

`Pod 1` için yeni DNS kayıtlarını yayınlamadan önce sunucu ve dış sağlayıcı düzeyinde şu ön kontrolleri yapın:

- **Giden TCP `25` portu**: Birçok VPS sağlayıcısı yeni sunucularda giden SMTP (`25`) portunu varsayılan olarak kapatır. `Pod 1` üzerinden doğrudan bağlantıyı (`python3 -c 'import socket; s=socket.create_connection(("gmail-smtp-in.l.google.com", 25), 5); print(s.recv(80))'`) doğrulayın; kapalıysa kullanıcı taşımadan önce sağlayıcıdan açtırın.
- **Dış DNS ve ISP PTR erişimi**: DNS sağlayıcınızda `A`, `MX` ve `TXT` (SPF) kayıtlarını, her VPS sağlayıcınızın ağ panelinde ise reverse DNS (`PTR`) kaydını düzenleyebildiğinizi doğrulayın.
- **WireGuard UDP `51820` portu**: Özel VLAN yerine WireGuard tüneli kullanıyorsanız üst sağlayıcı firewall'unun eşler arası UDP `51820` paketlerini geçirip geçirmediğini kontrol edin.
- **IPv6 (`AAAA`) tutarlılığı**: Yalnızca **tüm** pod'larda çalışan genel IPv6, IPv6 `PTR` ve IPv6 firewall varsa `AAAA` kaydı açın; bir pod bile yalnız IPv4 ise posta host adlarında `AAAA` yayınlamayın.

### Reverse DNS (PTR) Kayıtları (VPS / Bulut Sağlayıcı Paneli)

Her pod'un giden IPv4 adresi `FCrDNS` (`PTR -> A -> aynı IP`) kontrolünden geçmeli ve o pod'un `/etc/hermex/config.json` dosyasındaki `hostname` değeri `PTR` kaydıyla eşleşmelidir:

- **Ayrı `mx0` / `mx1` PTR modeli (Sağlayıcıda IP başına ayrı PTR düzenlenebildiğinde önerilen)**:
  - `203.0.113.10` `PTR` -> `mx0.example.com` (`Pod 0` `config.json` `"hostname": "mx0.example.com"`)
  - `203.0.113.11` `PTR` -> `mx1.example.com` (`Pod 1` `config.json` `"hostname": "mx1.example.com"`)
- **Ortak `mail.example.com` PTR modeli (İki IP'nin `PTR` kaydı zaten `mail.example.com` ise)**:
  - `203.0.113.10` `PTR` -> `mail.example.com` ve `203.0.113.11` `PTR` -> `mail.example.com`
  - Her iki pod `/etc/hermex/config.json` dosyasında `"hostname": "mail.example.com"` değerini koruyun; böylece SMTP `EHLO` banner'ı, çift `A mail.example.com` kaydı ve mevcut `PTR` kayıtları panel değişikliği olmadan birebir eşleşir.

:::warning Her pod'un genel IP adresini SPF içine ekleyin ve PTR uyumunu doğrulayın
Giden posta kuyruğundan (`relay_messages`) teslimat yapan her pod'un `hermex-mta` servisi kendi sunucu IP adresiyle çıkış yapar. Alıcı sunucular bağlanan IP için `PTR` (`rDNS`), `EHLO` adı ve `SPF` kontrolü yapar. `Pod 1` IP adresinin SPF eksikliği veya `config.json` `"hostname"` alanının gerçek `PTR` kaydıyla uyuşmaması e-postaların reddedilmesine yol açar.
:::

---

## 3. Eksiksiz BIND 9 Zone Dosyası Örneği

Yetkili DNS sunucunuzu kendiniz BIND 9 (`named`) üzerinde çalıştırıyorsanız:

```zone
$ORIGIN example.com.
$TTL 300

@       IN SOA  ns1.example.com. hostmaster.example.com. (
                2026120601 ; serial
                3600       ; refresh
                900        ; retry
                1209600    ; expire
                300 )      ; minimum

@       IN NS   ns1.example.com.
@       IN NS   ns2.example.com.

; Pod başına SMTP hedefleri ve eşit öncelikli MX kayıtları
mx0     300 IN A    203.0.113.10
mx1     300 IN A    203.0.113.11
@       300 IN MX   10 mx0.example.com.
@       300 IN MX   10 mx1.example.com.

; İstemci protokolleri için pod'lar arası DNS round-robin
mail    120 IN A    203.0.113.10
mail    120 IN A    203.0.113.11

; Admin hostu (hermex-admin serve çalıştıran Pod 0)
admin   300 IN A    203.0.113.10

autodiscover 300 IN CNAME mail.example.com.
autoconfig   300 IN CNAME mail.example.com.
mta-sts      300 IN CNAME mail.example.com.

@            300 IN TXT "v=spf1 mx ip4:203.0.113.10 ip4:203.0.113.11 -all"
_dmarc       300 IN TXT "v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"
_mta-sts     300 IN TXT "v=STSv1; id=2026120601"
_smtp._tls   300 IN TXT "v=TLSRPTv1; rua=mailto:postmaster@example.com,https://mail.example.com/tlsrpt"

_imaps._tcp        300 IN SRV 0 1 993 mail.example.com.
_pop3s._tcp        300 IN SRV 0 1 995 mail.example.com.
_submission._tcp   300 IN SRV 0 1 587 mail.example.com.
_sieve._tcp        300 IN SRV 0 1 4190 mail.example.com.
_jmap._tcp         300 IN SRV 0 1 443 mail.example.com.
_autodiscover._tcp 300 IN SRV 0 1 443 mail.example.com.
_caldavs._tcp      300 IN SRV 0 1 443 mail.example.com.
_carddavs._tcp     300 IN SRV 0 1 443 mail.example.com.
_caldavs._tcp      300 IN TXT "path=/dav"
_carddavs._tcp     300 IN TXT "path=/dav"
```

---

## 4. Pod'lar Arasında Paylaşımlı ACME Sertifikaları

`Pod 0` veya `Pod 1`, Let's Encrypt sertifikasını TLS-ALPN-01 (`443`) ya da HTTP-01 (`80`) ile yenilediğinde oluşan sertifika ve private key `key_secret` ile şifrelenerek MariaDB içine yazılır. Tüm pod'lar veritabanını her **15 saniyede** bir kontrol ettiği için kullanıcı hangi pod IP adresine düşerse düşsün aynı geçerli TLS sertifikasını alır.

---

## 5. Doğrulama

DNS round-robin kayıtlarının çözüldüğünü ve her pod IP'sinin TLS, IMAP ve SMTP yanıt verdiğini ayrı ayrı test edin:

```bash
# Çoklu A ve MX kayıtlarının döndüğünü doğrulayın
dig +short A mail.example.com
dig +short MX example.com

# Her pod IP adresine doğrudan HTTPS ve IMAPS TLS testi yapın
for ip in 203.0.113.10 203.0.113.11; do
  echo "=== Pod $ip ==="
  curl -sk --resolve mail.example.com:443:"$ip" https://mail.example.com/api/v1/branding
  openssl s_client -connect "$ip":993 -servername mail.example.com </dev/null 2>/dev/null | openssl x509 -noout -subject -dates
done

# hermEX yerleşik DNS kontrolünü çalıştırın
sudo hermex-admin -config /etc/hermex/config.json check-dns example.com
```

### Ne Zaman Load Balancer'a Geçmelisiniz?

DNS Round-Robin, SMTP için (dış sunucular diğer `MX` kaydına otomatik geçer) ve Happy Eyeballs (`RFC 8305`) destekleyen modern tarayıcılar için sorunsuz çalışır. Buna karşılık bir pod kapandığında `A mail.example.com` IP adresini cache'te tutan eski masaüstü IMAP/POP3/ActiveSync istemcileri DNS TTL süresi dolana kadar bekleyebilir. Kesintisiz anlık pod failover gerektiğinde **[Giriş Seçeneği 3: L4 TCP Load Balancer](./ingress-l4-load-balancer.md)** kurulumuna geçin.
