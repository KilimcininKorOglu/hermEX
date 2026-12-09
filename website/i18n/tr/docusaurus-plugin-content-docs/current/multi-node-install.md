---
id: multi-node-install
title: Çoklu Sunucu (Multi-Node) Kurulumu
sidebar_label: Çoklu Sunucu Kurulumu
sidebar_position: 3
description: Paylaşımlı MariaDB 11.8 üzerinde çoklu hermEX pod kümesi kurun, node_id ile ortak secret değerlerini ayarlayın ve çapraz pod teslimatı test edin.
keywords: [çoklu sunucu mail kümesi, hermEX pod, homeserver yönlendirme, MariaDB kümesi, dahili pod köprüsü]
---

# Çoklu Sunucu (Multi-Node) Kurulumu

Bu rehber, sıfırdan **çoklu sunucu (multi-node / multi-pod) hermEX kümesi** kurulumunu ve yapılandırmasını adım adım anlatır. Her sunucuda aynı binary paketini çalıştırır, kontrol durumunu merkezi bir MariaDB kümesinde paylaşır, posta kutularını bağımsız backend pod'lara (`node_id` `0` ile `255` arası) dağıtır ve isterseniz ön katmana durumsuz edge proxy düğümleri (`cluster_edge_only: true`) yerleştirirsiniz.

Tek sunucuda kurulum için **[Tek Sunucu Kurulumu](./install.md)** rehberini kullanın. Mevcut tek sunuculu kurulumu sonradan çoklu pod kümesine dönüştürmek ve dolu posta kutularını canlı taşımak için **[Tek Sunucudan Çokluya Geçiş](./single-to-multi-node-migration.md)** kılavuzunu kullanın. Her pod için DRBD/Pacemaker Aktif-Pasif failover ikilileri ve sıfır/düşük kesintili sürüm yükseltmeleri için bu kurulumdan sonra **[HA ve Rolling Update](./high-availability-and-rolling-updates.md)** kılavuzuna geçin.

---

## 1. Küme Topolojisi ve Düğüm Rolleri

Çoklu sunucu kurulumunda **paylaşımlı veritabanı durumu** ile **yerel SQLite WAL posta kutusu depolaması** birbirinden ayrılır:

```text
                       İnternet / Kurumsal İstemciler
             SMTP(25/465/587)   IMAP(993)   POP3(995)   HTTPS(443)
                                    |
                    +---------------+---------------+
                    |   Edge Load Balancer / VIP    |
                    |  veya Durumsuz Edge Düğümü    |
                    |  (cluster_edge_only: true)    |
                    +---------------+---------------+
                                    |
           +------------------------+------------------------+
           |       Özel Küme Ağı / VLAN (10.0.0.0/24)        |
           v                                                 v
+------------------------+   İmzalı Pod Köprüsü   +------------------------+
| Pod 0 (node_id: 0)     | <====================> | Pod 1 (node_id: 1)     |
| 10.0.0.10              |  /_internal/cluster/   | 10.0.0.11              |
| Yerel /var/lib/hermex  |  /_internal/cluster/pod| Yerel /var/lib/hermex  |
| 14 hermex-* daemon'ı   |                        | 14 hermex-* daemon'ı   |
+-----------+------------+                        +-----------+------------+
            |                                                 |
            +------------------------+------------------------+
                                     |
                                     v
             +-----------------------------------------------+
             | Paylaşımlı MariaDB 11.8 Kümesi (örn. Galera)  |
             | 10.0.0.5:3306 (VIP veya HAProxy)              |
             | Directory, Servers, Relay Spool, ACME, Logs   |
             +-----------------------------------------------+
```

| Rol | `node_id` | `cluster_edge_only` | Posta Kutusu Saklar mı? | Amaç |
|---|---|---|---|---|
| **Pod 0 (Varsayılan Ana Pod)** | `0` | `false` | Evet (yerel `data_dir`) | Varsayılan posta kutularını, `node_id: 0` domain depolarını tutar ve `hermex-admin serve` çalıştırır. |
| **Backend Pod `1..255`** | `1..255` | `false` | Evet (yerel `data_dir`) | Kendi `node_id` değerine atanmış (`users.homeserver` / `domains.homeserver`) posta kutularını saklar. |
| **Durumsuz Edge Düğümü (İsteğe Bağlı)** | `250` (atanmamış ID) | `true` | Hayır | Tüm kullanıcı oturumlarını, HTTPS isteklerini ve posta teslimatlarını ilgili backend pod'a iletir. `hermex-fetchmail` aracının Pod 0 kilidiyle yarışmaması için üzerinde posta kutusu olmayan bir `node_id` (`250`..`255`) verin. |

:::tip Başlangıçta ayrı edge düğümü kurmanız şart değildir
Her backend pod (`Pod 0`, `Pod 1` ve sonraki pod'lar), istemci ve SMTP trafiğini doğrudan kabul eder ve kendi üzerinde olmayan kullanıcıları sahip pod'a şeffaf biçimde iletir. Yalnızca yerel posta kutusu verisi taşımayan ayrı DMZ ön uçları istediğinizde `cluster_edge_only: true` düğümleri ekleyin.
:::

---

## 2. Kurulum Öncesi Gereksinimler ve Firewall Port Matrisi

Komutlara başlamadan önce şu altyapıyı hazırlayın:

- **Paylaşımlı MariaDB 11.8 kümesi**: Tüm düğümlerin erişebileceği bir VIP veya proxy adresi (örneğin `10.0.0.5:3306`); örneğin 3 düğümlü MariaDB Galera veya yönetilen HA MariaDB.
- **İki veya daha fazla Linux sunucu**: Temiz RHEL 9 / AlmaLinux 9 / Rocky Linux 9, Debian 12 veya Ubuntu 22.04 / 24.04 (`amd64` veya `arm64`); her backend pod için en az 4 GB RAM (ClamAV imzaları ve 14 daemon için).
- **Özel küme ağı veya VLAN**: MariaDB, backend pod'lar ve varsa edge düğümleri arasında özel IP bağlantısı (aşağıdaki örneklerde MariaDB `10.0.0.5`, Pod 0 `10.0.0.10`, Pod 1 `10.0.0.11` kullanılmıştır). Özel VLAN sağlamayan bulut sunucularında düğümleri WireGuard tüneli üzerinden (`10.77.0.1` ve `10.77.0.2` gibi) bağlayın.
- **NTP saat eşitlemesi**: İmzalı pod köprüsü istekleri sıkı bir zaman penceresi doğrulaması yaptığı için tüm düğümlerde `chrony` veya `systemd-timesyncd` saatini eşit tutun.

### Genel Portlar (Edge Load Balancer / Ön Düğümler)

| Port (TCP) | Servis | Açıklama |
|---|---|---|
| `25` | SMTP | Sunucular arası gelen posta |
| `465` | SMTPS | Örtük TLS posta gönderimi |
| `587` | SMTP Submission | STARTTLS doğrulamalı posta gönderimi |
| `110`, `995` | POP3 / POP3S | Standart STARTTLS ve örtük TLS POP3 |
| `143`, `993` | IMAP / IMAPS | STARTTLS ve örtük TLS IMAP |
| `80`, `443` | HTTP / HTTPS | Birleşik `gateway` (`webmail`, EWS, ActiveSync, DAV, JMAP, MAPI/HTTP, MTA-STS, ACME) |
| `4190` | ManageSieve | Sunucu tarafı filtre yönetimi |

### Özel Küme Portları (Yalnızca Küme Düğümleri Arasında)

| Port (TCP) | `servers` Alanı / Ayar | Protokol Davranışı |
|---|---|---|
| `3306` | `database_dsn` / `relay_database_dsn` | Paylaşımlı MariaDB kümesi |
| `443` | `internal_http_url` (`--http-url`) | Yönlendirilen web/Exchange isteklerini, `/_internal/cluster/` ve `/_internal/cluster/pod/` yollarını karşılayan Gateway HTTPS |
| `143` | `internal_imap_addr` (`--imap`) | Düz metin + **STARTTLS** IMAP bağlantısı (`--imap` ayarını `993` örtük TLS portuna vermeyin) |
| `110` | `internal_pop3_addr` (`--pop3`) | Düz metin + **STLS** POP3 bağlantısı (`--pop3` ayarını `995` örtük TLS portuna vermeyin) |
| `4190` | `internal_sieve_addr` (`--sieve`) | ManageSieve + **STARTTLS** bağlantısı |
| `25` | `internal_smtp_addr` (`--smtp`) / `--lmtp` | İsteğe bağlı dahili SMTP/LMTP bağlantısı |
| Özel Port (İsteğe Bağlı) | `internal_pod_addr` (`config.json`) | İsteğe bağlı ayrı dahili admin pod köprüsü portu (boşsa Gateway `:443` üzerinden `/_internal/cluster/pod/` sunulur) |

:::danger Özel küme portlarını firewall ile kısıtlayın
TCP `3306` ve dahili pod köprüsü / küme portlarını yalnızca küme düğümleri ve edge load balancer IP'leri arasında açın. MariaDB `3306` portunu kesinlikle internete açmayın ve her pod'un firewall kuralında yalnızca güvenilen küme IP'lerinden gelen dahili bağlantılara izin verin.
:::

---

## 3. Adım 1: Paylaşımlı MariaDB Kümesini Hazırlayın

Henüz yüksek erişilebilir bir MariaDB kümeniz yoksa HAProxy veya MaxScale + Keepalived VIP (`10.0.0.5:3306`) arkasında 3 düğümlü Galera kurulumu için **[Paylaşımlı MariaDB 11.8 Kümesi](./cluster/shared-mariadb-cluster.md)** rehberini izleyin.

Paylaşımlı MariaDB kümeniz üzerinde (`10.0.0.5`), `email` veritabanını ve tüm pod alt ağının (`10.0.0.%`) erişebileceği veritabanı kullanıcısını oluşturun:

```sql
CREATE DATABASE IF NOT EXISTS email
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'hermex'@'10.0.0.%'
  IDENTIFIED BY 'GUCLU_DB_PAROLASI_YAZIN';

GRANT ALL PRIVILEGES ON email.* TO 'hermex'@'10.0.0.%';
FLUSH PRIVILEGES;
```

Yüksek hacimli giden relay kuyruğu I/O yükünü ayırmak isterseniz ayrı bir `email_relay` veritabanı oluşturup `/etc/hermex/config.json` içinde `relay_database_dsn` tanımlayabilirsiniz. `relay_database_dsn` ve `log_database_dsn` alanlarını boş (`""`) bırakırsanız `database_dsn` paylaşılır.

---

## 4. Adım 2: Altı Ortak Küme Secret Değerini Üretin

Kümedeki tüm backend pod'lar ve edge düğümlerinin aşağıdaki altı kriptografik secret değerini birebir paylaşması gerekir. Bu değerleri yönetim makinenizde veya Pod 0 üzerinde tek seferde üretip güvenli biçimde saklayın:

```bash
for key in webmail_secret admin_secret key_secret digest_secret notify_secret internal_pod_secret; do
  printf '"%s": "%s",\n' "$key" "$(openssl rand -hex 32)"
done
```

| Secret | Küme İçindeki İşlevi |
|---|---|
| `webmail_secret` | Webmail `HttpOnly` oturum cookie'lerini imzalar; istemci farklı pod'a gitse bile oturum geçerli kalır. |
| `admin_secret` | Admin Panel oturumlarını ve token'larını imzalar. |
| `key_secret` | MariaDB'de tutulan DKIM private key'lerini, TLS key'lerini ve SRS0 token'larını şifreler (tüm pod'larda aynı olmalıdır). |
| `digest_secret` | `hermex-mta` tarafından üretilen ve `hermex-webmail` tarafından doğrulanan karantina özeti serbest bırakma linklerini imzalar. |
| `notify_secret` | MariaDB üzerinden iletilen push uyandırma olaylarını doğrular. |
| `internal_pod_secret` | Ön katman HTTP yönlendirmelerini, proxy SASL (`X-HERMEX-PROXY`), `/_internal/cluster/` ve `/_internal/cluster/pod/` çağrılarını `HMAC-SHA256` imza, zaman penceresi ve tek kullanımlık nonce ile doğrular. `cluster_edge_only` düğümleri ve tüm çok pod'lu kurulumlar için zorunludur. |

:::warning Örnek yer tutucu değerleri bırakmayın
Herhangi bir secret alanı `REPLACE_WITH_A_LONG_RANDOM_STRING` olarak bırakılırsa veya `cluster_edge_only` `true` iken `internal_pod_secret` boş olursa hermEX servisleri başlamayı reddeder.
:::

---

## 5. Adım 3: Pod 0 (`node_id: 0`) Kurulumu

**Pod 0** (`10.0.0.10`) sunucusuna `root` olarak bağlanın ve binary dosyalarını, ClamAV'ı, firewall kurallarını, `hermex` sistem kullanıcısını ve 14 `systemd` servisini kurmak için standart yükleyiciyi çalıştırın:

```bash
curl -fsSLO https://raw.githubusercontent.com/KilimcininKorOglu/hermEX/main/install.sh
chmod +x install.sh
sudo ./install.sh install --hostname mail.example.com --domain example.com --admin-hostname admin.example.com
```

Ekrana basılan `postmaster@example.com` parolasını ve `/root/hermex-dns-example.txt` DNS kayıtlarını kaydedin.

Pod 0 harici paylaşımlı MariaDB kümesine bağlanacağı için yerel MariaDB servisini kapatıp yapılandırmayı ortak kümeye yönlendirin:

1. Pod 0 üzerinde hermEX servislerini durdurun ve yerel MariaDB servisini devre dışı bırakın:
   ```bash
   sudo systemctl stop hermex.target
   sudo systemctl disable --now mariadb.service
   ```
2. Pod 0 üzerindeki `/etc/hermex/config.json` dosyasını küme ayarlarıyla (`node_id: 0`, ortak `database_dsn` ve Adım 2'de ürettiğiniz altı secret) güncelleyin. Dosya iznini `0640`, sahibini `root:hermex` olarak koruyun:

```json
{
  "node_id": 0,
  "cluster_edge_only": false,
  "database_dsn": "hermex:GUCLU_DB_PAROLASI_YAZIN@tcp(10.0.0.5:3306)/email?charset=utf8mb4&parseTime=true",
  "relay_database_dsn": "",
  "log_database_dsn": "",
  "data_dir": "/var/lib/hermex/mail",
  "hostname": "mail.example.com",
  "admin_hostname": "admin.example.com",
  "tls_cert": "/etc/hermex/tls/cert.pem",
  "tls_key": "/etc/hermex/tls/key.pem",
  "smtp_addr": ":25",
  "smtps_addr": ":465",
  "submission_addr": ":587",
  "pop3_addr": ":110",
  "pop3s_addr": ":995",
  "imap_addr": ":143",
  "imaps_addr": ":993",
  "sieve_addr": ":4190",
  "gateway_addr": ":443",
  "gateway_http_addr": ":80",
  "webmail_addr": "127.0.0.1:8601",
  "dav_addr": "127.0.0.1:8602",
  "activesync_addr": "127.0.0.1:8603",
  "ews_addr": "127.0.0.1:8604",
  "mapi_addr": "127.0.0.1:8605",
  "mta_http_addr": "127.0.0.1:8606",
  "notify_addr": "127.0.0.1:8607",
  "admin_addr": "127.0.0.1:8608",
  "jmap_addr": "127.0.0.1:8609",
  "gateway_backend_webmail": "https://127.0.0.1:8601",
  "gateway_backend_dav": "https://127.0.0.1:8602",
  "gateway_backend_activesync": "https://127.0.0.1:8603",
  "gateway_backend_ews": "https://127.0.0.1:8604",
  "gateway_backend_mapi": "https://127.0.0.1:8605",
  "gateway_backend_mta": "https://127.0.0.1:8606",
  "gateway_backend_admin": "https://127.0.0.1:8608",
  "gateway_backend_jmap": "https://127.0.0.1:8609",
  "notify_url": "https://127.0.0.1:8607",
  "webmail_dist": "/opt/hermex/current/webmail",
  "acme_storage": "/var/lib/hermex/acme",
  "log_spill_dir": "/var/lib/hermex/spill",
  "clamd_addr": "unix:///run/clamd.scan/clamd.sock",
  "health_addrs": {
    "mta": "127.0.0.1:8701",
    "imap": "127.0.0.1:8702",
    "pop3": "127.0.0.1:8703",
    "webmail": "127.0.0.1:8704",
    "dav": "127.0.0.1:8705",
    "activesync": "127.0.0.1:8706",
    "ews": "127.0.0.1:8707",
    "mapi": "127.0.0.1:8708",
    "notify": "127.0.0.1:8709",
    "gateway": "127.0.0.1:8710",
    "admin": "127.0.0.1:8711",
    "fetchmail": "127.0.0.1:8712",
    "sieve": "127.0.0.1:8713",
    "jmap": "127.0.0.1:8714"
  },
  "webmail_secret": "ORTAK_HEX_SECRET_1",
  "admin_secret": "ORTAK_HEX_SECRET_2",
  "key_secret": "ORTAK_HEX_SECRET_3",
  "digest_secret": "ORTAK_HEX_SECRET_4",
  "notify_secret": "ORTAK_HEX_SECRET_5",
  "internal_pod_secret": "ORTAK_HEX_SECRET_6"
}
```

:::note Dağıtıma göre `clamd_addr` socket yolunu kontrol edin
RHEL, AlmaLinux ve Rocky 9 sistemlerinde ClamAV `unix:///run/clamd.scan/clamd.sock`, Debian 12 ve Ubuntu 22.04/24.04 sistemlerinde ise `unix:///run/clamav/clamd.ctl` yolunu dinler. `/etc/hermex/config.json` dosyasını değiştirmeden önce `install.sh` tarafından yazılan `clamd_addr` değerini kontrol edin.
:::

3. Ortak MariaDB şemasını uygulayın, ilk domain ve `postmaster` hesabını ortak veritabanında oluşturun, Pod 0 servislerini başlatın ve sağlığını doğrulayın:
   ```bash
   sudo chown root:hermex /etc/hermex/config.json
   sudo chmod 0640 /etc/hermex/config.json
   sudo hermex-admin ensure-schema
   sudo hermex-admin create-domain example.com
   sudo hermex-admin create-user postmaster@example.com 'GUCLU_POSTMASTER_PAROLASI' --name="Postmaster"
   sudo hermex-admin grant-admin postmaster@example.com system
   sudo hermex-admin provision-mailboxes
   sudo systemctl start hermex.target
   sudo hermex-admin status
   ```

Pod 1 kurulumuna geçmeden önce tüm hedeflerin `Up` durumda olduğunu doğrulayın.

---

## 6. Adım 4: Ek Backend Pod'ları Kurun (`node_id: 1..255`)

**Pod 1** (`10.0.0.11`) sunucusuna `root` olarak bağlanın.

1. Geçici bir yer tutucu alan adıyla `install.sh` yükleyicisini çalıştırın (`--domain` boş bırakılamaz; ortak MariaDB kümesine bağlandıktan sonra bu yerel kayıt kullanılmaz):
   ```bash
   curl -fsSLO https://raw.githubusercontent.com/KilimcininKorOglu/hermEX/main/install.sh
   chmod +x install.sh
   sudo ./install.sh install --hostname mail.example.com --domain pod1.local --admin-hostname admin.example.com
   ```
2. Pod 1 üzerinde hermEX servislerini durdurun, kullanılmayan yerel MariaDB servisini kapatın ve kurulum sırasında oluşan geçici yer tutucu alan adı dosyalarını silin:
   ```bash
   sudo systemctl stop hermex.target
   sudo systemctl disable --now mariadb.service
   sudo rm -rf /var/lib/hermex/mail/user/pod1.local /var/lib/hermex/mail/domain/pod1.local /root/hermex-dns-pod1.local.txt
   ```
3. Pod 0 üzerindeki `/etc/hermex/config.json` dosyasını Pod 1 sunucusuna kopyalayın (`0640 root:hermex` izinlerini koruyarak) ve **yalnızca** şu alanları değiştirin:
   - `"node_id": 1` (her backend pod için `0` ile `255` arasında benzersiz bir tamsayı verilmelidir).
   - Gateway `:443` yerine ayrı bir dahili köprü portu kullanacaksanız `"internal_pod_addr"` alanını ayarlayın.
   - İleride posta kutusu taşıma veya dengeleme yapılabilmesi için `"data_dir"` (ve varsa `"data_partitions"`) yollarını aynı tutun; ancak her pod kendi yerel diskini kullanmalıdır (NFS, CIFS veya paylaşımlı ağ diski bağlamayın).
4. Pod 1 servislerini başlatın ve kontrol edin:
   ```bash
   sudo chmod 0640 /etc/hermex/config.json
   sudo chown root:hermex /etc/hermex/config.json
   sudo systemctl start hermex.target
   sudo hermex-admin status
   ```

5. Aynı adımları Pod 2 (`node_id: 2`), Pod 3 (`node_id: 3`) ve sonraki pod'lar için tekrarlayın. Arka plan işçileri (zamanlanmış gönderim, karantina özeti, silinmiş öğe temizliği, push poller ve fetchmail) otomatik olarak yalnızca kendi `node_id` değerine ait posta kutularını işler.

---

## 7. Adım 5 (İsteğe Bağlı): Durumsuz Edge Düğümleri Kurun (`cluster_edge_only: true`)

Üzerinde **hiç yerel posta kutusu tutmayan** ve `node_id: 0` dahil tüm hesapları backend pod'lara yönlendiren ayrı DMZ ön uç düğümleri kurmak isterseniz (tam yapılandırma, güvenlik duvarı ve Keepalived VIP adımları için **[Durumsuz Edge Proxy Düğümü](./cluster/ingress-edge-proxy.md)** rehberine bakın):

1. Edge düğümü üzerinde yukarıdaki kurulum adımlarını uygulayıp yerel MariaDB servisini kapatın.
2. Edge düğümünün `/etc/hermex/config.json` dosyasında şu alanları ayarlayın:
   ```json
   {
     "node_id": 250,
     "cluster_edge_only": true,
     "database_dsn": "hermex:GUCLU_DB_PAROLASI_YAZIN@tcp(10.0.0.5:3306)/email?charset=utf8mb4&parseTime=true",
     "data_dir": "/var/lib/hermex/mail",
     "internal_pod_secret": "ORTAK_HEX_SECRET_6"
   }
   ```
   `hermex-fetchmail` sürecinin Pod 0 kilidiyle çakışmaması için posta kutusu atanmamış bir `node_id` (`250`..`255`) verin, altı secret değerinin tamamını Pod 0 ile birebir aynı bırakın ve `data_dir` dizininin yerel olarak var olduğundan emin olun.
3. Firewall üzerinde edge düğümünün IP adresinden her backend pod'un `internal_http_url` (`443`), `internal_imap_addr` (`143`), `internal_pop3_addr` (`110`), `internal_sieve_addr` (`4190`) ve `internal_smtp_addr` (`25`) portlarına izin verin.

---

## 8. Adım 6: Pod'ları `servers` Kayıt Defterine Ekleyin

Her daemon MariaDB içindeki `servers` tablosunu **15 saniyede bir** canlı olarak yeniler (ayrıca cache miss durumlarında bekleme süresi sonunda yeniler); yeniden başlatma gerekmez.

Pod 0 üzerinde (veya ortak MariaDB'ye bağlı herhangi bir yönetici düğümde) şu komutları çalıştırın:

```bash
# Pod 0 kaydını güncelle (varsayılan ana pod)
sudo hermex-admin update-server 0 \
  --name=pod-0 \
  --hostname=pod0.internal \
  --http-url=https://10.0.0.10:443 \
  --imap=10.0.0.10:143 \
  --pop3=10.0.0.10:110 \
  --sieve=10.0.0.10:4190 \
  --smtp=10.0.0.10:25 \
  --default=on \
  --enabled=on \
  --weight=100

# Pod 1 kaydını ekle
sudo hermex-admin create-server 1 pod-1 \
  --hostname=pod1.internal \
  --http-url=https://10.0.0.11:443 \
  --imap=10.0.0.11:143 \
  --pop3=10.0.0.11:110 \
  --sieve=10.0.0.11:4190 \
  --smtp=10.0.0.11:25 \
  --default=off \
  --enabled=on \
  --weight=100 \
  --notes="backend pod 1"
```

Kayıtlı küme düğümlerini doğrulayın:

```bash
sudo hermex-admin list-servers
sudo hermex-admin show-server 1
```

Aynı kayıt defterini şu iki arayüzden de yönetebilirsiniz:

- **Admin Panel UI**: **Sistem -> Sunucular** (**System -> Servers**) ekranından sunucu ekleyebilir, düzenleyebilir, devre dışı bırakabilir veya silebilirsiniz.
- **MCP Araçları**: `list_servers`, `show_server`, `create_server`, `update_server` ve `delete_server` araçlarını kullanabilirsiniz.

:::info Kayıt defteri kuralları
- Geçerli `node_id` aralığı `0` ile `255` arasındadır.
- Ana düğüm `0` silinemez; ayrıca `domains.homeserver` veya `users.homeserver` tarafından kullanılan bir sunucu kaydı referanslar kaldırılmadan silinemez.
- Bakım yapacağınız pod'u trafik dışında bırakmak için `--enabled=off` (veya Admin Panel üzerinden **Enabled** kutusunu kapatma) kullanın.
:::

---

## 9. Adım 7: Domain ve Kullanıcıları Pod'lara Atayın (`homeserver`)

Yeni oluşturulan kullanıcılar aksi belirtilmedikçe alan adının `homeserver` değerini miras alır.

### Alan Adının Varsayılan Pod'unu Belirleyin

Alan adındaki yeni hesaplar ve alan adının Public Folder deposu atanan `homeserver` üzerinde barınır:

```bash
# Yöntem 1: Özel komut
sudo hermex-admin set-domain-homeserver example.com 1

# Yöntem 2: update-domain üzerinden
sudo hermex-admin update-domain example.com --homeserver=1
```

Admin Panel üzerinde **Dizin -> Alan Adları -> `<domain>` -> Genel** ekranında **Varsayılan ana sunucu** (**Default homeserver**) seçeneğini kullanabilirsiniz.

### Kullanıcıları Belirli Pod'lara Oluşturun veya Atayın

```bash
# Alice hesabını Pod 0 üzerinde oluştur (alan adı varsayılanını geçersiz kıl)
sudo hermex-admin create-user alice@example.com 'GucluParola!Alice1' --name="Alice Kaya" --homeserver=0

# Bob hesabını Pod 1 üzerinde oluştur
sudo hermex-admin create-user bob@example.com 'GucluParola!Bob1' --name="Bob Demir" --homeserver=1

# Posta kutularını hazırla (uzak pod'lar imzalı pod köprüsü üzerinden oluşturulur)
sudo hermex-admin provision-mailboxes
```

Bir hesabın `homeserver` bilgisini CLI veya Admin Panel ile değiştirmek için:

```bash
sudo hermex-admin update-user bob@example.com --homeserver=1
```

Admin Panel üzerinde **Dizin -> Kullanıcılar -> `<user>` -> Ana sunucu** (**Homeserver**) alanını kullanabilirsiniz.

:::danger İçinde posta bulunan aktif bir kullanıcının `homeserver` değerini veriyi taşımadan değiştirmeyin
`users.homeserver` alanını değiştirmek trafiği hemen yeni pod'a yönlendirir. Bu değişikliği yalnızca ilk teslimat öncesi boş hesaplarda yapın ya da dolu posta kutusunu güvenli biçimde taşımak için **[Tek Sunucudan Çokluya Geçiş](./single-to-multi-node-migration.md)** rehberinde anlatılan canlı `pod_move` yöntemini (Admin Panel, REST `POST /admin/migrations/pod-move`, CLI `hermex-admin move-mailbox` veya MCP `move_mailbox`) kullanın.
:::

---

## 10. Adım 8: Ön Katman Load Balancing, DNS ve Paylaşımlı TLS (ACME)

Yüksek erişilebilirlik hedefinize göre üç eksiksiz giriş rehberinden birini seçin: **[DNS Round-Robin (Ek Proxy Yok)](./cluster/ingress-dns-round-robin.md)**, **[Durumsuz Edge Proxy Düğümü](./cluster/ingress-edge-proxy.md)** (`cluster_edge_only: true`) veya **[L4 TCP Load Balancer](./cluster/ingress-l4-load-balancer.md)** (HAProxy, Envoy, Keepalived VIP veya Bulut LB).

Genel DNS kayıtlarını (`mail.example.com`, `admin.example.com`, `autodiscover.example.com`, `autoconfig.example.com`, `mta-sts.example.com` ve MX kayıtları) ön katman load balancer VIP adresinize (HAProxy, Envoy, Keepalived veya round-robin edge düğümleri) yönlendirin.

- **Layer-4 TCP Passthrough Önerilir**: Gateway'in TLS-ALPN-01 ACME (`443`), SNI sertifika eşlemesi ve protokol başlıklarını doğrudan yönetebilmesi için TCP `443`, `80`, `25`, `465`, `587`, `143`, `993`, `110`, `995` ve `4190` portlarını L4 passthrough olarak iletin.
- **Paylaşımlı ACME Sertifikaları**: Let's Encrypt sertifikaları ve anahtarları MariaDB içinde (`key_secret` ile şifreli) saklandığı için ACME doğrulamasını tamamlayan düğümün aldığı sertifikayı tüm pod ve edge düğümleri 15 saniyelik yenileme döngüsünde otomatik olarak kullanır.
- **Cloudflare Kuralı**: SMTP, IMAPS, POP3S ve TLS-ALPN-01 bağlantılarının kesilmemesi için tüm e-posta alt alan adlarında Cloudflare proxy ayarını **DNS only** (gri bulut) olarak tutun.

---

## 11. Adım 9: Küme Genelinde Admin İşlemleri ve Yedekleme

`servers` kayıtları ve `internal_pod_secret` tanımlandığında küme genelindeki bakım komutları otomatik yönlenir:

- **Tek kullanıcı CLI ve Admin Panel işlemleri**: `check-mailbox alice@example.com`, `move-mail`, karantina listeleme/serbest bırakma/silme, posta kutusu deposu sekmeleri, `backup-mail alice@example.com /var/lib/hermex/backup/alice` ve MBOX/PST export ve import işlemleri `/_internal/cluster/pod/` üzerinden ilgili pod'a iletilir.
- **Tüm pod'lara yayılan komutlar**:
  ```bash
  # Etkin tüm pod'lardaki bütün posta kutularını denetle
  sudo hermex-admin check-mailbox all

  # Tüm pod'ların posta kutusu yedeğini stream olarak al (pod-0.tar.gz, pod-1.tar.gz, ...)
  sudo hermex-admin backup-mail all /var/lib/hermex/backup/cluster-mail

  # Tüm pod'lardan Bayes token'larını toplayıp ortak modeli eğit
  sudo hermex-admin retrain-bayes
  ```
- **Dosya sistemi izni notu (`hermex` privilege drop)**: `hermex-admin` `root` olarak çalıştırılsa bile komutları `hermex` servis kullanıcısına düşerek yürütür. Bu nedenle yerel `backup-mail` ve `backup-db` çıktılarını `/root/` veya yetkisiz `/var/backups/` yerine `hermex:hermex` sahipliğindeki `/var/lib/hermex/backup/` altına yazın.
- **Küme başına tek veritabanı yedeği**: Bir yönetici düğümden `sudo hermex-admin backup-db` çalıştırın ve `/etc/hermex/config.json` dosyasını sunucu dışında güvenli biçimde yedekleyin.

---

## 12. Adım 10: Uçtan Uca Küme Doğrulama Kontrol Listesi

Üretim alan adlarını taşımadan önce aşağıdaki kontrolleri sırayla tamamlayın:

1. **Her düğümde daemon sağlığı**: Pod 0, Pod 1 ve varsa edge düğümlerinde `sudo hermex-admin status` çalıştırıp 14 hedefin tamamının aynı sürümle `Up` olduğunu doğrulayın.
2. **Sunucu kayıt defteri kontrolü**: `sudo hermex-admin list-servers` çıktısında her pod'un `enabled=true` ve doğru dahili adreslere (`--http-url`, `--imap`, `--pop3`, `--sieve`, `--smtp`) sahip olduğunu görün.
3. **İmzalı pod köprüsü güvenlik kontrolü (`403` beklenir)**: Yetkisiz veya imzasız isteklerin `403 Forbidden` ile reddedildiğini test edin:
   ```bash
   curl -sk -o /dev/null -w '%{http_code}\n' -X POST https://mail.example.com/_internal/cluster/pod/photo
   curl -sk -o /dev/null -w '%{http_code}\n' -X POST https://mail.example.com/_internal/cluster/deliver
   ```
   İki komut da `403` döndürmelidir.
4. **Pod'lar arası posta akışı**: `alice@example.com` (Pod 0) hesabından `bob@example.com` (Pod 1) hesabına e-posta gönderip iletinin Bob'un Gelen Kutusu'na düştüğünü doğrulayın.
5. **Çapraz pod ön katman proxy kontrolü**: Pod 1 üzerinde yaşayan `bob@example.com` hesabıyla **Pod 0'ın adresine** IMAP (`993`), POP3 (`995`), ManageSieve (`4190`) ve Webmail (`https://mail.example.com`) üzerinden bağlanıp oturum açma, klasör listeleme ve ileti okuma işlemlerinin sorunsuz çalıştığını doğrulayın.
6. **Çapraz pod yetki ve paylaşım kontrolü**: `bob@example.com` hesabına `alice@example.com` için delegate ve Send-As yetkisi verin, Bob'un Webmail oturumundan Alice adına ileti gönderip Sent-Copy kopyasının Pod 0 üzerindeki Alice'in Gönderilmiş Öğeler klasörüne yazıldığını ve alan adı Public Folder klasörünün her iki kullanıcı tarafından da göründüğünü kontrol edin.
7. **Küme bakım testi**: `sudo hermex-admin check-mailbox all` komutunun Pod 0 ve Pod 1 hesaplarını hatasız doğruladığını teyit edin ve test amaçlı oluşturduğunuz geçici hesapları temizleyin.

## Sonraki Adım

Organizasyon, marka ayarları, dağıtım listeleri, toplantı odaları, delegate'ler ve genel klasörleri yapılandırmak için **[Hızlı Exchange Kurulumu](./quick-exchange-setup.md)** rehberini inceleyin; ardından pod başına DRBD/Pacemaker Aktif-Pasif failover ve kesintisiz yükseltme için **[HA ve Rolling Update](./high-availability-and-rolling-updates.md)** kılavuzuna geçin.
