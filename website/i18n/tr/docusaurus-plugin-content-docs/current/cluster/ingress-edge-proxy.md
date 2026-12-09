---
id: ingress-edge-proxy
title: "Giriş Seçeneği 2: hermEX Durumsuz Edge Proxy"
sidebar_label: Durumsuz Edge Proxy Düğümü
sidebar_position: 3
description: cluster_edge_only ayarıyla yerel posta kutusu tutmayan durumsuz DMZ edge proxy düğümleri kurun, firewall ve isteğe bağlı Keepalived VIP ayarlayın.
keywords: [cluster_edge_only, durumsuz mail proxy, DMZ edge düğümü, Keepalived VIP, hermEX kümesi]
---

# Giriş Seçeneği 2: hermEX Durumsuz Edge Proxy (`cluster_edge_only: true`)

Ön katmanda üçüncü parti bir proxy yazılımı yönetmek yerine `/etc/hermex/config.json` içinde `"cluster_edge_only": true` tanımlayarak doğrudan **durumsuz (stateless) hermEX edge proxy düğümleri** kurabilirsiniz. Bu düğüm genel portları (`25`, `80`, `110`, `143`, `443`, `465`, `587`, `993`, `995`, `4190`) dış dünyaya açar, diskte **hiçbir yerel posta kutusu tutmaz** ve gelen tüm istemci oturumları ile SMTP teslimatlarını özel ağ üzerinden asıl sahip backend pod'una (`Pod 0`, `Pod 1`, ... `Pod N`) iletir.

---

## 1. Mimari Özeti

```text
                       İnternet / Kurumsal İstemciler
             SMTP(25/465/587)   IMAP(993)   POP3(995)   HTTPS(443)
                                    |
                     +--------------+--------------+
                     | Keepalived VIP (İsteğe bağlı)|
                     |       203.0.113.50           |
                     +--------------+--------------+
                          /                  \
                         v                    v
          +--------------------+      +--------------------+
          | Edge 1 (DMZ)       |      | Edge 2 (DMZ)       |
          | cluster_edge_only: |      | cluster_edge_only: |
          |   true             |      |   true             |
          | 0 Posta Kutusu     |      | 0 Posta Kutusu     |
          +---------+----------+      +---------+----------+
                    \                           /
                     \ Özel Ağ VLAN 10.0.0.0/24/
            +---------+-----------+-----------+---------+
            v                                           v
   +------------------+                       +------------------+
   | Pod 0 (node_id 0)|                       | Pod 1 (node_id 1)|
   | 10.0.0.10        |                       | 10.0.0.11        |
   | Yerel Kutular    |                       | Yerel Kutular    |
   +--------+---------+                       +--------+---------+
            \                                          /
             +-------------------+--------------------+
                                 v
                     Paylaşımlı MariaDB VIP 10.0.0.5
```

### `cluster_edge_only: true` Modu Nasıl Çalışır?

- `cluster.Router.IsLocal()` içinde `cluster_edge_only: true` iken **hiçbir `node_id` (`0` dahil) yerel sayılmaz**.
- Her protokol daemon'u (`gateway`, `imap`, `pop3`, `sieve`, `mta`) kullanıcının `homeserver` bilgisini MariaDB `users`/`domains` tablolarından okuyup oturumu imzalı dahili mekanizmalarla (HTTP için `X-Hermex-Internal-Auth`, IMAP/POP3/ManageSieve için `X-HERMEX-PROXY` SASL, posta teslimatı için uzak pod köprüsü / SMTP) sahip pod'a aktarır.
- Başlangıçta tüm daemon'lar (`config.Load`), `cluster_edge_only: true` için backend pod'larla eşleşen boş olmayan bir `internal_pod_secret` zorunlu kılar. `hermex-fetchmail` aracının `Pod 0` kilidiyle yarışmaması için üzerinde posta kutusu bulunmayan bir `node_id` (`250`, `251`, ...) kullanın.
- Edge düğümleri posta kutusu barındırmadığı için onları MariaDB `servers` tablosuna **eklemeyin**. `servers` tablosuna yalnızca veri tutan backend pod'lar (`0..255`) eklenir.

---

## 2. Edge Düğümleri İçin Güvenlik Duvarı Portları

| Yön | Port (TCP) | Kaynak / Hedef |
|---|---|---|
| Dışarıdan Edge'e (Genel) | `25`, `80`, `110`, `143`, `443`, `465`, `587`, `993`, `995`, `4190` | İnternet / Kurumsal İstemciler |
| Edge -> Paylaşımlı MariaDB | `3306` | Edge Özel IP (`10.0.0.15`) -> `10.0.0.5` |
| Edge -> Her Backend Pod | `443` (`internal_http_url`), `143` (`internal_imap_addr`), `110` (`internal_pop3_addr`), `4190` (`internal_sieve_addr`), `25` (`internal_smtp_addr`) | Edge Özel IP -> Pod Özel IP'leri (`10.0.0.10`, `10.0.0.11`, ...) |
| `Edge <-> Edge` (isteğe bağlı VIP) | `protocol 112` (VRRP) | `edge-1` (`10.0.0.15`) ile `edge-2` (`10.0.0.16`) arası |

(Edge ve backend pod sunucuları arasında özel VLAN yoksa bu özel trafiği `10.77.0.0/24` gibi şifreli bir WireGuard tüneli üzerinden geçirin.)

:::danger Edge düğümlerinde Admin Panel (`admin_hostname`) erişimini sınırlandırın
`hermex-admin serve` hizmetini yalnızca yönetim pod'unuzda açın veya `admin.example.com` için sıkı IP izin listesi / VPN kullanın. Backend pod'ları dahili küme portlarını yalnızca güvenilir Edge ve küme IP adreslerinden kabul etmelidir.
:::

---

## 3. Adım Adım Edge Düğümü Kurulumu

Aşağıdaki adımları `edge-1` (`10.0.0.15`, genel `203.0.113.20`) ve isteğe bağlı `edge-2` (`10.0.0.16`, genel `203.0.113.21`) üzerinde çalıştırın:

1. Geçici yer tutucu bir alan adı vererek hermEX binary paketini kurun (`--domain` boş bırakılamaz; geçici veriler bir sonraki adımda silinir):
   ```bash
   curl -fsSLO https://raw.githubusercontent.com/KilimcininKorOglu/hermEX/main/install.sh
   chmod +x install.sh
   sudo ./install.sh install --hostname mail.example.com --domain edge1.local --admin-hostname admin.example.com
   ```
2. Edge sunucusundaki servisleri durdurun, kullanılmayan yerel MariaDB servisini kapatın ve oluşan geçici yer tutucu dosyalarını temizleyin:
   ```bash
   sudo systemctl stop hermex.target
   sudo systemctl disable --now mariadb.service
   sudo rm -rf /var/lib/hermex/mail/user/edge1.local /var/lib/hermex/mail/domain/edge1.local /root/hermex-dns-edge1.local.txt
   ```
3. Çalışma zamanı lock/spill yolları için boş `data_dir` dizininin var olduğundan ve saat senkronizasyonunun (`chrony` veya `systemd-timesyncd`) çalıştığından emin olun.
4. `edge-1` üzerindeki `/etc/hermex/config.json` dosyasını, paylaşımlı MariaDB VIP adresini, atanmamış bir `node_id` değerini (`edge-1` için `250`, `edge-2` için `251`) ve `Pod 0` üzerindeki **altı ortak secret değerinin tamamını** içerecek şekilde güncelleyin:
   ```json
   {
     "node_id": 250,
     "cluster_edge_only": true,
     "database_dsn": "hermex:REPLACE_STRONG_DB_PASSWORD@tcp(10.0.0.5:3306)/email?charset=utf8mb4&parseTime=true",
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
     "webmail_secret": "SAME_HEX_SECRET_1",
     "admin_secret": "SAME_HEX_SECRET_2",
     "key_secret": "SAME_HEX_SECRET_3",
     "digest_secret": "SAME_HEX_SECRET_4",
     "notify_secret": "SAME_HEX_SECRET_5",
     "internal_pod_secret": "SAME_HEX_SECRET_6"
   }
   ```
   (Debian/Ubuntu üzerinde `"clamd_addr"` değerinin `unix:///var/run/clamav/clamd.ctl` olduğunu doğrulayın.)
5. Dosya izinlerini düzeltip edge servislerini başlatın:
   ```bash
   sudo chmod 0640 /etc/hermex/config.json
   sudo chown root:hermex /etc/hermex/config.json
   sudo systemctl start hermex.target
   sudo hermex-admin status
   ```

---

## 4. İsteğe Bağlı: İki Edge Düğümü Arasında Keepalived VIP

İki edge sunucusu (`edge-1` ve `edge-2`) çalıştırıyorsanız önlerine ortak genel VIP (`203.0.113.50`) almak için Keepalived kurabilir veya bir bulut L4 load balancer kullanabilirsiniz.

İki edge sunucusunda `/usr/local/bin/check_hermex_edge.sh` betiğini oluşturun (`chmod +x`):

```bash
#!/bin/bash
set -euo pipefail
curl -sf http://127.0.0.1:8710/healthz >/dev/null
curl -sf http://127.0.0.1:8701/healthz >/dev/null
```

`edge-1` üzerinde `/etc/keepalived/keepalived.conf` (`MASTER`, `priority 150`; `edge-2` üzerinde `BACKUP`, `priority 100` ve IP'ler ters):

```text
vrrp_script chk_hermex_edge {
    script "/usr/local/bin/check_hermex_edge.sh"
    interval 2
    fall 2
    rise 2
}

vrrp_instance VI_HERMEX_EDGE {
    state MASTER
    interface eth0
    virtual_router_id 61
    priority 150
    advert_int 1
    unicast_src_ip 203.0.113.20
    unicast_peer {
        203.0.113.21
    }
    authentication {
        auth_type PASS
        auth_pass E7vR3nT8
    }
    virtual_ipaddress {
        203.0.113.50/24 dev eth0
    }
    track_script {
        chk_hermex_edge
    }
}
```

`auth_pass` parolasını en fazla 8 karakter tutun (Keepalived `PASS` doğrulaması daha uzun parolaları sessizce keser), `/etc/sysctl.d/90-vip-bind.conf` içinde `net.ipv4.ip_nonlocal_bind = 1` açın (`sudo sysctl -p`) ve `sudo systemctl enable --now keepalived` çalıştırın.

:::warning Edge düğümleri için giden posta SPF ve PTR uyumu
Edge üzerindeki `hermex-mta` worker'ları da paylaşımlı MariaDB `relay_messages` kuyruğundan giden posta alıp dış MX sunucularına teslim eder. Merkezi bir giden smarthost kullanmıyorsanız (`hermex-admin set-global-gateway`), tüm edge genel IPv4 adreslerini alan adınızın `SPF` kaydına ekleyin ve her edge IP'si için `mail.example.com` `PTR` kaydı tanımlayın; yalnızca backend pod'ları veya ayrı bir smarthost üzerinden çıkış yapacaksanız `hermex-admin set-global-gateway` yapılandırın.
:::

---

## 5. Doğrulama

```bash
# 1. 14 edge hedefinin tamamının Up olduğunu kontrol edin
sudo hermex-admin status

# 2. Edge diskinde hiçbir yerel posta kutusu oluşmadığını doğrulayın
ls -la /var/lib/hermex/mail/user 2>/dev/null || echo "OK: yerel posta kutusu yok"

# 3. Edge düğümünün servers kayıt defterinde olmadığını doğrulayın
sudo hermex-admin list-servers

# 4. Edge IP üzerinden hem Pod 0 hem Pod 1 hesaplarına erişimi doğrulayın
openssl s_client -connect 203.0.113.20:993 -servername mail.example.com -quiet </dev/null
```
