---
id: single-to-multi-node-migration
title: Tek Sunucudan Çoklu Sunucuya Geçiş
sidebar_label: Tek Sunucudan Çokluya Geçiş
sidebar_position: 4
description: Çalışan tek sunuculu hermEX kurulumunu çoklu pod kümesine dönüştürün ve dolu posta kutularını Web UI, CLI, REST veya MCP ile pod'lar arasında canlı taşıyın.
keywords: [tek sunucudan çokluya geçiş, canlı posta kutusu taşıma, pod_move, move-mailbox CLI, hermEX ölçekleme]
---

# Tek Sunucudan Çoklu Sunucuya (Multi-Node) Geçiş Rehberi

Bu rehber, tek sunucu üzerinde çalışan canlı bir hermEX kurulumunu sıfırdan kurulum yapmadan ve posta kutusu verisi kaybetmeden çoklu pod kümesine nasıl dönüştüreceğinizi adım adım anlatır. Mevcut sunucuyu `Pod 0` rolüne geçirir, MariaDB veritabanını küme erişimine açar veya yüksek erişilebilir bir MariaDB kümesine taşırsınız; yeni backend pod'larını (`Pod 1` ve sonrası) eklersiniz; tüm pod'ları **Canlı durum** ekranından izlersiniz ve dolu posta kutularını pod'lar arasında canlı taşırsınız.

Sıfırdan çoklu pod küme kurulumu için **[Çoklu Sunucu Kurulumu](./multi-node-install.md)** rehberini kullanın. Pod başına DRBD/Pacemaker Aktif-Pasif failover ikilileri ve rolling update adımları için **[HA ve Rolling Update](./high-availability-and-rolling-updates.md)** kılavuzunu inceleyin.

---

## 1. Dönüşüm Mimarisi Nasıl Çalışır?

Tek sunuculu bir kurulumda kullanılan binary paketi, veritabanı şeması ve `/etc/hermex/config.json` yapısı çoklu sunucu mimarisiyle aynıdır:

| Bileşen | Geçiş Öncesi (Tek Sunucu) | Geçiş Sonrası (Çoklu Pod Kümesi) |
|---|---|---|
| Mevcut sunucu rolü | Varsayılan `node_id: 0`, yerel MariaDB + yerel `data_dir` | Açık `Pod 0` (`node_id: 0`), `servers` kaydında ID `0` |
| Dizin ve relay durumu | `127.0.0.1:3306` üzerinde yerel MariaDB | Tüm pod'ların erişebildiği ortak MariaDB (özel ağda açılmış yerel DB veya HA MariaDB VIP) |
| Pod köprüsü | Kapalı (`internal_pod_secret` boş) | Tüm pod'larda ortak `internal_pod_secret` ve isteğe bağlı `internal_pod_addr` ile etkin |
| Posta kutusu yerleşimi | Tüm hesaplar tek sunucuda | `users.homeserver` ve `domains.homeserver` ile bölünür, pod'lar arası canlı taşınır |

---

## 2. Adım 1: Dizin, Secret ve Posta Kutusu Yedeği Alın

Veritabanı veya ağ ayarlarını değiştirmeden önce mevcut sunucudan eksiksiz yedek alın:

```bash
# 1. MariaDB dizin, relay kuyruğu ve audit zincirini yedekleyin
sudo hermex-admin backup-db --output=/var/lib/hermex/backup/precluster-db.sql.gz

# 2. /etc/hermex/config.json dosyasını (key_secret ve tüm secret değerlerini taşır) sunucu dışına kopyalayın
sudo cp /etc/hermex/config.json /root/config.json.precluster
sudo chmod 600 /root/config.json.precluster

# 3. İsteğe bağlı tam posta kutusu yedeği alın (hermex kullanıcısı tarafından /var/lib/hermex/backup/ altına yazılır)
sudo hermex-admin backup-mail all /var/lib/hermex/backup/precluster-mail
```

Başlamadan önce 14 `hermex-*` servisinin ve hedeflerin `Up` durumda olduğunu doğrulayın:

```bash
sudo hermex-admin -config /etc/hermex/config.json status
```

---

## 3. Adım 2: MariaDB Veritabanını Küme Erişimine Taşıyın veya Açın

Veritabanını geçici olarak `Pod 0` üzerinde tutmak ya da doğrudan harici bir HA MariaDB kümesine taşımak için aşağıdaki iki yöntemden birini uygulayın:

### Seçenek A: Veritabanını Harici HA MariaDB Kümesine Taşımak (Üretim İçin Önerilen)

1. **[Paylaşımlı MariaDB 11.8 Kümesi](./cluster/shared-mariadb-cluster.md)** rehberindeki adımları izleyerek özel bir VIP arkasında (örneğin `10.0.0.5:3306`) 3 düğümlü bir MariaDB 11.8 Galera kümesi veya yönetilen HA MariaDB kurun.
2. `email` veritabanını oluşturun ve küme veritabanı kullanıcısına yalnızca özel alt ağdan (`10.0.0.0/24`) erişim yetkisi verin.
3. Tüm değişimleri eksiksiz aktarmak için `Pod 0` üzerindeki `hermex-*` servislerini kısa süre durdurun, `mariadb-dump` (eski `mysqldump` adıyla symlink'lidir) ile son dump dosyasını alın ve `mariadb` komutuyla yeni kümeye aktarın:
   ```bash
   sudo systemctl stop hermex.target
   mariadb-dump --single-transaction --routines --triggers email > /root/final-email.sql
   mariadb -h 10.0.0.5 -u hermex -p email < /root/final-email.sql
   ```
4. `Pod 0` `/etc/hermex/config.json` içindeki `database_dsn` değerini (ve ayrıldıysa `relay_database_dsn` değerini) `10.0.0.5:3306` gösterecek şekilde güncelleyin.

### Seçenek B: Pod 0 Üzerindeki MariaDB'yi Özel Küme Ağına Açmak

İkinci uygulama pod'unu hemen ekleyip veritabanı ayrımını daha sonra yapacaksanız:

1. `Pod 0` üzerindeki MariaDB yapılandırmasında (`/etc/my.cnf.d/99-hermex-cluster.cnf` veya `/etc/mysql/mariadb.conf.d/99-hermex.cnf`) `bind-address = 10.0.0.10,127.0.0.1` tanımlayarak veritabanını özel küme IP adresine bağlayın.
2. Veritabanı kullanıcısına yalnızca özel küme alt ağından (`10.0.0.0/24`) izin verin ve TCP `3306` portunu firewall üzerinden yalnız küme pod IP adreslerine açın.
3. `Pod 0` ve sonraki pod'larda `database_dsn` adresini `10.0.0.10:3306` olarak ayarlayın.

#### Özel VLAN Yoksa: WireGuard Tüneli (`wg0`) Kurun

Sunucular arasında özel VLAN yoksa yalnızca iki sunucu arasında şifreli WireGuard ağı (`Pod 0` `10.77.0.1/24`, `Pod 1` `10.77.0.2/24`) oluşturun:

1. İki sunucuya `epel-release` ve `wireguard-tools` (RHEL/AlmaLinux/Rocky 9) veya `wireguard` (Debian/Ubuntu) kurup `umask 077` ile anahtar çifti üretin.
2. `/etc/wireguard/wg0.conf` (`0600`) içine `ListenPort = 51820`, karşı düğüm için `AllowedIPs = 10.77.0.2/32` (`Pod 0`) ve `10.77.0.1/32` (`Pod 1`) ile `PersistentKeepalive = 25` ekleyin.
3. `firewalld` `public` zone üzerinde UDP `51820` portunu yalnızca karşı sunucunun genel IP adresiyle sınırlandırın, `wg0` arayüzünü `trusted` zone'a ekleyin ve MariaDB `bind-address` değerini `10.77.0.1,127.0.0.1` yapın.

### Seçenek C: 2 Sunuculu Birleşik Model (`Pod 0` Primary + `Pod 1` GTID Salt-Okunur Replica)

Elinizde yalnızca iki sunucu varsa ve 3. bir quorum hakem düğümü (`garbd`) eklemiyorsanız otomatik veritabanı promote etmeyin. Yalnız iki düğümlü sistemde geçici bir ağ kopması `Pod 0` çökmesinden ayırt edilemez; otomatik devralma **split-brain** (iki aktif yazıcının veri tabanını ikiye bölmesi) riskine yol açar. Bunun yerine:

1. Her iki pod'u da `Pod 0` MariaDB (`10.77.0.1:3306`) üzerinden aktif çalıştırın; DNS Round-Robin, çapraz pod proxy ve canlı `pod_move` tam çalışır.
2. `Pod 1` üzerindeki yerel MariaDB (`127.0.0.1:3306`) örneğini asenkron **GTID salt-okunur replica** (`server-id = 2`, `read_only = ON`, `MASTER_USE_GTID=slave_pos`) olarak çalıştırın. Ayrıntılı kurulum ve manuel promote adımları için **[Paylaşımlı MariaDB 11.8 Kümesi](./cluster/shared-mariadb-cluster.md)** rehberine bakın.
3. `Pod 0` gerçekten donanımsal olarak erişilmez duruma düşerse depodaki `scripts/promote-mariadb.sh` (`/root/promote-mariadb.sh`) betiğini çalıştırın (varsayılan modu dry-run'dır; uygulamak için `--apply`, `Pod 0` hâlâ erişilebilirken test etmek için `--force` verin). Betik `STOP SLAVE; RESET SLAVE ALL; SET GLOBAL read_only = OFF;` çalıştırır, `/etc/my.cnf.d/99-hermex-replica.cnf` içinde `read_only = OFF` yapar, `Pod 1` `database_dsn` adresini `127.0.0.1:3306` olarak günceller ve `hermex.target` servisini yeniden başlatır.

:::danger MariaDB TCP `3306` portunu asla genel internete açmayın
`firewalld`, `ufw` veya bulut güvenlik gruplarında `3306` portunu yalnızca hermEX kümesindeki pod IP adresleri veya WireGuard tüneli ile sınırlandırın.
:::

---

## 4. Adım 3: Pod 0 Üzerinde Çoklu Pod Secret ve `node_id: 0` Ayarlarını Etkinleştirin

Mevcut sunucudaki `/etc/hermex/config.json` dosyasını düzenleyerek açıkça `Pod 0` konumuna getirin:

1. 32 byte uzunluğunda hex bir `internal_pod_secret` üretin:
   ```bash
   openssl rand -hex 32
   ```
2. `/etc/hermex/config.json` içine `node_id`, `internal_pod_secret` ve isteğe bağlı `internal_pod_addr` ekleyin (`/_internal/cluster/pod/` çağrılarını Gateway `:443` üzerinden geçirecekseniz `internal_pod_addr` alanını boş bırakın veya silin):
   ```json
   {
     "node_id": 0,
     "cluster_edge_only": false,
     "database_dsn": "hermex:DB_PASS@tcp(10.0.0.5:3306)/email?charset=utf8mb4&parseTime=true",
     "relay_database_dsn": "",
     "internal_pod_secret": "BURAYA_64_HEX_KARAKTER_YAZIN",
     "internal_pod_addr": ":8443"
   }
   ```
   Mevcut `webmail_secret`, `admin_secret`, `key_secret`, `digest_secret` ve `notify_secret` değerlerini kesinlikle değiştirmeyin.
3. Şema uyumluluğunu doğrulayıp `Pod 0` servislerini yeniden başlatın:
   ```bash
   sudo hermex-admin -config /etc/hermex/config.json ensure-schema
   sudo systemctl restart hermex.target
   sudo hermex-admin -config /etc/hermex/config.json status
   ```

:::note Özel `internal_pod_addr` ve gateway `443` kullanımı
`internal_pod_addr` (örneğin `10.0.0.10:8443`) ayarlandığında pod'lar arası admin ve sağlık köprüsü doğrudan bu özel port üzerinden konuşur. Boş bırakılırsa gateway `443` üzerindeki `internal_http_url` adresi `/_internal/cluster/pod/` yolunu hizmete sunar.
:::

---

## 5. Adım 4: Pod 1 (`node_id: 1`) Kurulumunu Yapın ve Pod'ları Kaydedin

1. Tüm düğümlerde saat senkronizasyonunu (`chrony` veya `systemd-timesyncd`) aktif tutun.
2. İkinci sunucuya (`10.0.0.11`) **[Çoklu Sunucu Kurulumu](./multi-node-install.md)** adımlarını izleyerek aynı hermEX sürümünü kurun (yerel MariaDB kapatıldıktan sonra `install.sh` tarafından oluşturulan geçici `pod1.local` dizinini ve `/root/hermex-dns-pod1.local.txt` dosyasını silin).
3. `Pod 0` `/etc/hermex/config.json` dosyasındaki altı ortak secret değerini (`webmail_secret`, `admin_secret`, `key_secret`, `digest_secret`, `notify_secret` ve `internal_pod_secret`) birebir `Pod 1` yapılandırmasına kopyalayın, `"node_id": 1` yazın, `database_dsn` değerini ortak MariaDB kümesine yönlendirin, `ensure-schema` çalıştırın ve servisleri başlatın.
4. Özel ağ güvenlik duvarında `Pod 0` ile `Pod 1` arasında `3306`, `443` (veya `internal_pod_addr`), `143`, `110`, `4190` ve `25` TCP portlarının açık olduğunu kontrol edin.
5. Her iki pod'u `servers` tablosuna kaydedin (CLI, Admin Panel **Sistem -> Sunucular** veya MCP `create_server` üzerinden):
   ```bash
   sudo hermex-admin update-server 0 \
     --name=pod-0 \
     --hostname=pod0.internal \
     --http-url=https://10.0.0.10:443 \
     --imap=10.0.0.10:143 \
     --pop3=10.0.0.10:110 \
     --sieve=10.0.0.10:4190 \
     --smtp=10.0.0.10:25 \
     --default=on \
     --enabled=on

   sudo hermex-admin create-server 1 pod-1 \
     --hostname=pod1.internal \
     --http-url=https://10.0.0.11:443 \
     --imap=10.0.0.11:143 \
     --pop3=10.0.0.11:110 \
     --sieve=10.0.0.11:4190 \
     --smtp=10.0.0.11:25 \
     --default=off \
     --enabled=on
   ```
   Tüm daemon'lardaki router döngüsünün sunucu tablosunu yenilemesi için 15 saniye bekleyin veya `sudo hermex-admin list-servers` ile kayıtları doğrulayın.

---

## 6. Adım 5: Çoklu Pod Canlı Durumunu Doğrulayın (`Live status`)

`servers` tablosunda birden fazla etkin pod tanımlandığında **Canlı durum** (**Live status**) ekranı, her etkin uzak pod'u imzalı dahili pod köprüsü (`/_internal/cluster/pod/admin/health`) üzerinden otomatik yoklar. Her pod'un loopback `:8701..:8714` sağlık portlarını ağa açmanız gerekmez.

Küme sağlığını tüm arayüzlerden doğrulayabilirsiniz:

- **Admin Panel**: **Sistem -> Canlı durum** (`/admin/ui/status`) sayfasını açın. Yerel hizmet tablosunun altında her etkin uzak pod için ayrı başlık ve hizmet tablosu (`pod-1 (Pod #1)` vb.) görünür. Bir uzak pod köprüsüne ulaşılamazsa ilgili pod `Kapalı` (`Down`) ve bağlantı hatası ile raporlanır, sağlıklı pod'lar etkilenmez.
- **REST API**: `GET /admin/status` çıktısı yerel hizmetlere ek olarak her uzak pod'un yoklama satırlarını (`node_id` ve `pod_name` alanlarıyla) döndürür.
- **CLI**: Yönetim sunucusunda `sudo hermex-admin -config /etc/hermex/config.json status` çalıştırarak yerel hedefleri ve tüm etkin uzak pod'ları tek çıktıda görün.
- **MCP**: `status` MCP tool'unu çağırarak tüm etkin pod'ların birleşik JSON health listesini alın.

---

## 7. Adım 6: Yeni Hesapları Yerleştirin veya Dolu Posta Kutularını Canlı Taşıyın

`Pod 1` devreye girdikten sonra:

- **Yeni alan adları veya yeni boş hesaplar için**: İlk posta teslimatından önce `homeserver` değerini doğrudan `1` olarak atayın (`hermex-admin update-domain example2.com --homeserver=1` veya `hermex-admin update-user yeni@example.com --homeserver=1`).
- **`Pod 0` üzerindeki dolu posta kutuları için**: İçinde e-posta, takvim veya kişi bulunan bir hesapta `users.homeserver` alanını elle değiştirmeyin. İki aşamalı **podlar arası canlı posta kutusu taşıma** (`pod_move`) özelliğini kullanın; böylece son geçiş anına kadar posta kutusu çevrimiçi kalır.

### İki Aşamalı Canlı Posta Kutusu Taşıma (`pod_move`) Nasıl İşler?

1. **Ön doğrulama**: Hesabın varlığı, hedef pod'un etkin ve mevcut `homeserver` değerinden farklı olduğu ve aynı posta kutusu için aktif başka bir `pod_move` görevi bulunmadığı kontrol edilir.
2. **Aşama 1 (`warm_copy`)**: Kullanıcılar kaynak pod üzerinden okumaya ve e-posta almaya devam ederken kaynak posta kutusunun (`objects.sqlite3`, `imapindex.sqlite3`, `cid/` ve `eml/`) tam `tar.gz` görüntüsü hedef pod'daki geçici hazırlık dizinine stream edilir (`/_internal/cluster/pod/admin/mailbox-move-stage`).
3. **Aşama 2 (`cutover_lock` + `final_sync` + `commit`)**:
   - MariaDB üzerinde süreli yazma kilidi (`mailbox_move_locks`) alınır ve aktif webmail oturumları sonlandırılır (`DeleteWebmailSessionsFor`).
   - Geçiş anında tüm ön kapı protokolleri geçici ret yanıtı döner: Gateway HTTPS `503` + `Retry-After: 5`, IMAP `NO [UNAVAILABLE]`, POP3 `-ERR [SYS/TEMP]`, ManageSieve `NO "TRYLATER"`, MTA SMTP teslimatı `451 4.3.2` (ve dahili HTTP `503`).
   - Aktif yazıcıların durması için kısa süre beklenir, son fark senkronu gönderilir, hedef depoda `CheckMailbox` bütünlük kontrolü çalıştırılır, dizin atomik olarak canlı konuma alınır (`/_internal/cluster/pod/admin/mailbox-move-commit`), MariaDB `users.homeserver` alanı transaction içinde güncellenir (`CompleteMailboxMove`) ve cutover kilidi kaldırılır.
4. **Kaynak temizliği ve `--keep-source`**: Varsayılan olarak hedef depolama doğrulandıktan sonra kaynak pod'daki eski dizin temizlenir; diskte kalıntı bırakılmaz. Kaynak kopyayı doğrulama veya geri dönüş için saklamak isterseniz CLI/REST/MCP üzerinden `keep_source` seçin ya da UI'da **Doğrulamadan sonra kaynak pod üzerindeki posta kutusu dosyalarını koru** kutusunu işaretleyin.

:::caution Farklı kök dizinlerde `data_partitions` tutarlılığını koruyun
Taşıma sırasında hesabın kayıtlı `users.maildir` yolu korunur. Pod'larda standart `/var/lib/hermex/mail` kökünü aynı tutun veya taşınan posta kutusunu alacak pod'ların `/etc/hermex/config.json` içindeki `data_partitions` listesine eski kök yolu ekleyin.
:::

### Canlı Posta Kutusu Taşımayı Başlatma

Dört yönetim arayüzünden istediğinizi kullanabilirsiniz:

- **Admin Panel (`Migrasyon ve Toplu İşlemler`)**: **Sistem -> Migrasyon ve Toplu İşlemler** (`/admin/ui/migration`) sayfasında (iki veya daha fazla pod tanımlıyken görünür) **Podlar arası canlı posta kutusu taşıma** kartından posta kutusunu ve hedef pod'u seçip **Canlı posta kutusu taşımayı başlat** düğmesine tıklayın. İlerlemeyi **Taşıma görevleri** tablosundan izleyin.
- **Admin Panel (`Kullanıcı detayı`)**: **Dizin -> Kullanıcılar -> `<user>` -> Genel** (`/admin/ui/users/<email>`) sayfasındaki **Podlar arası canlı posta kutusu taşıma** kartından hedef pod'u seçip başlatın.
- **REST API** (`PermSystemAdmin` yetkisi gerekir):
  ```bash
  curl -X POST https://admin.example.com/admin/migrations/pod-move \
    -b cookies.txt \
    -H "X-CSRF-Token: $CSRF" \
    -H "Content-Type: application/json" \
    -d '{"email":"alice@example.com","target_node":1,"keep_source":false}'
  ```
  Kuyruğa alındığında `202 Accepted`, aynı veya devre dışı hedef pod için `400`, zaten aktif taşıma varsa `409 Conflict` döner.
- **CLI**:
  ```bash
  # Pod 0 arka plan worker kuyruğuna ekleyin ve bitene kadar bekleyin
  sudo hermex-admin move-mailbox alice@example.com 1 --wait

  # Veya CLI üzerinden doğrudan çalıştırın ve kaynak kopyayı Pod 0 üzerinde koruyun
  sudo hermex-admin move-mailbox alice@example.com 1 --keep-source --direct
  ```
- **MCP**: `move_mailbox` tool'unu çağırın (`{"email":"alice@example.com","target_node":1,"keep_source":false}`).

### Kesintiye Uğrayan Taşımalarda Kurtarma

Cutover commit öncesinde servis yeniden başlarsa açılışta `CleanExpiredMailboxMoveLocks()` süresi dolan kilitleri temizler ve `ResetStaleRunningMigrationsForHomeserver()` kesintiye uğramış görevleri yönetilebilir duruma çeker. `hermex-admin cancel-migration <id>` / `hermex-admin resume-migration <id>` veya Admin Panel **Taşıma görevleri** tablosunu kullanabilirsiniz. `CompleteMailboxMove` öncesinde hata oluşursa hedef pod'daki geçici hazırlık dizini temizlenir (`/_internal/cluster/pod/admin/mailbox-move-abort`) ve hesap kaynak pod'da bozulmadan çalışmaya devam eder.

---

## 8. Adım 7: DNS / Edge Yönlendirmesini Güncelleyin ve Uçtan Uca Doğrulayın

1. Genel posta ve Exchange trafiğini üç ayrı giriş rehberinden birine göre yönlendirin: **[DNS Round-Robin (Ek Proxy Yok)](./cluster/ingress-dns-round-robin.md)**, **[Durumsuz Edge Proxy Düğümü](./cluster/ingress-edge-proxy.md)** (`cluster_edge_only: true`) veya **[L4 TCP Load Balancer](./cluster/ingress-l4-load-balancer.md)** (sağlıklı pod'lara L4 TCP `25`, `80`, `110`, `143`, `443`, `465`, `587`, `993`, `995` ve `4190` portlarını ileten HAProxy, Envoy, Keepalived VIP ya da Bulut LB).
2. İmzalanmamış harici isteklerin `403` ile reddedildiğini doğrulayın:
   ```bash
   curl -sk -o /dev/null -w '%{http_code}\n' -X POST https://mail.example.com/_internal/cluster/pod/admin/health
   curl -sk -o /dev/null -w '%{http_code}\n' -X POST https://mail.example.com/_internal/cluster/pod/admin/mailbox-move-stage
   ```
3. Küme sağlığını, hesap yönlendirmesini ve depo bütünlüğünü doğrulayın:
   ```bash
   sudo hermex-admin status
   sudo hermex-admin show-user alice@example.com
   sudo hermex-admin check-mailbox all
   ```
4. Taşınan kullanıcı (`alice@example.com`, artık `Pod 1` üzerinde) ile `Pod 0` veya edge load balancer üzerinden Webmail, IMAP (`993`) ve ActiveSync/EWS oturumu açıp `Pod 0` üzerinde kalan başka bir hesapla karşılıklı e-posta alışverişini test edin.
