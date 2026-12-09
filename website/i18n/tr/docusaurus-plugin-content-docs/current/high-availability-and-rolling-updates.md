---
id: high-availability-and-rolling-updates
title: Yüksek Erişilebilirlik, Aktif-Pasif Pod ve Rolling Update
sidebar_label: HA ve Rolling Update
sidebar_position: 7
description: DRBD ve Pacemaker ile Aktif-Pasif failover pod'ları kurun, Expand-and-Contract güncellemeleri yapın ve giden relay yükünü MariaDB ile ölçekleyin.
keywords: [yüksek erişilebilirlik, DRBD, Pacemaker, rolling update, relay_database_dsn, Aktif-Pasif pod]
---

# Yüksek Erişilebilirlik, Aktif-Pasif Pod ve Rolling Update

Bu kılavuz hermEX sisteminin paylaşımlı veritabanı durumunu yerel posta kutusu depolamasından nasıl ayırdığını, yatay ölçeklenmiş çok pod'lu mimari içinde hataya dayanıklı **Aktif-Pasif backend pod'larının** nasıl kurulacağını ve **Expand-and-Contract** schema migration yapısının rolling update ile güvenli rollback süreçlerini nasıl desteklediğini açıklar. Sıfırdan çok sunuculu kurulum için **[Çoklu Sunucu Kurulumu](./multi-node-install.md)** rehberini, mevcut tek sunucudan geçiş için **[Tek Sunucudan Çokluya Geçiş](./single-to-multi-node-migration.md)** rehberini, veritabanı kümesi ve ön katman giriş topolojileri için **[Paylaşımlı MariaDB 11.8 Kümesi](./cluster/shared-mariadb-cluster.md)** ve **[L4 TCP Load Balancer](./cluster/ingress-l4-load-balancer.md)** rehberlerini izleyin.

---

## 1. Depolama Mimarisi

hermEX her katmanın tutarlılık ve lock gereksinimini karşılamak için iki ayrı kalıcı depolama katmanı kullanır:

| Katman | Motor | Sakladığı Veriler | Çoğaltma Modeli |
|---|---|---|---|
| Paylaşımlı Kontrol ve Relay Durumu | MariaDB 11.8 (`directory` + `relay`) | Alan adları, organizasyonlar, kullanıcılar, alias'lar, yetkiler, audit zinciri, merkezi `system_logs`, giden relay kuyruğu (`relay_messages`, `relay_recipients`), TLS-RPT/DMARC sayaçları ve MTA-STS policy cache'i (`relay_mtasts_cache`). | Eşzamanlı / çok düğümlü DB cluster'ı (örneğin MariaDB Galera veya yönetilen HA MariaDB) |
| Posta Kutusu Depolaması | Yerel SQLite WAL + İçerik Deposu | Hesap başına `objects.sqlite3`, `imapindex.sqlite3`, binary ek dosya blob'ları (`cid/`) ve önbelleğe alınmış RFC 5322 iletileri (`eml/`). | Tek yazıcı lock'u altında yerel NVMe/SSD veya çoğaltılmış blok disk (`DRBD` / cloud attach-detach volume) |

:::warning Canlı SQLite WAL posta kutularını paylaşımlı ağ dosya sistemlerine koymayın
`/var/lib/hermex/mail` dizinini NFS, SMB/CIFS, GlusterFS veya CephFS üzerine mount etmeyin. Dağıtık dosya sistemleri, eşzamanlı yazıcılar arasında SQLite WAL dosyaları için güvenilir byte-range lock veya atomik `fsync` sıralaması sağlamaz ve ağ kesintilerinde posta kutusu veritabanlarını bozabilir. Her posta kutusu deposunu her zaman yerel dosya sisteminde veya eşzamanlı blok diskte tek aktif yazıcıya açın.
:::

---

## 2. Çok Pod'lu Yatay Ölçekleme Mimarisi

Çok pod'lu yapılarda uç proxy düğümleri gelen istemci ve SMTP trafiğini yerel posta kutusu kısıtı olmadan karşılar, tüm kontrol ve kuyruk durumu yüksek erişilebilir bir MariaDB cluster'ında saklanır ve posta kutusu verileri `servers` kayıt tablosuyla eşleşen `users.homeserver` ile `domains.homeserver` değerlerine göre bağımsız **backend pod'larına** bölünür.

```text
                        İnternet / Kurumsal İstemciler
             SMTP(25/465/587)   IMAP(993)   POP3(995)   HTTPS(443)
                                    |
                    +---------------+---------------+
                    |  Edge Load Balancer / Proxy   |
                    | (HAProxy / Envoy / Keepalived |
                    |  durumsuz ön uç endpoint'leri)|
                    +---------------+---------------+
                                    |
         +--------------------------+--------------------------+
         |                          |                          |
         v                          v                          v
+------------------+      +------------------+      +------------------+
| Pod 0 (hs=0)     | <--> | Pod 1 (hs=1)     | <--> | Pod N (hs=N)     |
| Aktif + Pasif    | HTTP | Aktif + Pasif    | HTTP | Aktif + Pasif    |
| Yerel SQLite WAL |Köprü | Yerel SQLite WAL |Köprü | Yerel SQLite WAL |
| VIP_0 + BlockVol |      | VIP_1 + BlockVol |      | VIP_N + BlockVol |
+--------+---------+      +--------+---------+      +--------+---------+
         |                          |                          |
         +--------------------------+--------------------------+
                                    |
                                    v
             +---------------------------------------------+
             | Paylaşımlı MariaDB Cluster (3 Düğümlü HA)   |
             | - Directory, Servers, Audit, System Logs    |
             | - Giden Relay Spool (birden fazla MTA worker|
             |   arasında FOR UPDATE SKIP LOCKED ile)      |
             +---------------------------------------------+
```

:::info Ön katman yönlendirmesi ve imzalı pod'lar arası HTTP köprüsü
- **Şeffaf ön katman yönlendirmesi**: Gateway HTTPS (`X-Hermex-Internal-Auth` HMAC hop koruması), IMAP (`X-HERMEX-PROXY`), POP3, ManageSieve ve MTA SMTP/LMTP bağlantıları, MariaDB `users.homeserver` ve `domains.homeserver` üzerinden çözülen sahip pod'a otomatik yönlendirilir.
- **Çapraz posta kutusu ve Admin pod köprüsü**: `/_internal/cluster/pod/` altında (`internal_pod_secret` ile imzalı HMAC zaman damgası ve tek kullanımlık nonce doğrulamasıyla), pod'lar çapraz Send-As/Sent-Copy, Webmail/EWS/ActiveSync/CalDAV/CardDAV/NSPI sorguları, public folder işlemleri, Outlook `RopLogon` `ecWrongServer` yönlendirmeleri, uzak Admin store/quarantine/export/import işlemleri, cluster geneli `BayesModel.Merge` eğitimi ve akışlı `pod-<node>.tar.gz` yedeklemelerini şeffaf biçimde devreder. Arka plan IMAP migration worker'ları, push bildirimleri ve saklama temizlikleri her pod'un kendi `node_id` kapsamıyla çalışır.
:::

---

## 3. Aktif-Pasif Backend Failover Pod'ları

Yatay bölümleme bir arızanın etki alanını tek pod ile sınırlar. Ancak çoğaltılmamış bir pod'da oluşan donanım arızası, o pod üzerinde yer alan posta kutularını kesintiye uğratır. Her backend pod'unu **Aktif + Pasif** bir çift olarak kurun; böylece donanım arızasında veya planlı bakımda posta kutusu erişimi saniyeler içinde yedek düğümde devam eder.

```text
                       Pod 0 Virtual IP (VIP_0)
                                  |
            +---------------------+---------------------+
            |                                           |
            v                                           v
  +-------------------+   DRBD Protocol C / Sync   +-------------------+
  | Pod 0 Düğüm A     | -------------------------> | Pod 0 Düğüm B     |
  | (AKTİF Primary)   |   Corosync + Pacemaker     | (PASİF Standby)   |
  | Volume Mountlu    |   QDevice / Witness Oyu    | Volume Mountsuz   |
  | 14 hermex-* Ünite |                            | hermex-* Durmuş   |
  +-------------------+                            +-------------------+
            |                                           |
            +---------------------+---------------------+
                                  |
                                  v
                    Paylaşımlı MariaDB Cluster (HA)
```

### Pod Depolaması İçin Çoğaltma Seçenekleri

Her Aktif-Pasif çift için tek yazıcılı blok çoğaltma katmanlarından birini seçin:

1. **Bare-Metal / Colocation (`DRBD 9 Protocol C` + `Pacemaker` / `Corosync`)**: DRBD yapısını eşzamanlı Protocol C kipinde çalıştırın; böylece her disk yazımı onaylanmadan önce iki düğümde de tamamlanır. İki düğümü üçüncü bir hafif `corosync-qnetd` quorum witness (`QDevice`) ve donanım fencing (`IPMI/iDRAC/Redfish` üzerinden `STONITH`) ile destekleyin.
2. **Cloud IaaS (Paylaşımlı Tak-Çıkar Blok Volume + Pacemaker / Cloud Fence Agent)**: Yüksek dayanıklı bir blok diski (Multi-Attach kapalı NVMe EBS, Hetzner Volume veya tek yazıcılı Ceph RBD) yalnızca Düğüm A'ya bağlayın. Failover durumunda Pacemaker Düğüm A'yı fence eder, diski ayırır, Düğüm B'ye bağlar, XFS/ext4 journal kontrolünü yapar, `/var/lib/hermex/mail` dizinini mount eder, floating IP (`VIP`) adresini taşır ve 14 `hermex-*` systemd ünitesini başlatır.

:::danger Fencing ve katı başlatma sırasıyla split-brain riskini önleyin
Hiçbir koşulda aynı posta kutusu dosya sistemini (`objects.sqlite3`, `imapindex.sqlite3`) iki düğüme aynı anda mount etmeyin. Donanım veya cloud-API fencing (`STONITH`) yapılandırın, iki düğümlü çiftler için quorum witness (`QDevice`) ekleyin ve Pacemaker `colocation` ile `order` kurallarını tam şu sırada çalıştıracak biçimde tanımlayın:

`Promote / Attach Block Volume` -> `/var/lib/hermex/mail Mount` -> `Floating VIP Ata` -> `hermex-* Servislerini Başlat`

Durdurma işleminde sırayı tersine çevirin: VIP adresini bırakmadan ve depolama birimini demote/detach etmeden önce 14 `hermex-*` ünitesinin tamamını durdurun.
:::

### Aktif ve Pasif Düğümler Arasında Yapılandırma Eşitliği

Düğüm A ve Düğüm B üzerinde `/etc/hermex/config.json` dosyasını (varsa düğüme özgü ağ bağlama alanları hariç) birebir aynı tutun:

- Altı küme secret değerini de birebir aynı kopyalayın: `webmail_secret`, `admin_secret`, `key_secret`, `digest_secret`, `notify_secret` ve `internal_pod_secret`. İki düğümün MariaDB içindeki DKIM private key'lerini, TLS sertifikalarını ve SRS token'larını çözebilmesi için `key_secret`, küme içi imzalı HTTP köprüsü ve proxy yönlendirmeleri için ise `internal_pod_secret` alanının aynı olması zorunludur.
- `database_dsn` (ve isteğe bağlı `relay_database_dsn`) alanlarını paylaşımlı MariaDB cluster VIP veya HA proxy adresine yönlendirin.
- `users.maildir` sütunu hesap oluşturulurken seçilen tam dizin yolunu sakladığı için `data_dir` ve `data_partitions` ayarlarını iki düğümde de özdeş tutun.
- Failover öncesinde iki düğümde de `/opt/hermex/current` altında aynı release binary sürümünü kurun (veya aşağıdaki Rolling Update kılavuzunu izleyin).

---

## 4. Expand-and-Contract Schema Uyumluluğu

Her hermEX veritabanı, dört bağımsız schema üzerinde iki sayılı uyumluluk sözleşmesi ile ileri ve geri sürüm kontrolü uygular:

| Schema | Takip Mekanizması | Motor |
|---|---|---|
| `directory` | `schema_migrations (version, applied_at, min_compatible)` | MariaDB |
| `relay` | `relay_schema_migrations (version, applied_at, min_compatible)` | MariaDB |
| `objects` | SQLite `PRAGMA user_version` (`version \| (min_compatible << 16)` + `PRAGMA application_id`) | Posta kutusu başına SQLite |
| `index` | SQLite `PRAGMA user_version` (`version \| (min_compatible << 16)` + `PRAGMA application_id`) | Posta kutusu başına SQLite |

### Expand ve Contract Kuralları

- **Expand migration (geriye uyumlu)**: Önceki sürümün okuduğu kolonları veya tabloları bozmadan yeni tablo, `NULL` veya varsayılan değerli kolon, ek indeks ya da ek veri oluşturur. Schema `min_compatible` tabanı önceki sürüm seviyesinde kalır; böylece rolling update sırasında eski ve yeni hermEX binary'leri aynı MariaDB veritabanına güvenle erişir.
- **Contract migration (kırıcı DDL)**: Tablo veya kolon siler, tanımlayıcı adını değiştirir ya da varsayılan değer olmadan `NOT NULL` kısıtı sıkılaştırır. Contract SQL dosyalarının başında `-- migrate:contract` (veya açık `-- migrate:min_compatible=N`) direktifi yer almak zorundadır. Uygulandığında `min_compatible` değeri Contract sürümüne yükselir; daha eski binary'ler veriyi bozmak yerine başlangıçta `ErrDowngrade` ile durur.

### 3 Sütunlu `SCHEMA` Manifesti

Her release arşivi (`hermex-linux-amd64.tar.gz` ve `hermex-linux-arm64.tar.gz`) içinde `<database> <target_version> <min_compatible>` biçiminde `hermex/SCHEMA` dosyası taşır:

```text
directory 98 71
relay 1 1
objects 31 25
index 9 5
```

`install.sh` aracı `update` ve `rollback` sırasında güvenli Expand yükseltmeleri ile Contract sınırlarını bu manifest dosyasından otomatik ayırt eder.

---

## 5. Adım Adım Rolling Update Kılavuzu

Pod'ların bağımsız yerel disklerde çalıştığına veya Aktif-Pasif DRBD/Pacemaker çifti kullandığına göre aşağıdaki iki Expand uyumlu yoldan uygun olanını uygulayın.

### Senaryo A: Expand Sürümü (Düşük/Sıfıra Yakın Kesintili Rolling Update)

1. **Cluster genelinde güncelleme öncesi güvenlik yedeğini alın** (`backup-db` komut çalıştırırken yetkiyi `hermex` kullanıcısına düşürür ve varsayılan olarak `/var/lib/hermex/backup/email-<UTC>.sql.gz` dosyasına yazar):
   ```bash
   sudo hermex-admin backup-db
   sudo cp /etc/hermex/config.json /root/config.json.pre-update
   ```
2. **Yeni arşiv içindeki `hermex/SCHEMA` dosyasını inceleyin** (`SHA256SUMS` doğrulaması sonrası `min_compatible <= önceki_sürüm` olduğunu görün):
   ```bash
   tar -xOzf hermex-linux-amd64.tar.gz hermex/SCHEMA
   ```

#### Topoloji 1: Standart Paylaşımsız Çok Pod'lu Küme (`Pod 0`, `Pod 1`, ...)

Her pod kendi yerel `/var/lib/hermex/mail` diskine sahipse ve ön uçta DNS Round-Robin, edge proxy veya L4 load balancer varsa:

1. Gerekirse `Pod 1` trafiğini düşürün (veya L4 sağlık kontrolünün yeniden başlatma sırasında trafiği otomatik kaydırmasına izin verin).
2. `Pod 1` üzerinde standart güncelleyiciyi çalıştırın:
   ```bash
   sudo /root/install.sh update --from /root/hermex-linux-amd64.tar.gz
   sudo hermex-admin status
   sudo hermex-admin audit-verify
   ```
3. `Pod 1` üzerindeki tüm hedefler yeni sürümde `Up` olduktan sonra sırayla `Pod 2`, ... ve son olarak `Pod 0` (ve varsa edge proxy düğümlerini) güncelleyin.

#### Topoloji 2: Aktif-Pasif DRBD / Pacemaker Failover Çifti (`Düğüm A` + `Düğüm B`)

:::caution Durdurulmuş Pasif Pacemaker düğümünde `install.sh update` çalıştırmayın
`install.sh update` komutu `stop_all`, `backup_database`, `ensure-schema`, `start_all` ve `wait_healthy` adımlarını yürütür (`/var/lib/hermex/mail` dizininin mount edilmesini bekler ve 14 ünitenin tamamını başlatır). Diskin mount edilmediği ve `hermex-*` servislerinin mutlaka kapalı kalması gereken **Pasif** DRBD/Pacemaker düğümünde servisleri başlatmadan yalnızca doğrulanmış arşivi `/opt/hermex/releases/<build-id>` altına açın ve `/opt/hermex/current` symlink'ini güncelleyin.
:::

1. **Düğüm A canlı trafiği sunarken yeni sürümü önce Pasif Düğüm B üzerinde hazırlayın** (önce `SHA256SUMS` doğrulayın, `/opt/hermex/releases/<build-id>` altına açın, gerekiyorsa systemd ünite dosyalarını eşitleyin ve `hermex.target` kapalı kalacak şekilde `/opt/hermex/current` + `/usr/local/bin/hermex-admin` symlink'lerini atomik olarak güncelleyin).
2. **Expand MariaDB migration adımlarını uygulayın ve planlı Pacemaker switchover işlemini başlatın**:
   ```bash
   # Sahipliği almadan önce Düğüm B üzerinde Expand DDL uygulayın (Düğüm A çalışırken güvenlidir)
   sudo /opt/hermex/current/bin/hermex-admin ensure-schema

   # Pod kaynak grubunu Düğüm A -> Düğüm B üzerine taşıyın
   sudo pcs resource move pod0-group node-b
   ```
   Düğüm A üzerindeki 14 `hermex-*` ünitesi düzenli biçimde durur ve depolama demote/detach edilir; Düğüm B `/var/lib/hermex/mail` dizinini mount eder, `VIP_0` adresini alır ve güncel 14 daemon'ı saniyeler içinde başlatır.
3. **Yeni aktif olan Düğüm B'yi doğrulayın**:
   ```bash
   sudo hermex-admin status
   sudo hermex-admin mailq
   sudo hermex-admin audit-verify
   ```
   14 hedefin tamamı yeni sürüm ile `Up` görünmelidir.
4. **Artık pasif konuma geçmiş olan Düğüm A üzerine de aynı `/opt/hermex/releases/<build-id>` + `/opt/hermex/current` symlink güncellemesini yapın** (pasifken `hermex.target` kapalı tutulur; bu aşamada `install.sh update` çalıştırmayın) ve geçici Pacemaker taşıma kısıtını kaldırın (`sudo pcs resource clear pod0-group`).
5. **Diğer pod'ları (`Pod 1`, `Pod 2`, ... `Pod N`) tek tek güncelleyin** ve son adımda durumsuz Edge Load Balancer / Proxy katmanını güncelleyin.

### Senaryo B: Contract Sürümü (İki Aşamalı Geçiş)

Bir sürüm `-- migrate:contract` içeriyorsa (`hermex/SCHEMA` içinde `min_compatible == target_version` olarak görünür):

1. **Contract binary'sini çalıştırmadan önce eski düğümleri boşaltın veya durdurun**, çünkü Contract migration `min_compatible` tabanını yükselttiğinde eski binary'ler kasıtlı olarak uyumluluk hatasıyla durur.
2. **Aynı MariaDB veritabanını paylaşan tüm pod'ların Aktif ve Pasif düğümlerindeki binary'leri kısa bir eşgüdümlü bakım penceresinde güncelleyin**; böylece eski sürüm bir sürecin daraltılmış şemaya yeniden bağlanması önlenir.
3. Edge load balancer üzerinde dış SMTP ve istemci trafiğini açmadan önce her düğümde `hermex-admin status` çıktısının `Up` olduğunu doğrulayın.

---

## 6. Rollback ve Failback

### Expand Sürümünden Sonra Rollback

Expand uyumlu bir güncelleme sonrasında geriye dönmek gerekirse:

```bash
sudo /root/install.sh rollback
```

`install.sh rollback` komutu aktif veritabanının `version` ve `min_compatible` değerlerini önceki sürümün `SCHEMA` dosyasıyla karşılaştırır (`directory`, `relay`, `objects`, `index`). `min_compatible` önceki sürümün önüne geçmediği için `install.sh rollback` **canlı MariaDB veritabanını ve canlı posta kutularını korur** (güncellemeden beri gelen hiçbir mail kaybolmaz) ve yalnızca binary'leri `/opt/hermex/current` üzerinden önceki sürüme döndürür.

### Contract Sürümünden Sonra Rollback

Bir sürüm herhangi bir şemada daraltma yaptıysa (`min_compatible > önceki_sürüm`), `--restore-db` flag'i verilmedikçe `install.sh rollback` işlemi reddeder:

- **MariaDB daraltıldıysa (`directory` veya `relay`)**: `--restore-db` parametresini verin; script daemon'ları durdurur, `install.sh update` sırasında `/var/lib/hermex/backup/` altında alınan güncelleme öncesi yedeği geri yükler ve önceki binary'leri başlatır:
  ```bash
  sudo /root/install.sh rollback --restore-db
  ```
- **SQLite posta kutusu deposu daraltıldıysa (`objects` veya `index`)**: `install.sh rollback` veri bozulmasını önlemek için işlemi durdurur ve uyuşmayan `version` / `min_compatible` bilgisini raporlar. SQLite Contract sınırının gerisine dönmek için güncelleme öncesi `hermex-admin backup-mail` ile alınan posta kutusu yedeklerinin geri yüklenmesi gerekir.

:::caution Failback öncesi kuyruğu ve DRBD eşitlemesini mutlaka kontrol edin
Düğüm A çöktüğü için Düğüm B'nin devraldığı plansız bir failover sonrasında:

1. Düğüm A'yı onarın ve üzerindeki 14 binary'nin Düğüm B ile aynı sürümde (`/opt/hermex/current`) olduğunu doğrulayın.
2. Geri dönüşte hiçbir posta kutusu yazımının kaybolmaması için iki düğümde blok depolama eşitlemesinin `UpToDate` olduğunu doğrulayın (DRBD için `sudo drbdadm status`).
3. Üretim ortamında Pacemaker kaynak gruplarına önleyici olmayan `resource-stickiness` değeri verin; böylece düzelen düğüm yoğun trafikte ikinci bir beklenmedik switchover tetiklemek yerine pasif standby olarak katılır. Failback işlemini sakin bir bakım penceresinde planlı olarak yapın.
:::

---

## 7. Paylaşımlı MariaDB Giden Relay Kuyruğu Yapılandırması

Giden SMTP relay kuyruğu, TLS-RPT sayaçları, DMARC özetleme tabloları ve MTA-STS policy cache'i MariaDB içinde tutulur (`relay_messages`, `relay_recipients`, `relay_tlsrpt_counters`, `relay_tlsrpt_reports_sent`, `relay_dmarc_counters`, `relay_dmarc_reports_sent`, `relay_mtasts_cache` ve `relay_schema_migrations`).

### `/etc/hermex/config.json` İçinde `relay_database_dsn` Ayarı

Varsayılan durumda `relay_database_dsn` boş (`""`) bırakılır ve birincil `database_dsn` MariaDB bağlantısı paylaşılır:

```json
{
  "database_dsn": "hermex:SECRET@tcp(db-vip.internal:3306)/email?charset=utf8mb4&parseTime=true",
  "relay_database_dsn": ""
}
```

Dizin durumunu `database_dsn` üzerinde paylaşıp yüksek hacimli giden relay kuyruğu I/O yükünü ayrı bir MariaDB veritabanına veya cluster'a ayırmak isterseniz `/etc/hermex/config.json` içinde `relay_database_dsn` alanını açıkça tanımlayın:

```json
{
  "database_dsn": "hermex:SECRET@tcp(dir-db.internal:3306)/email?charset=utf8mb4&parseTime=true",
  "relay_database_dsn": "hermex:SECRET@tcp(relay-db.internal:3306)/email_relay?charset=utf8mb4&parseTime=true"
}
```

:::info Tek seferlik otomatik geçiş ve çok düğümlü dağıtım
- **Eski sürüm SQLite geçişi**: `hermex-mta` açılışta `{data_dir}/relay.sqlite3` dosyasını kontrol eder. Eski bir SQLite kuyruk dosyası varsa kuyruktaki iletileri, TLS-RPT/DMARC sayaçlarını ve önbellekteki MTA-STS politikalarını tek transaction içinde MariaDB'ye kopyalar ve ardından `relay.sqlite3` (artı `-wal`, `-shm`, `.init-lock`) dosyalarını `*.migrated` ekiyle yeniden adlandırır.
- **Çok düğümlü worker kilitlemesi**: Aynı MariaDB relay veritabanına bağlı birden fazla `hermex-mta` sunucusu, giden alıcıları `SELECT ... FOR UPDATE SKIP LOCKED` ve atomik `TryMarkStarted` satır geçişleriyle çakışmasız ve mükerrer gönderimsiz biçimde eşzamanlı dağıtır.
- **Birleşik veritabanı yedeği**: Tüm `relay_*` tabloları MariaDB üzerinde durduğu için `hermex-admin backup-db` komutu dizin ve audit verileriyle birlikte kuyruktaki iletileri ve raporlama durumunu da otomatik yedekler. Ayrı bir `relay_database_dsn` hedefi kullanıyorsanız o şemayı da `mariadb-dump` veya cluster snapshot planınıza ekleyin.
:::
