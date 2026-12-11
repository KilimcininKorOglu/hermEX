---
id: shared-mariadb-cluster
title: Paylaşımlı MariaDB 11.8 Kümesi
sidebar_label: Paylaşımlı MariaDB 11.8 Kümesi
sidebar_position: 1
description: Çok pod'lu hermEX kümeleri için HAProxy veya MariaDB MaxScale ve Keepalived VIP arkasında 3 düğümlü MariaDB 11.8 Galera Kümesi kurulumunu yapın.
keywords: [MariaDB 11.8 Galera, Keepalived VIP, HAProxy MariaDB, MaxScale, çoklu pod veritabanı]
---

# Paylaşımlı MariaDB 11.8 Galera Kümesi Kurulumu

Çoklu pod mimarisindeki tüm backend pod'ları ve durumsuz edge düğümleri; ortak dizin verilerini, sunucu kayıt tablosunu, ACME TLS sertifikalarını, merkezi sistem kayıtlarını ve giden relay kuyruğunu (`SELECT ... FOR UPDATE SKIP LOCKED`) **MariaDB 11.8** üzerinde tutar. Bu rehber, **HAProxy + Keepalived** veya **MariaDB MaxScale + Keepalived** kullanarak tek bir sanal IP (`10.0.0.5:3306`) arkasında hataya dayanıklı 3 düğümlü bir **MariaDB 11.8 Galera Cluster** kurulumunu adım adım açıklar.

hermEX pod'larının bu veritabanına nasıl bağlanacağını görmek için **[Çoklu Sunucu Kurulumu](../multi-node-install.md)** veya **[Tek Sunucudan Çokluya Geçiş](../single-to-multi-node-migration.md)** rehberini inceleyin. Aktif pod circuit-breaker yönlendirmesi, ağırlıklı pod dengeleme, kalıcı Undo Send ve uygulama seviyesi DAG replikasyonu için **[DAG Replikasyonu ve HA Yönlendirme](./dag-replication-and-ha-routing.md)** rehberine bakın.

---

## 1. Topoloji ve Düğüm Yerleşimi

Üretim ortamında iki veritabanı düğümüyle Galera kümesi kurmayın. İki düğümden biri kapandığında quorum kaybolur. Özel küme ağınızda her zaman en az üç veritabanı düğümü (veya iki veritabanı + bir `garbd` hakem düğümü) çalıştırın:

| Düğüm | Rol | Özel IP | Amaç |
|---|---|---|---|
| `db-1` | MariaDB 11.8 + Galera | `10.0.0.21` | Veritabanı düğümü 1 (`wsrep_cluster` üyesi) |
| `db-2` | MariaDB 11.8 + Galera | `10.0.0.22` | Veritabanı düğümü 2 (`wsrep_cluster` üyesi) |
| `db-3` | MariaDB 11.8 + Galera | `10.0.0.23` | Veritabanı düğümü 3 (`wsrep_cluster` üyesi) |
| `db-vip` | SQL VIP (`haproxy` veya `maxscale` + `keepalived`) | `10.0.0.5:3306` | Tüm hermEX pod'larının kullandığı tek `database_dsn` adresi |

:::danger SQL ve Galera portlarını genel internete açmayın
MariaDB ve VIP dinleyicilerini yalnızca özel küme IP adreslerine (`10.0.0.0/24`) bağlayın. Galera replikasyon portlarını (`4567`, `4568`, `4444`) yalnız `db-1`, `db-2` ve `db-3` arasına; SQL `3306` portunu yalnız hermEX pod'larına ve veritabanı proxy sunucularına açın.
:::

---

## 2. Güvenlik Duvarı ve MariaDB 11.8 Kurulumu

Aşağıdaki adımları **üç veritabanı düğümünün tamamında** (`db-1`, `db-2`, `db-3`) uygulayın.

### Özel Küme Portlarını Açın

| Port / Protokol | Hizmet | İzin Verilen Kaynak |
|---|---|---|
| `3306/tcp` | MariaDB istemci bağlantıları | hermEX pod'ları ve `db-vip` proxy düğümleri (`10.0.0.0/24`) |
| `4567/tcp`, `4567/udp` | Galera grup iletişimi | Yalnız `db-1`, `db-2`, `db-3` |
| `4568/tcp` | Galera Incremental State Transfer (IST) | Yalnız `db-1`, `db-2`, `db-3` |
| `4444/tcp` | Galera State Snapshot Transfer (`mariabackup` SST) | Yalnız `db-1`, `db-2`, `db-3` |
| `protocol 112` (VRRP) | Keepalived failover sinyalleri (birlikte çalışıyorsa) | Yalnız `db-1`, `db-2`, `db-3` / LB düğümleri |

`firewalld` (RHEL/AlmaLinux/Rocky 9) veya `ufw` (Debian/Ubuntu) komutları:

```bash
# RHEL / AlmaLinux / Rocky 9 (firewalld)
sudo firewall-cmd --permanent --new-zone=hermex-db
sudo firewall-cmd --permanent --zone=hermex-db --add-source=10.0.0.0/24
for p in 3306/tcp 4567/tcp 4567/udp 4568/tcp 4444/tcp; do
  sudo firewall-cmd --permanent --zone=hermex-db --add-port="$p"
done
sudo firewall-cmd --permanent --zone=hermex-db --add-rich-rule='rule protocol value="vrrp" accept'
sudo firewall-cmd --reload

# Debian / Ubuntu (ufw)
sudo ufw allow from 10.0.0.0/24 to any port 3306 proto tcp
for p in 4567/tcp 4567/udp 4568/tcp 4444/tcp; do
  sudo ufw allow from 10.0.0.0/24 to any port "${p%/*}" proto "${p#*/}"
done
```

### MariaDB 11.8 Server ve `mariabackup` Paketlerini Kurun

RHEL 9 / AlmaLinux 9 / Rocky 9 üzerinde (resmi MariaDB 11.8 deposuyla veya AppStream kullanıyorsanız `dnf -y module enable mariadb:11.8 && dnf -y install mariadb-server mariadb-server-galera mariadb-backup rsync socat` paketleriyle):

```bash
curl -LsS https://r.mariadb.com/downloads/mariadb_repo_setup | sudo bash -s -- --mariadb-server-version="mariadb-11.8"
sudo dnf -y install MariaDB-server MariaDB-client MariaDB-backup galera-4 rsync socat
```

Debian 12 / Ubuntu 22.04 LTS / Ubuntu 24.04 LTS üzerinde:

```bash
sudo apt-get update
sudo apt-get install -y curl apt-transport-https ca-certificates
curl -LsS https://r.mariadb.com/downloads/mariadb_repo_setup | sudo bash -s -- --mariadb-server-version="mariadb-11.8"
sudo apt-get install -y mariadb-server mariadb-client mariadb-backup galera-4 rsync socat
```

Tüm düğümlerde saat senkronizasyonunu aktif edin:

```bash
sudo systemctl enable --now chronyd || sudo systemctl enable --now systemd-timesyncd
```

---

## 3. Her Düğümde Galera Yapılandırmasını Yazın

Küme yapılandırmasını yazmadan önce MariaDB servisini durdurun:

```bash
sudo systemctl stop mariadb
```

RHEL ailesi sistemlerde ayarları `/etc/my.cnf.d/60-galera.cnf` dosyasına, Debian/Ubuntu sistemlerde `/etc/mysql/mariadb.conf.d/60-galera.cnf` dosyasına yazın.

Her sunucuda `THIS_NODE_IP` ve `THIS_NODE_NAME` alanlarını (`10.0.0.21` / `db-1`, `10.0.0.22` / `db-2`, `10.0.0.23` / `db-3`) ve `REPLACE_SST_PASSWORD` parolasını güncelleyin:

```ini
[mysqld]
# Ağ ve karakter seti (yalnızca özel küme IP adresi + loopback dinleyin)
bind-address                    = THIS_NODE_IP,127.0.0.1
character-set-server            = utf8mb4
collation-server                = utf8mb4_unicode_ci
skip-name-resolve               = ON
max_connections                 = 1000
max_allowed_packet              = 128M

# hermEX dizini, relay kuyruğu ve kayıtlar için InnoDB ayarları
default_storage_engine          = InnoDB
innodb_buffer_pool_size         = 2G
innodb_log_file_size            = 512M
innodb_flush_log_at_trx_commit  = 1
innodb_doublewrite              = 1
innodb_autoinc_lock_mode        = 2
binlog_format                   = ROW

# Galera küme ayarları
wsrep_on                        = ON
wsrep_provider                  = /usr/lib64/galera-4/libgalera_smm.so
wsrep_cluster_name              = "hermex_galera"
wsrep_cluster_address           = "gcomm://10.0.0.21,10.0.0.22,10.0.0.23"
wsrep_node_address              = "THIS_NODE_IP"
wsrep_node_name                 = "THIS_NODE_NAME"

# Kesintisiz mariabackup ile SST aktarımı
wsrep_sst_method                = mariabackup
wsrep_sst_auth                  = "sstuser:REPLACE_SST_PASSWORD"

# Relay yoğunlukları ve system_logs için flow-control tamponları
wsrep_provider_options          = "gcs.fc_limit=64;gcache.size=1G"
```

:::note İşletim sistemine göre `wsrep_provider` dosya yolunu doğrulayın
RHEL/AlmaLinux/Rocky 9 üzerinde kütüphane yolu genellikle `/usr/lib64/galera-4/libgalera_smm.so` veya `/usr/lib64/galera/libgalera_smm.so`, Debian 12 ve Ubuntu üzerinde `/usr/lib/galera/libgalera_smm.so` olur. `ls /usr/lib*/galera*/libgalera_smm.so` komutuyla gerçek yolu doğrulayıp `wsrep_provider` değerine yazın.
:::

---

## 4. Kümeyi Başlatın ve Veritabanlarını Oluşturun

1. İlk kümeyi **yalnızca `db-1`** (`10.0.0.21`) üzerinde başlatın:
   ```bash
   sudo galera_new_cluster
   ```
   `db-1` açıldıktan sonra bağlanıp SST kullanıcısını, hermEX hesabını ve `email` veritabanını (giden relay yükünü ayıracaksanız ayrıca `email_relay` veritabanını) oluşturun:
   ```bash
   sudo mariadb <<'EOF'
   CREATE DATABASE IF NOT EXISTS email
     CHARACTER SET utf8mb4
     COLLATE utf8mb4_unicode_ci;

   CREATE DATABASE IF NOT EXISTS email_relay
     CHARACTER SET utf8mb4
     COLLATE utf8mb4_unicode_ci;

   CREATE USER IF NOT EXISTS 'sstuser'@'localhost' IDENTIFIED BY 'REPLACE_SST_PASSWORD';
   CREATE USER IF NOT EXISTS 'sstuser'@'10.0.0.%' IDENTIFIED BY 'REPLACE_SST_PASSWORD';
   GRANT RELOAD, PROCESS, LOCK TABLES, BINLOG MONITOR, REPLICATION CLIENT ON *.* TO 'sstuser'@'localhost';
   GRANT RELOAD, PROCESS, LOCK TABLES, BINLOG MONITOR, REPLICATION CLIENT ON *.* TO 'sstuser'@'10.0.0.%';

   CREATE USER IF NOT EXISTS 'hermex'@'10.0.0.%' IDENTIFIED BY 'REPLACE_STRONG_DB_PASSWORD';
   GRANT ALL PRIVILEGES ON email.* TO 'hermex'@'10.0.0.%';
   GRANT ALL PRIVILEGES ON email_relay.* TO 'hermex'@'10.0.0.%';

   FLUSH PRIVILEGES;
   EOF
   ```
2. Sırayla önce `db-2`, ardından `db-3` üzerinde MariaDB servisini başlatın; düğümler SST ile `email` şemasını otomatik çoğaltacaktır:
   ```bash
   sudo systemctl enable --now mariadb
   ```
3. `db-1` üzerinde de açılışta başlatmayı açın (`sudo systemctl enable mariadb`) ve herhangi bir düğümden küme üyeliğini kontrol edin:
   ```bash
   sudo mariadb -e "SHOW GLOBAL STATUS WHERE Variable_name IN ('wsrep_cluster_size','wsrep_cluster_status','wsrep_local_state_comment','wsrep_ready');"
   ```
   Çıktıda `wsrep_cluster_size = 3`, `wsrep_cluster_status = Primary`, `wsrep_local_state_comment = Synced` ve `wsrep_ready = ON` değerlerini görün.

---

## 5. Tek SQL VIP Adresini (`10.0.0.5:3306`) Yayınlayın

hermEX pod'larını tek bir veritabanı düğümüne bağlamak yerine sanal bir VIP (`10.0.0.5:3306`) kullanın. **Seçenek A (HAProxy + Keepalived)** veya **Seçenek B (MariaDB MaxScale + Keepalived)** seçeneklerinden birini seçin. Her iki seçenek de eşzamanlı `SELECT ... FOR UPDATE SKIP LOCKED` relay işlemleri ve şema kilitlerinde Galera sertifikasyon çakışmasını önlemek için yazma trafiğini her an tek bir sağlıklı birincil düğüme yönlendirir.

Bu proxy ikilisini iki hafif LB sunucusunda (`lb-1` `10.0.0.6` ve `lb-2` `10.0.0.7`) veya `db-1` ile `db-2` üzerinde çalıştırabilirsiniz.

Her iki proxy düğümünde yerel olmayan VIP bağlamasına izin verin:

```bash
echo 'net.ipv4.ip_nonlocal_bind = 1' | sudo tee /etc/sysctl.d/90-vip-bind.conf
sudo sysctl -p /etc/sysctl.d/90-vip-bind.conf
```

### Seçenek A: HAProxy + Keepalived

1. İki proxy sunucusuna HAProxy ve Keepalived kurun:
   ```bash
   # RHEL ailesi
   sudo dnf -y install haproxy keepalived

   # Debian / Ubuntu
   sudo apt-get install -y haproxy keepalived
   ```
2. MariaDB içinde health-check için hafif bir kullanıcı oluşturun:
   ```sql
   CREATE USER IF NOT EXISTS 'haproxy_check'@'10.0.0.%';
   FLUSH PRIVILEGES;
   ```
3. Her iki proxy sunucusunda `/etc/haproxy/haproxy.cfg` dosyasını yazın. `db-2` ve `db-3` satırlarındaki `backup` anahtarı sayesinde normalde tüm SQL trafiği tek birincil düğüme (`db-1`) gider, arıza durumunda saniyeler içinde `db-2` devralır:
   ```haproxy
   global
       log /dev/log local0
       user haproxy
       group haproxy
       daemon
       maxconn 4096

   defaults
       log     global
       mode    tcp
       option  tcplog
       option  dontlognull
       retries 3
       timeout connect 5s
       timeout client  10m
       timeout server  10m
       timeout check   3s

   frontend mariadb_in
       bind 10.0.0.5:3306
       default_backend mariadb_galera

   backend mariadb_galera
       mode tcp
       balance first
       option mysql-check user haproxy_check
       default-server inter 2s fall 3 rise 2 on-marked-down shutdown-sessions
       server db-1 10.0.0.21:3306 check
       server db-2 10.0.0.22:3306 check backup
       server db-3 10.0.0.23:3306 check backup
   ```
4. HAProxy servisini doğrulayıp başlatın:
   ```bash
   sudo haproxy -c -f /etc/haproxy/haproxy.cfg
   sudo systemctl enable --now haproxy
   ```
   (SELinux etkinse: `sudo setsebool -P haproxy_connect_any 1`.)

### Seçenek B: MariaDB MaxScale + Keepalived

1. MariaDB deposu üzerinden iki proxy sunucusuna MaxScale kurun:
   ```bash
   # RHEL ailesi
   sudo dnf -y install maxscale keepalived

   # Debian / Ubuntu
   sudo apt-get install -y maxscale keepalived
   ```
2. `db-1` üzerinde MaxScale izleme kullanıcısını oluşturun:
   ```sql
   CREATE USER IF NOT EXISTS 'maxscale'@'10.0.0.%' IDENTIFIED BY 'REPLACE_MAXSCALE_PASSWORD';
   GRANT REPLICATION CLIENT, SUPER, RELOAD, PROCESS, SHOW DATABASES, EVENT ON *.* TO 'maxscale'@'10.0.0.%';
   GRANT SELECT ON mysql.* TO 'maxscale'@'10.0.0.%';
   FLUSH PRIVILEGES;
   ```
3. Her iki proxy sunucusunda `/etc/maxscale.cnf` dosyasını yazın (`router_options=master` ile `readconnroute`, `directory` ve `relay` tablolarında tutarlı tek yazıcı yönlendirmesi sağlar):
   ```ini
   [maxscale]
   threads=auto

   [db-1]
   type=server
   address=10.0.0.21
   port=3306
   protocol=MariaDBBackend

   [db-2]
   type=server
   address=10.0.0.22
   port=3306
   protocol=MariaDBBackend

   [db-3]
   type=server
   address=10.0.0.23
   port=3306
   protocol=MariaDBBackend

   [Galera-Monitor]
   type=monitor
   module=galeramon
   servers=db-1,db-2,db-3
   user=maxscale
   password=REPLACE_MAXSCALE_PASSWORD
   monitor_interval=2000ms

   [hermEX-Write-Router]
   type=service
   router=readconnroute
   router_options=master
   servers=db-1,db-2,db-3
   user=maxscale
   password=REPLACE_MAXSCALE_PASSWORD

   [hermEX-Listener]
   type=listener
   service=hermEX-Write-Router
   protocol=MariaDBClient
   address=10.0.0.5
   port=3306
   ```
4. MaxScale servisini başlatıp tüm düğümlerin `Synced` göründüğünü doğrulayın:
   ```bash
   sudo systemctl enable --now maxscale
   sudo maxctrl list servers
   ```

### `10.0.0.5` İçin Keepalived VRRP Yapılandırması

İki proxy düğümünde `/usr/local/bin/check_sql_proxy.sh` betiğini oluşturun (Seçenek B için `haproxy` yerine `maxscale` yazın) ve çalıştırılabilir yapın (`sudo chmod +x`):

```bash
#!/bin/bash
set -euo pipefail
pgrep -x haproxy >/dev/null
```

**Birincil Proxy (`lb-1`)** üzerinde `/etc/keepalived/keepalived.conf`:

```text
vrrp_script chk_sql_proxy {
    script "/usr/local/bin/check_sql_proxy.sh"
    interval 2
    fall 2
    rise 2
}

vrrp_instance VI_HERMEX_DB {
    state MASTER
    interface eth0
    virtual_router_id 51
    priority 150
    advert_int 1
    unicast_src_ip 10.0.0.6
    unicast_peer {
        10.0.0.7
    }
    authentication {
        auth_type PASS
        auth_pass K9mP4xQ2
    }
    virtual_ipaddress {
        10.0.0.5/24 dev eth0
    }
    track_script {
        chk_sql_proxy
    }
}
```

**Yedek Proxy (`lb-2`)** üzerinde `state BACKUP`, `priority 100`, `unicast_src_ip 10.0.0.7` ve `unicast_peer { 10.0.0.6 }` ayarlayın, `auth_pass` parolasını en fazla 8 karakter tutun (Keepalived `PASS` doğrulaması daha uzun parolaları sessizce keser), `eth0` yerine gerçek özel ağ arayüz adını (`ip -br link`) yazın ve iki sunucuda Keepalived'i başlatın:

```bash
sudo systemctl enable --now keepalived
```

---

## 6. hermEX Pod'larını Bağlayın ve Doğrulayın

Tüm hermEX pod ve edge düğümlerinin `/etc/hermex/config.json` dosyasında `database_dsn` alanını güncelleyin (`relay_database_dsn` boş `""` bırakılırsa `email` veritabanını paylaşır, istenirse `email_relay` verilebilir):

```json
{
  "database_dsn": "hermex:REPLACE_STRONG_DB_PASSWORD@tcp(10.0.0.5:3306)/email?charset=utf8mb4&parseTime=true",
  "relay_database_dsn": ""
}
```

`Pod 0` üzerinden bağlantıyı, şema oluşturmayı ve yedeklemeyi doğrulayın:

```bash
mariadb -h 10.0.0.5 -u hermex -p -e "SELECT VERSION(), @@wsrep_node_name;" email
sudo hermex-admin -config /etc/hermex/config.json ensure-schema
sudo hermex-admin -config /etc/hermex/config.json backup-db --output=/var/lib/hermex/backup/cluster-db-test.sql.gz
```

---

## 7. İki Sunuculu Senaryolar (3 Ayrı Veritabanı Sunucusu Olmadığında)

Üç ayrı veritabanı sunucunuz yoksa ve iki posta sunucusu ile çalışıyorsanız iki güvenli mimariden birini seçin:

### Model 1: 2-Node Galera + Hafif `garbd` Hakemi (Otomatik Failover)

`Pod 0` ve `Pod 1` üzerine Galera düğümlerini yerleştirip, ~20 MB RAM tüketen ve veri dosyası tutmayan `garbd` hakem servisini küçük 3. bir sunucuda (`quorum-host`, örneğin `10.77.0.3`, WireGuard veya özel ağ üzerinden) çalıştırın:

- `db-1` ve `db-2` üzerinde `wsrep_cluster_address = "gcomm://10.77.0.1,10.77.0.2,10.77.0.3"` ayarlayın.
- `quorum-host` üzerine `galera-arbitrator-4` / `galera-4` kurun, özel/WireGuard arayüzünde TCP/UDP `4567` portunu açın ve `/etc/sysconfig/garb` (RHEL) veya `/etc/default/garb` (Debian/Ubuntu) dosyasını yapılandırın:
  ```bash
  GALERA_NODES="10.77.0.1:4567 10.77.0.2:4567"
  GALERA_GROUP="hermex_galera"
  ```
  Servisi `sudo systemctl enable --now garb` ile başlatın. Üçüncü oyu `garbd` verdiği için iki posta sunucusundan biri kapandığında diğeri `2/3` çoğunluk (`Primary`) ile otomatik devam eder.

### Model 2: `Pod 0` Primary + `Pod 1` GTID Salt-Okunur Replica (Yalnız 2 Sunucu, Manuel Promote)

Ek bir 3. hakem sunucu olmadan **yalnız iki sunucuda** otomatik devralma yapılandırılmaz; çünkü ağ dalgalanmasında her iki sunucu kendini yazıcı ilan ederek split-brain oluşturabilir. Bunun yerine hem `Pod 0` hem `Pod 1` uygulamasını `Pod 0` MariaDB (`10.77.0.1:3306`) üzerinde aktif çalıştırıp `Pod 1` içinde canlı bir **GTID salt-okunur replica** tutun:

1. `Pod 0` (`/etc/my.cnf.d/99-hermex-cluster.cnf`):
   ```ini
   [mariadb]
   bind-address = 10.77.0.1,127.0.0.1
   server-id = 1
   log-bin = /var/lib/mysql/mariadb-bin
   binlog_format = ROW
   expire_logs_days = 7
   gtid_strict_mode = ON
   ```
   `'hermex'@'10.77.0.2'` (`ALL PRIVILEGES ON email.*`) ve `'repl'@'10.77.0.2'` (`REPLICATION SLAVE`) yetkilerini verin.
2. `Pod 1` (`/etc/my.cnf.d/99-hermex-replica.cnf`; MariaDB 11.8 `super_read_only` yerine `read_only = ON` kullanır):
   ```ini
   [mariadb]
   bind-address = 127.0.0.1
   server-id = 2
   log-bin = /var/lib/mysql/mariadb-bin
   binlog_format = ROW
   expire_logs_days = 7
   gtid_strict_mode = ON
   read_only = ON
   relay-log = /var/lib/mysql/relay-bin
   ```
3. `Pod 1` üzerindeki geçici kurulum binlog geçmişini sıfırlayıp bağlantı bilgilerini tanımlayın (`RESET MASTER` ve aktarım sırasında `SET sql_log_bin = 0;` kullanılmazsa `SET GLOBAL gtid_slave_pos` `ERROR 1947` verebilir):
   ```sql
   STOP SLAVE;
   RESET SLAVE ALL;
   SET GLOBAL read_only = OFF;
   DROP DATABASE IF EXISTS email;
   CREATE DATABASE email CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
   RESET MASTER;
   CHANGE MASTER TO MASTER_HOST='10.77.0.1', MASTER_PORT=3306, MASTER_USER='repl', MASTER_PASSWORD='...';
   ```
   Ardından `Pod 0`'dan `mariadb-dump --single-transaction --master-data=1 --gtid --routines --triggers email` çıktısının başına `SET sql_log_bin = 0;` ekleyerek `Pod 1`'e aktarın, `SET GLOBAL read_only = ON; START SLAVE;` çalıştırın ve `SHOW SLAVE STATUS\G` çıktısında `Slave_IO_Running: Yes`, `Slave_SQL_Running: Yes` ve `Seconds_Behind_Master: 0` değerlerini doğrulayın.
4. `Pod 1` üzerinde `'hermex'@'127.0.0.1'` parolasını `Pod 0` ile aynı tutun. `Pod 0` kalıcı olarak çökerse `Pod 1`'i depodaki `scripts/promote-mariadb.sh` (`/root/promote-mariadb.sh`) betiğiyle (varsayılan dry-run; uygulamak için `--apply`, split-brain korumasını aşmak için `--force`; ortam değişkenleri `HERMEX_PRIMARY_DB_HOST`, `HERMEX_REPLICA_CNF`, `HERMEX_CONFIG_PATH`) veya manuel olarak promote edin:
   ```sql
   STOP SLAVE;
   RESET SLAVE ALL;
   SET GLOBAL read_only = OFF;
   ```
   `/etc/my.cnf.d/99-hermex-replica.cnf` içinde `read_only = OFF` yapın, `Pod 1` `/etc/hermex/config.json` içindeki `database_dsn` (ve boş değilse `relay_database_dsn` / `log_database_dsn`) adresini `127.0.0.1:3306` olarak güncelleyin ve `systemctl restart hermex.target` çalıştırın.

:::tip Tüm düğümler aynı anda kapandığında küme kurtarma
Üç Galera düğümü birden enerji kaybıyla kapanırsa her düğümde `/var/lib/mysql/grastate.dat` dosyasını kontrol edin. `safe_to_bootstrap: 1` yazan düğümde `galera_new_cluster` başlatın (üçünde de `0` yazıyorsa `sudo mariadbd --wsrep-recover` ile en yüksek `seqno` değerine sahip tek düğümde `safe_to_bootstrap: 1` yapıp o düğümden bootstrap edin), ardından diğer iki düğümde `systemctl start mariadb` çalıştırın.
:::
