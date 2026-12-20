---
id: scheduled-offsite-backups
title: Zamanlanmış ve Uzak Yedekleme (S3, SFTP, Şifreleme ve Felaket Kurtarma)
sidebar_label: Zamanlanmış ve Uzak Yedekleme
sidebar_position: 12
description: S3 uyumlu depolama, SFTP veya yerel dizinlere zamanlanmış MariaDB ve canlı posta kutusu yedekleme, istemci tarafı AES-256-GCM şifreleme, GFS budama, Prometheus/Alarm izleme ve geri yükleme rehberi.
keywords: [hermEX yedekleme, S3 backup, SFTP yedek, AES-256-GCM, GFS retention, felaket kurtarma, restore-mail, restore-db]
---

# Zamanlanmış ve Uzak (S3 / Off-site) Yedekleme

hermEX, **S3 uyumlu object storage** servislerine (AWS S3, Cloudflare R2, MinIO, Garage, Backblaze B2, Wasabi, Ceph RGW), sabitlenmiş host key ile **SSH SFTP** sunucularına veya **yerel/bağlı dosya sistemlerine** otomatik ve canlı-tutarlı yedekleme yapabilen eksiksiz bir kontrol düzlemi sunar. Her hedef için isteğe bağlı **istemci tarafı chunked AES-256-GCM şifreleme**, **GFS veya adet/gün saklama budama**, **uzaktan doğrulama** ve **standart uyumlu geri yükleme komutları** içerir.

---

## Mimari ve Tutarlılık Garantileri

| Bileşen                                 | Yedekleme Yöntemi                                                                                                                                                     | Canlı Çalışırken Güvenli mi? | Notlar                                                                                                                                                                                    |
|-----------------------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **MariaDB Dizini (`email`)**            | Sistemde varsa `mariadb-dump` / `mysqldump`, distroless container'da ise yerleşik saf Go `REPEATABLE READ` + `START TRANSACTION WITH CONSISTENT SNAPSHOT` dump motoru | Evet                         | `system_logs` verisi varsayılan olarak hariç tutulur (tablo şeması korunur); istenirse politika bazında `--include-logs` ile dahil edilir                                                 |
| **Posta Kutuları ve Public Folder'lar** | `(*objectstore.Store).Backup` önce `imapindex.sqlite3`, ardından `objects.sqlite3` dosyalarını `VACUUM INTO` ile kopyalar, son olarak `cid/` içeriğini alır           | Evet                         | Posta akışını veya IMAP/ActiveSync bağlantılarını durdurmaz; yeniden üretilebilen `eml/` cache'ini atlayarak arşiv boyutunu yarı yarıya azaltır                                           |
| **Çoklu Pod Küme (Cluster)**            | Yerel pod posta kutuları + imzalı dahili pod köprüsü üzerinden uzak pod'ların `.tar.gz` akışları                                                                      | Evet                         | Tek sunucu ve çok pod'lu ortamlarda aynı şekilde çalışır                                                                                                                                  |
| **Yapılandırma ve `key_secret`**        | **Yedek arşivlerine asla eklenmez**                                                                                                                                   | Uygulanmaz                   | MariaDB içindeki DKIM/TLS/SSO ve yedekleme hedef secret'ları `config.json` içindeki `key_secret` ile şifrelenir. `/etc/hermex/config.json` dosyasını ayrı bir çevrimdışı konumda saklayın |

### İstemci Tarafı Arşiv Şifreleme (`HERMEXENC1`)

Hedef üzerinde **İstemci tarafı AES-256-GCM şifreleme** etkinleştirildiğinde:

- Arşivler 1 MiB parçalar halinde chunked `AEAD_AES_256_GCM` akışı (RFC 5116) ile şifrelenir.
- Anahtar türetme için rastgele 16 bayt salt ile **Argon2id** (RFC 9106: `t=3`, `m=64 MiB`, `p=4`) ve **HKDF-SHA256** (RFC 5869) kullanılır.
- Her parça AAD içinde `(HERMEXENC1 || finalFlag || uint64_be(chunkIndex))` değerini doğrular; böylece parça sırası bozulması, kesinti, yanlış parola veya sona eklenmiş veri reddedilir.
- Yüklenen her nesne (`<policy-slug>/<timestamp>-<run_id>.tar.zst[.enc]`) yanında kapsam, codec, boyut ve `SHA-256` özetini tutan `<object_key>.manifest.json` dosyası yüklenir.

---

## Uzak Depolama Hedefi Örnekleri

### 1. Amazon S3 (Virtual-Hosted Style + SSE)

Yalnızca tek bir bucket ve prefix için sınırlandırılmış önerilen IAM politikası:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
      "Resource": "arn:aws:s3:::hermex-prod-backups"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::hermex-prod-backups/hermex/*"
    }
  ]
}
```

CLI ile oluşturup test edin:

```bash
hermex-admin --config /etc/hermex/config.json backup-targets create \
  --name=aws-eu-central \
  --kind=s3 \
  --s3-endpoint=https://s3.eu-central-1.amazonaws.com \
  --s3-region=eu-central-1 \
  --s3-bucket=hermex-prod-backups \
  --s3-prefix=hermex \
  --s3-access-key='<AWS_ACCESS_KEY_ID>' \
  --s3-secret-key='<AWS_SECRET_ACCESS_KEY>' \
  --s3-sse=AES256 \
  --encrypt-enabled=true \
  --encrypt-passphrase='GUCLU-UZAK-SIFRELEME-PAROLASI'

hermex-admin --config /etc/hermex/config.json backup-targets test 1
```

### 2. Cloudflare R2 / Backblaze B2 (S3 Uyumlu)

- **Cloudflare R2**: `--s3-endpoint=https://<ACCOUNT_ID>.r2.cloudflarestorage.com`, `--s3-region=auto`, `--s3-path-style=true`.
- **Backblaze B2**: `--s3-endpoint=https://s3.us-west-004.backblazeb2.com`, `--s3-region=us-west-004`.

### 3. Yerel Ağdaki MinIO veya Garage (`allow_internal`)

Özel ağ/loopback endpoint'leri varsayılan olarak SSRF korumasıyla engellenir. Yalnızca güvendiğiniz dahili S3 ağ geçitleri için `--allow-internal=true` ve `--s3-path-style=true` verin:

```bash
hermex-admin --config /etc/hermex/config.json backup-targets create \
  --name=lan-minio \
  --kind=s3 \
  --s3-endpoint=http://10.0.10.20:9000 \
  --s3-region=us-east-1 \
  --s3-bucket=mail-backups \
  --s3-path-style=true \
  --allow-internal=true \
  --s3-access-key=minioadmin \
  --s3-secret-key=GUCLU_MINIO_SECRET \
  --encrypt-enabled=true \
  --encrypt-passphrase='GUCLU-UZAK-SIFRELEME-PAROLASI'
```

### 4. SSH SFTP (Sabitlenmiş Host Key Zorunlu)

hermEX, RFC 4251 §4.1 gereği uzak SSH host public key değerinin sabitlenmesini zorunlu tutar. İlk önce `ssh-keyscan` ile sunucu public key bilgisini alın:

```bash
HOST_KEY=$(ssh-keyscan -t ed25519 backup.partner.example | awk '{print $2 " " $3}')

hermex-admin --config /etc/hermex/config.json backup-targets create \
  --name=offsite-sftp \
  --kind=sftp \
  --sftp-host=backup.partner.example \
  --sftp-port=22 \
  --sftp-user=hermexbackup \
  --sftp-path=/srv/backups/hermex \
  --sftp-host-key="$HOST_KEY" \
  --sftp-private-key="$(cat /root/.ssh/backup_ed25519)" \
  --encrypt-enabled=true \
  --encrypt-passphrase='GUCLU-UZAK-SIFRELEME-PAROLASI'
```

### 5. Yerel veya Bağlı NFS / CIFS Dizini

```bash
hermex-admin --config /etc/hermex/config.json backup-targets create \
  --name=nas-mount \
  --kind=local \
  --local-path=/mnt/nas/hermex-backups
```

---

## Zamanlanmış Politikalar, Cron ve GFS Saklama

Politikalar üç kapsamı (`db`, `mail`, `full`), iki sıkıştırma türünü (`zstd`, `gzip`), dört zamanlama ön ayarını (`hourly`, `daily`, `weekly`, 5 alanlı POSIX `custom` cron + IANA timezone) ve iki budama modunu (`count_days` veya `gfs`) destekler.

- **Küme Lideri Koordinasyonu**: Çoklu pod kurulumlarda arka plan zamanlayıcısı her 30 saniyede bir MariaDB `hermex_backup_scheduler` advisory lock'unu alır; aynı politika aynı anda yalnızca tek bir pod tarafından çalıştırılır.
- **Son Yedek Koruması**: Hem `count_days` hem `gfs` modları, saklama sınırını aşsa bile en son başarılı yedeği asla silmez.

### Örnek: Gece Tam Şifreli Yedekleme ve GFS Politikası

```bash
hermex-admin --config /etc/hermex/config.json backup-policies create \
  --name=nightly-full \
  --target-id=1 \
  --scope=full \
  --include-logs=false \
  --compression=zstd \
  --preset=custom \
  --cron="30 2 * * *" \
  --timezone=Europe/Istanbul \
  --retention-mode=gfs \
  --gfs-daily=7 \
  --gfs-weekly=4 \
  --gfs-monthly=6 \
  --enabled=true

# Hemen çalıştırın ve uzak depodaki arşivi doğrulayın
hermex-admin --config /etc/hermex/config.json backup-policies run 1
hermex-admin --config /etc/hermex/config.json backup-runs verify 1
```

---

## Prometheus Metrikleri ve Alarm Kuralları

Gözlemlenebilirlik etkin olduğunda `GET /admin/metrics` endpoint'i şu gauge metriklerini yayınlar:

- `hermex_backup_targets_enabled`
- `hermex_backup_policies_enabled`
- `hermex_backup_last_success_timestamp_seconds`
- `hermex_backup_last_status` (`1` = başarılı/budandı/boşta, `0` = başarısız)
- `hermex_backup_last_size_bytes`
- `hermex_backup_drill_last_timestamp_seconds`
- `hermex_backup_drill_last_status` (`1` = geçti/boşta, `0` = başarısız)
- `hermex_backup_drill_last_duration_seconds`

Başarısız yedekleme, başarısız kurtarma tatbikatı veya gecikmiş yedeklemeler için hazır alarm kuralları tanımlayın:

```bash
hermex-admin --config /etc/hermex/config.json create-alert-rule \
  --name="Yedekleme Basarisiz" \
  --metric=backup_failures_recent \
  --operator=gte \
  --threshold=1 \
  --window-sec=3600 \
  --severity=critical

hermex-admin --config /etc/hermex/config.json create-alert-rule \
  --name="Kurtarma Tatbikati Basarisiz" \
  --metric=backup_drill_failures_recent \
  --operator=gte \
  --threshold=1 \
  --window-sec=86400 \
  --severity=critical

hermex-admin --config /etc/hermex/config.json create-alert-rule \
  --name="36 Saattir Basarili Yedek Yok" \
  --metric=backup_last_success_age_hours \
  --operator=gt \
  --threshold=36 \
  --window-sec=300 \
  --severity=warning
```

---

## Otomatik Kurtarma Tatbikatı ve Öğe Bazlı Geri Yükleme

Her yedekleme politikası `drill_mode` ayarını (`disabled`, `after_backup`, `weekly`, `monthly`) destekler:

- **İzole SQL Dump Doğrulaması**: Canlı MariaDB veritabanına hiç dokunmadan `db/email.sql` dosyasını geçici alanda salt-okunur tarar; tırnak dengesi, temiz EOF, temel tablolar (`domains`, `users`, `schema_migrations`), tablo ve eklenen satır sayısını doğrular.
- **İzole Posta Kutusu Geri Yükleme Doğrulaması**: Çoklu pod yedeklerindeki `mail/pod-*.tar.gz` arşivleri dahil tüm posta kutusu kopyalarını geçici alana açar, `objectstore.Restore` ve `CheckMailbox` çalıştırır, klasör/ileti/takvim sayılarını ölçer ve örnek `oxcmail.Export` çıktısı alır. Tüm geçici dizinler doğrulama bittiğinde silinir.
- **Küme Lider Koordinasyonu**: Zamanlanmış `weekly`/`monthly` tatbikatlar MariaDB advisory lock `hermex_backup_drill` ile tek pod üzerinde yürütülür.

```bash
# Bir politikada yedek sonrası otomatik tatbikatı etkinleştir
hermex-admin --config /etc/hermex/config.json backup-policies update 1 --drill-mode=after_backup

# Kurtarma tatbikatını manuel çalıştır veya incele
hermex-admin --config /etc/hermex/config.json backup-drills run 4
hermex-admin --config /etc/hermex/config.json backup-drills list --policy-id=1
hermex-admin --config /etc/hermex/config.json backup-drills show 1
```

### Öğe ve Klasör Bazlı Geri Yükleme

Herhangi bir yedek çalışması içindeki ileti, takvim, kişi, görev ve not öğelerini inceleyip varsayılan kurtarma klasörüne (`IPF.Appointment`/`IPF.Contact`/`IPF.Task`/`IPF.StickyNote` sınıfları korunarak) ya da orijinal klasöre, yineleme kontrolü ve çoklu pod RPC desteğiyle geri yükleyebilirsiniz:

```bash
# #4 nolu yedekteki posta kutularını listele ve takvim öğelerini ara
hermex-admin --config /etc/hermex/config.json backup-browse 4
hermex-admin --config /etc/hermex/config.json backup-browse 4 --mailbox=alice@example.com --kind=calendar --q=Board

# Seçili öğeleri kurtarma klasörüne geri yükle (yinelenenleri atla)
hermex-admin --config /etc/hermex/config.json restore-item \
  --run-id=4 \
  --source-mailbox=alice@example.com \
  --target-mailbox=alice@example.com \
  --mode=items \
  --message-ids=42,57 \
  --destination-mode=recovery_folder \
  --destination-folder="Restored 2026-12-20" \
  --skip-duplicates=true

# Yerel arşivden bir klasör ağacını orijinal konumuna geri yükle
hermex-admin --config /etc/hermex/config.json restore-item \
  --archive=/tmp/restore.tar.zst \
  --source-mailbox=alice@example.com \
  --mode=folder \
  --folder-id=256 \
  --include-subfolders=true \
  --destination-mode=original_folder

# Öğe bazlı geri yükleme geçmişini listele
hermex-admin --config /etc/hermex/config.json backup-restores list --run-id=4
```

İçe aktarma sırasında tüm named property alanları (`propid >= 0x8000`) namespace/GUID/LID/ad bilgisiyle yeniden eşlendiği için takvim etkinlikleri, kişiler, görevler ve özel internet başlıkları farklı posta kutuları arasında bile veri kaybı olmadan aktarılır.

---

## Admin Panel ve MCP Araçları

- **Admin Panel**: Hedef ekleme/test etme, politika zamanlama ve `drill_mode` seçimi, anlık yedek ve izole kurtarma tatbikatı başlatma, yedek gezgini ile öğe/klasör geri yükleme ve denetim kayıtlarını inceleme için **Sistem -> Yedeklemeler** (`/admin/ui/backups`) sayfasını açın. Parola ve secret alanları okuma cevaplarında maskelenir ve açıkça temizlenmedikçe korunur.
- **MCP Araçları** (`BackupOperator` / `SystemAdmin` / `SystemAdminRO`): `list_backup_targets`, `create_backup_target`, `update_backup_target`, `delete_backup_target`, `test_backup_target`, `list_backup_objects`, `delete_backup_object`, `list_backup_policies`, `create_backup_policy`, `update_backup_policy`, `delete_backup_policy`, `run_backup_policy`, `list_backup_runs`, `verify_backup_run`, `list_backup_drills`, `show_backup_drill`, `run_backup_drill`, `list_backup_run_mailboxes`, `browse_backup_run`, `restore_backup_items` ve `list_backup_item_restores`.

---

## Felaket Kurtarma ve Geri Yükleme Adımları

Bir sunucuyu veya tek bir posta kutusunu güvenli biçimde geri yüklemek için şu sırayı izleyin:

1. **Önce `/etc/hermex/config.json` dosyasını çevrimdışı yedeğinizden geri koyun** (MariaDB içindeki şifrelenmiş key'lerin çözülebilmesi için aynı `key_secret` gerekir).
2. **Uzak hedeften arşivi indirin ve şifresini çözün**:

```bash
hermex-admin --config /etc/hermex/config.json backup-targets objects 1
hermex-admin --config /etc/hermex/config.json backup-download 1 \
  nightly-full/20261206T023000Z-4.tar.zst.enc \
  /tmp/restore.tar.zst.enc

hermex-admin --config /etc/hermex/config.json backup-decrypt \
  /tmp/restore.tar.zst.enc /tmp/restore.tar.zst \
  --passphrase='GUCLU-UZAK-SIFRELEME-PAROLASI'
```

3. **Canlı MariaDB tablolarını veya posta kutusu dosyalarını değiştirmeden önce posta servislerini durdurun.**
4. **MariaDB dizinini geri yükleyin ve OAB'ı yenileyin**:

```bash
hermex-admin --config /etc/hermex/config.json restore-db /tmp/restore.tar.zst --confirm
hermex-admin --config /etc/hermex/config.json rebuild-oab
```

   Dizin geri yüklemesinden sonra `rebuild-oab` çalıştırmak Offline Address Book anlık görüntülerinin `[MS-OXOABK]` uyarınca geri yüklenen dizin kayıtlarıyla uyumlu kalmasını sağlar.

5. **Posta kutusunu geri yükleyin**:

```bash
hermex-admin --config /etc/hermex/config.json restore-mail alice@example.com /tmp/restore.tar.zst
```

   `restore-mail` komutu kaynak ve hedef depoları `CheckMailbox` ile doğrular, hedef posta kutusu bir daemon tarafından açık tutuluyorsa `ErrMailboxBusy` hatasıyla işlemi güvenli biçimde durdurur, `[MS-OXCSTOR] §3.2.3` uyarınca önceki `REPLGUID` kaydını `replguidmap` tablosuna işleyip yeni `StoreGUID` atar ve RFC 3501 §2.3.1.1 gereği tüm klasörlerde IMAP `UIDVALIDITY` değerini artırır.

6. **Servisleri başlatın** ve `/tmp/restore.*` geçici dosyalarını silin.
