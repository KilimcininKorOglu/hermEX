---
id: archive-policy
title: Parola Korumalı Arşiv ve Zip-Bomb Politikası
sidebar_label: Arşiv Politikası
sidebar_position: 44
description: ClamAV'dan bağımsız olarak .zip, .7z, .rar, .tar, .gz, .bz2, .zst ve Office zip kapsayıcılarını parola koruması, sıkıştırma oranı, boyut, giriş sayısı ve iç içe derinlik açısından denetleyin.
keywords: [hermEX arşiv politikası, zip bomb, şifreli zip, 7z, rar, tar, DLP arşiv tarama]
---

# Parola Korumalı Arşiv ve Zip-Bomb Politikası

hermEX, sıkıştırılmış ekleri ve satır içi arşiv parçalarını ClamAV'dan bağımsız olarak SMTP girişi, LMTP, kimlik doğrulamalı gönderim, fetchmail, milter ve depolanan içerik yazımlarında (IMAP `APPEND`, EWS, MAPI ve hazır yanıt ekleri) denetler.

## Desteklenen Formatlar ve Kontroller

- **Formatlar:** `.zip` (OOXML/ODF `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp` dahil), `.7z` (`bodgit/sevenzip`), `.rar` RAR4/RAR5 (`rardecode/v2`), `.tar`, `.gz`/`.tgz`, `.bz2`/`.tbz2` ve `.zst`/`.tzst`. Yeniden adlandırılmış arşivleri yakalamak için hem dosya magic byte imzaları hem uzantı/MIME tipi kullanılır.
- **Şifreleme tespiti:** Parola korumalı ZIP girişlerini (flag bit 0 ve WinZip AES method `99`), şifreli 7z başlık/girişlerini ve şifreli RAR başlık/girişlerini işaretler. `exempt_office_encrypted` açıldığında şifreli Office zip kapsayıcıları şifreleme kontrolünü atlar, ancak zip-bomb sınırlarına tabi kalır.
- **Zip-bomb sınırları:** Toplam açılmış boyut (`max_uncompressed_bytes`), toplam giriş sayısı (`max_entries`), 64 KiB üstü dosyalarda sıkıştırma oranı (`max_ratio`) ve iç içe arşiv derinliğini (`max_depth`) bellek dostu sınırlı okuyucularla takip eder; sahte başlık boyutlarına güvenmez.
- **Eylemler:** `encrypted_action` ve `bomb_action` alanları `allow`, `warn` (sahte gelen başlıkları temizledikten sonra `X-HermEX-Archive-Warning` başlığı ekler), `quarantine` (`Archive.Encrypted.*` veya `Archive.ZipBomb.*` imzasıyla `av_quarantine` tablosuna alır ve tarafları bilgilendirir) ve `reject` (SMTP `550 5.7.1`, gönderimde `ErrArchiveBlocked`) seçeneklerini destekler.
- **DLP entegrasyonu:** Bir DLP kuralında `scan_attachments: true` olduğunda güvenli (şifresiz ve sınır içi) arşivlerin içindeki okunabilir dosyalar DLP bütçesi dahilinde çıkarılır ve hassas veri taramasına dahil edilir.

## Varsayılan Değerler ve Kapsam

Global ayarlar `archive_policy_settings` tablosunda tutulur ve mevcut posta akışını sessizce engellememek için `enabled: true`, iki kategori için `warn` modunda başlar:

- `max_ratio`: `100` (izin verilen aralık `2..10000`)
- `max_uncompressed_bytes`: `104857600` (100 MiB, izin verilen aralık `65536..2147483648`)
- `max_entries`: `1000` (izin verilen aralık `1..100000`)
- `max_depth`: `3` (izin verilen aralık `1..16`)
- `exempt_office_encrypted`: `false`

Alan adı bazlı geçersiz kılmalar `domain_archive_policies` tablosunda saklanır. Geçersiz kılma silindiğinde alan adı global ayarları yeniden devralır. Tüm daemon'lar politikayı restart gerektirmeden dinamik olarak okur.

## Admin Panel, CLI ve MCP Paritesi

Global ayarları **Admin Panel -> Karantina -> Parola korumalı arşiv ve zip-bomb politikası** altında, alan adı geçersiz kılmalarını **Admin Panel -> Alan Adları -> Arşiv politikası geçersiz kılma** altında yönetin.

| Yüzey    | Komut / Endpoint                                                                           | Amaç                                                 |
|----------|--------------------------------------------------------------------------------------------|------------------------------------------------------|
| Admin UI | `POST /admin/ui/avquarantine/archive-policy`                                               | Global arşiv politikasını kaydet (sistem yöneticisi) |
| Admin UI | `PUT /admin/ui/domains/{domainID}/archive-policy`                                          | Alan adı geçersiz kılmasını kaydet/temizle           |
| REST API | `GET/PUT /admin/av-quarantine/archive-policy`                                              | Global politikayı oku veya güncelle                  |
| REST API | `GET/PUT/DELETE /admin/domains/{domainID}/archive-policy`                                  | Alan adı politikasını oku, ayarla veya sıfırla       |
| CLI      | `hermex-admin show-archive-policy` / `set-archive-policy`                                  | Global politikayı görüntüle veya güncelle            |
| CLI      | `hermex-admin show-domain-archive-policy <domain>`                                         | Alan adı geçersiz kılmasını ve geçerli ayarı göster  |
| CLI      | `hermex-admin set-domain-archive-policy <domain> [flag'ler]`                               | Alan adı geçersiz kılması tanımla                    |
| CLI      | `hermex-admin reset-domain-archive-policy <domain>`                                        | Alan adı geçersiz kılmasını sıfırla                  |
| MCP      | `show_archive_policy` / `set_archive_policy`                                               | Global politikayı oku veya güncelle                  |
| MCP      | `show_domain_archive_policy` / `set_domain_archive_policy` / `reset_domain_archive_policy` | Alan adı geçersiz kılmalarını yönet                  |

Yalnızca sistem yöneticileri global ve alan adı arşiv politikalarını değiştirebilir. Karantina operatörleri ve alan adı yöneticileri (kendi alan adları içinde) salt-okunur erişime sahiptir.
