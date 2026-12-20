# Kişi Tekilleştirme ve Zenginleştirme

hermEX; CardDAV, Exchange ActiveSync (EAS), MAPI/ROP, EWS, JMAP ve Webmail genelinde veri kaybı olmadan yinelenen kişi tespiti, yerel profil zenginleştirme, tek tıkla birleştirme ve geri alma (Undo) desteği sunar.

## Yetenekler

- **Yinelenen tespiti:** E-posta adreslerini (1-3 slot ve RFC 5233 `+tag` temel biçimleri), `VCardUID` değerini, normalize edilmiş telefon numaralarını (tüm rakamlar ve son 10 hane) ve Türkçe/diacritic katlanmış Jaro-Winkler + token sıralı ad benzerliğini karşılaştırır. Kişisel dağıtım listeleri (`IPM.DistList`) tarama dışında tutulur.
- **Klasörler arası tarama:** Varsayılan olarak ana `Contacts` klasörünü tarar; `cross_folder` etkinse ve operatör politikası izin veriyorsa kullanıcı tarafından oluşturulan tüm `IPF.Contact` alt klasörlerini kapsar.
- **Yalnızca yerel zenginleştirme:** Eksik kişi alanlarını yalnızca kurum kapsamlı görünür GAL kayıtlarından (`HideFromGAL` kurallarına uyarak) ve son `Inbox` / `Sent Items` başlıkları ile düz metin imzalarından önerir. Mevcut dolu alanlar ezilmez ve harici API çağrısı yapılmaz.
- **Veri kayıpsız birleştirme:** İsteğe bağlı alan seçimlerini (`overrides`) uygular, boş skaler MAPI alanlarını doldurur, e-postaları 1-3 slotlarına yerleştirir (taşan adresler `NOTE` alanına yazılır), çakışan telefon numaralarını `NOTE` içinde korur, kategorileri ve notları birleştirir, eksik istemci özelliklerini kopyalar, birincilde yoksa fotoğrafı aktarır ve ikincil kayıtları dumpster'a alır.
- **Tek tıkla geri alma (Undo):** Birleştirme snapshot kayıtlarını MariaDB `contact_merge_history` tablosunda tutar. Geri alma işlemi birincil kaydın özellik ve fotoğrafını eski haline döndürür ve ikincil kayıtları IMAP indeksini veya EML önbelleğini etkilemeden `RecoverObject` ile kurtarır.

## Webmail

**Kişiler** sayfasında **Tekilleştir ve Zenginleştir** düğmesini açın. Sihirbaz üç sekme içerir:

1. **Yinelenenler:** Kümeleri inceleyin, birincil kaydı ve çakışan alanları seçin, tek kümeyi veya yüksek güvenilirlikli (`>= 0.90`) kümeleri toplu birleştirin.
2. **Zenginleştirme:** GAL ve son e-postalardan önerilen eksik alanları seçip uygulayın.
3. **Birleştirme Geçmişi:** Son birleştirmeleri görüntüleyin ve saklama süresi içinde tek tıkla geri alın.

Paylaşılan ve Team Workspace kişi defterleri (`?owner=`) mevcut klasör yetkilerini uygular.

## Admin Panel, REST, CLI ve MCP

- **Operatör Politikası:** **Limits / Settings** altında `enabled`, `allow_gal_enrichment`, `allow_mail_enrichment`, `allow_cross_folder`, `name_similarity_threshold` (`0.60-1.00`), `max_mail_scan_messages` (`10-1000`) ve `undo_retention_days` (`1-365`) ayarlarını yönetin (`POST /admin/ui/limits/contact-dedup`, `GET/PUT /admin/contact-dedup-settings`).
- **Admin UI:** `/admin/ui/contact-dedup` (çoklu pod ortamında dahili pod köprüsü üzerinden çalışır).
- **CLI (`hermex-admin`):** `contact-dedup-settings`, `scan-contact-duplicates`, `merge-contact-duplicates`, `contact-merge-history`, `undo-contact-merge` ve `enrich-contacts`.
- **MCP Araçları:** `show_contact_dedup_settings`, `set_contact_dedup_settings`, `scan_contact_duplicates`, `merge_contact_duplicates`, `batch_merge_contact_duplicates`, `list_contact_merge_history`, `undo_contact_merge`, `scan_contact_enrichment` ve `apply_contact_enrichment`.
