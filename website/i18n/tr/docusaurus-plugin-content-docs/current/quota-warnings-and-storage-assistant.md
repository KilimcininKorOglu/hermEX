---
id: quota-warnings-and-storage-assistant
title: Otomatik Kota Uyarıları ve Depolama Asistanı
sidebar_label: Kota Uyarıları ve Depolama
description: Kurum/domain override destekli çoklu eşikli kota uyarıları (%80/%90/%95), yönetici eskalasyonu ve Webmail self-service Depolama Asistanı.
keywords: [kota uyarısı, depolama asistanı, ek silme, online archive, JMAP RFC 9425]
---

# Otomatik Kota Uyarıları ve Depolama Asistanı

hermEX, posta kutusu kullanımını yapılandırılabilir çoklu yüzdelik eşiklere (varsayılan `80,90,95`) göre izler. Posta kutusu daha yüksek bir eşiğe ulaştığında `cooldown` süresini beklemeden anında bildirim gönderir, kritik eşikte isteğe bağlı olarak yöneticiye uyarı iletir ve Webmail içinde kullanıcıların kendi alanını temizleyebileceği Depolama Asistanı sunar.

## Çoklu Eşik Politikaları ve Eskalasyon

- **Global varsayılanlar:** **Admin Panel > Sistem E-posta Şablonları** (`system_email_settings`) altında `80,90,95` eşikleri, `24` saat `cooldown`, `60` dakika kontrol aralığı ve isteğe bağlı yönetici bildirimi (`notify_admin: false`, `admin_threshold_pct: 95`) yapılandırılır.
- **Kapsamlı override:** Kurum ve domain bazında eşik, `cooldown`, etkinleştirme ve yönetici e-postası ezilebilir (`domain alias -> canonical domain -> kurum -> global`).
- **Anında üst eşik yükseltmesi:** `%80` uyarısı aldıktan sonra kullanım `%90` veya `%95` seviyesine çıkarsa bekleme süresi dolmadan yeni bildirim gönderilir.
- **Otomatik sıfırlama:** Kullanım en düşük eşiğin altına indiğinde uyarı kaydı silinir ve `mailbox.quota.cleared` `webhook` olayı üretilir.
- **Webhook ve metrikler:** `mailbox.quota.warning` ve `mailbox.quota.cleared` olaylarını, Prometheus metriklerini (`hermex_quota_warnings_sent_total`, `hermex_quota_warning_mailboxes`, `hermex_quota_critical_mailboxes`) ve alert metriklerini (`quota_warning_mailboxes`, `quota_critical_mailboxes`) yayınlar.
- **JMAP RFC 9425 uyumu:** `Quota/get` yanıtı `warnLimit` (`PR_STORAGE_QUOTA_LIMIT`), `softLimit` (`PR_PROHIBIT_SEND_QUOTA`) ve `hardLimit` (`PR_PROHIBIT_RECEIVE_QUOTA`) alanlarını döndürür.

## Webmail Self-Service Depolama Asistanı

- **Ayrı `/storage` sayfası:** Canlı kullanım çubuğu, eşik rozetleri (`%80`, `%90`, `%95`), klasör dağılımı ve 3 sekme sunar: **En büyük iletiler**, **En büyük ekler**, **En eski yazışmalar**.
- **Sol menü kota çubuğu ve uyarı bandı:** Ayarlar bağlantısının üstünde canlı kullanım göstergesi bulunur. Eşik aşıldığında üstte kapatılabilir uyarı bandı görünür (`localStorage` kullanılmaz, yalnızca React state).
- **Tek tıkla temizleme aksiyonları:**
  - **Arşivle:** Online Archive etkinse oraya (yoksa yerel Arşiv klasörüne) taşır ve birincil kotayı hemen açar.
  - **Çöp / Kalıcı Sil:** Çöp Kutusuna taşır veya doğrudan Recoverable Items alanına soft-delete yaparak kotayı hemen açar (Litigation Hold korunur).
  - **Çöp / Spam Boşalt:** İlgili klasörleri tek tıkla boşaltarak kotayı anında düşürür.
  - **Eki Sil (İletiyi Koru):** S/MIME korumalı (`PrSmimeOriginal`) olmayan iletilerde ek dosyasını kaldırıp ileti gövdesini saklar; Litigation Hold aktifse copy-on-write sürüm kopyası korunur.
- **Doğrudan yönlendirme:** Varsayılan kota uyarı e-postası kullanıcıyı doğrudan `<webmail_base>/storage` adresine götürür.

## Admin REST API, CLI ve MCP Eşitliği

| İşlem                            | REST API                                             | CLI (`hermex-admin`)                                  | MCP Aracı                     |
|----------------------------------|------------------------------------------------------|-------------------------------------------------------|-------------------------------|
| Global eşik ve yönetici ayarları | `PUT /admin/email-templates/settings`                | `set-system-email-settings --thresholds=80,90,95 ...` | `set_system_email_settings`   |
| Override politikalarını listele  | `GET /admin/quota-warnings/policies`                 | `list-quota-warning-policies`                         | `list_quota_warning_policies` |
| Kurum/domain override kaydet     | `PUT /admin/quota-warnings/policies`                 | `set-quota-warning-policy <org\|domain> <id> ...`     | `set_quota_warning_policy`    |
| Override sil                     | `DELETE /admin/quota-warnings/policies/{scope}/{id}` | `delete-quota-warning-policy <org\|domain> <id>`      | `delete_quota_warning_policy` |
| Aktif uyarı durumlarını listele  | `GET /admin/quota-warnings/states`                   | `list-quota-warning-states`                           | `list_quota_warning_states`   |
| Anlık tarama başlat              | `POST /admin/quota-warnings/sweep`                   | `run-quota-warning-sweep`                             | `run_quota_warning_sweep`     |
| Kullanıcı uyarı durumunu sıfırla | `POST /admin/quota-warnings/reset/{email}`           | `reset-quota-warning-state <email>`                   | `reset_quota_warning_state`   |
