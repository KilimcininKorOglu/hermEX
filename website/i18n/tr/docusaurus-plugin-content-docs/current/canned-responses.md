# Hazır Yanıtlar ve Şablon Kütüphanesi

hermEX; Yönetim Paneli, CLI, MCP sunucusu ve Webmail SPA genelinde ortak çalışan bir şablon kütüphanesi sunar. Şablonlar MariaDB içinde (`domain_canned_responses`, `canned_response_teams` ve `canned_response_attachments`) saklandığı için değişiklikler restart gerektirmeden ve dosya senkronizasyonu olmadan tüm cluster pod'larında anında geçerli olur.

## Paylaşım Kapsamları

- **Alan adı (`domain`)**: Sistem veya domain yöneticileri tarafından yönetilir. İlgili domain'deki tüm aktif kullanıcılara salt-okunur olarak görünür.
- **Ekip (`team`)**: Bir veya daha fazla `team_workspaces` çalışma alanının üyeleriyle paylaşılır. Yöneticiler aynı domain'deki herhangi bir çalışma alanını bağlayabilir. Webmail kullanıcıları yalnızca üye oldukları ekipler için ekip şablonu oluşturabilir ve düzenleyebilir.
- **Kişisel (`personal`)**: Yalnızca şablon sahibi kullanıcıya özeldir. Önceden `PrWebmailSettings` içinde tutulan kişisel şablonlar ilk `GET /api/v1/templates` çağrısında otomatik olarak MariaDB'ye taşınır.

Farklı domain'e ait workspace ID'leri `400 Bad Request` ile reddedilir. Kullanıcılar `domain` şablonu oluşturamaz, başka kullanıcının şablonunu düzenleyemez veya üye olmadıkları bir ekiple paylaşım yapamaz.

## Varsayılan Alıcılar

Her şablon isteğe bağlı varsayılan alıcı listeleri tutabilir:

- `default_to`
- `default_cc`
- `default_bcc`

Her alanda en fazla 20 tekil e-posta adresi kabul edilir (`net/mail.ParseAddress` ile doğrulanır, kontrol karakterleri ve satır sonları reddedilir). Webmail ileti oluşturma ekranında şablon eklendiğinde bu adresler tekrar oluşmadan mevcut listelere birleştirilir ve gerekirse `Cc` / `Bcc` satırları otomatik açılır.

## Dinamik Yer Tutucular

Yalnızca bilinen anahtarlar hem tek süslü (`{key}`) hem çift süslü (`{{key}}`) sözdiziminde değiştirilir. Bilinmeyen ifadeler olduğu gibi bırakılır; böylece JSON veya CSS parçaları bozulmaz.

| Anahtar         | Açıklama                                                                     |
|-----------------|------------------------------------------------------------------------------|
| `first_name`    | Alıcının adı (kişi kaydındaki `firstName`, yoksa `sender_name` ilk kelimesi) |
| `last_name`     | Alıcının soyadı                                                              |
| `company`       | Alıcının şirketi                                                             |
| `title`         | Alıcının ünvanı                                                              |
| `email`         | Birincil alıcı e-posta adresi                                                |
| `sender_name`   | Alıcı veya gönderenin görünen adı                                            |
| `sender_email`  | Alıcı veya gönderenin e-posta adresi                                         |
| `my_name`       | Oturum açan kullanıcının görünen adı                                         |
| `my_email`      | Oturum açan kullanıcının e-posta adresi                                      |
| `my_first_name` | Oturum açan kullanıcının adı                                                 |
| `my_company`    | Oturum açan kullanıcının şirketi (`PrCompanyName`)                           |
| `subject`       | İletinin konusu                                                              |
| `date`          | Yerel tarih (`YYYY-MM-DD`)                                                   |
| `time`          | Yerel saat (`HH:MM`)                                                         |

HTML düzenleme modunda yerleştirilen değerler XSS'e karşı HTML-escape edilir.

## Yeniden Kullanılabilir Dosya Ekleri

Her şablonda en fazla **5 dosya eki**, ek başına **5 MiB** ve toplamda **10 MiB** sınırı uygulanır.

- Yüklenen dosyalar `mta.ScanStored` ile taranır (ClamAV; erişilemezse fail-open). Zararlı içerik `422 Unprocessable Entity` ile reddedilir.
- İndirmeler `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store` başlıklarıyla ve yalnızca doğrulanmış magic byte eşleşmelerinde `application/pdf` veya `image/*` (aksi halde `application/octet-stream`) Content-Type ile sunulur.
- Webmail ileti oluşturma ekranında ekli şablon seçildiğinde dosyalar oturum çereziyle indirilip taslağa otomatik eklenir.

## API, Yönetim Paneli, CLI ve MCP

- **Webmail API**:
  - `GET /api/v1/templates` yanıtı `templates` (kişisel), `teamTemplates` (ekip) ve `sharedTemplates` (alan adı) listelerini döner.
  - `POST /api/v1/templates` varsayılan `default_to`, `default_cc`, `default_bcc`, `scope` ve `workspace_ids` alanlarıyla oluşturur/günceller.
  - `DELETE /api/v1/templates?id=<n>` veya `?name=<str>` sahibi olunan şablonu siler.
  - `POST /api/v1/templates/{id}/attachments`, `GET /api/v1/templates/{id}/attachments/{attID}`, `DELETE /api/v1/templates/{id}/attachments/{attID}`.
- **Admin REST**:
  - `GET/POST /admin/domains/{domainID}/canned-responses`, `PUT/DELETE /admin/domains/{domainID}/canned-responses/{id}`.
  - `POST/GET/DELETE /admin/domains/{domainID}/canned-responses/{id}/attachments[/{attID}]`.
- **Yönetim Paneli**: Domain detay sayfası -> **Paylaşımlı Hazır Yanıtlar** paneli (kapsam, ekip çalışma alanları, varsayılan alıcılar, ek yükleme/indirme/silme).
- **CLI**: `list-canned-responses`, `create-canned-response`, `update-canned-response`, `delete-canned-response` (`--scope=`, `--owner=`, `--to=`, `--cc=`, `--bcc=`, `--workspaces=`) ile `list-canned-attachments`, `add-canned-attachment`, `delete-canned-attachment`.
- **MCP**: `list_canned_responses`, `create_canned_response`, `update_canned_response`, `delete_canned_response`, `list_canned_response_attachments`, `add_canned_response_attachment`, `delete_canned_response_attachment`.
