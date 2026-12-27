# Outlook `.msg` (`MS-OXMSG`) İçe ve Dışa Aktarma

hermEX, `.eml`, `.mbox` ve `.pst` araçlarının yanında tekil Microsoft Outlook `.msg` dosyalarını okuyup yazmak için saf Go ile yazılmış `[MS-CFB]` Compound File Binary taşıyıcısı ve `[MS-OXMSG]` dönüştürücüsü içerir.

## Desteklenen Özellikler

- **Okuma ve Yazma (Unicode)**: `STORE_UNICODE_OK` (`0x00040000`) üst düzey iletiler, alıcılar (`__recip_version1.0_#XXXXXXXX`), dosya ekleri (`__attach_version1.0_#XXXXXXXX`), gömülü iletiler (`ATTACH_EMBEDDED_MSG = 5`), sabit/değişken/çok değerli özellikler ve `__nameid_version1.0` adlandırılmış özellik eşlemeleri (`PS_INTERNET_HEADERS` için küçük harf CRC-32 özeti dahil).
- **Eski Dosya Okuma Uyumluluğu**: Unicode olmayan ANSI `PT_STRING8` akışları ve `[MS-OXRTFCP]` sıkıştırılmış/sıkıştırılmamış RTF gövde geri dönüşü (`\fromhtml` kapsüllenmiş HTML ve düz metin çıkarımı).
- **Güvenlik ve Sınırlar**: Döngü algılamalı 128 MiB CFBF akış okuma sınırı, Webmail yüklemelerinde ClamAV virüs taraması ve posta kutusu kotası denetimi, depoya aktarımda `Message-ID` ile tekilleştirme ve Admin, CLI ile MCP genelinde domain kapsamlı RBAC kontrolü.

## Arayüzler

- **Webmail API**:
  - `GET /api/v1/mail/export?id=<id>&format=msg` (`application/vnd.ms-outlook` ve `filename="message.msg"` döner, IRM `Export` izni ve posta kutusu denetim kaydını uygular).
  - `POST /api/v1/mail/import` (base64 `.eml` veya `.msg` kabul eder, CFBF imzasını otomatik algılar veya isteğe bağlı `"format": "msg"` değerini kullanır, kota ve ClamAV taramasını uygular).
- **Webmail Arayüzü**: İleti araç çubuğunda **EML olarak dışa aktar** düğmesinin yanında **MSG olarak dışa aktar** düğmesi ve `.eml,.msg` kabul eden içe aktarma seçicisi.
- **Admin REST**:
  - `GET /admin/users/{email}/export-msg?folder=<name>&uid=<uid>` (denetimli hassas dışa aktarma).
  - `POST /admin/migrations/import-msg` (multipart `file`, `email`, isteğe bağlı `default_folder`, `dry_run`, `skip_dedup`).
- **Admin Panel**: `/admin/ui/migration` sayfasında yapılandırılan yükleme sınırını kullanan **MSG içe aktar** formu.
- **CLI (`hermex-admin`)**:
  - `hermex-admin -config /etc/hermex/config.json export-msg <email> <folder> <uid> <dest-file>`
  - `hermex-admin -config /etc/hermex/config.json import-msg <email> <src-file> [--folder=<name>] [--dry-run] [--skip-dedup]`
- **MCP**: `export_msg` (`email`, `folder`, `uid`) ve `import_msg` (`email`, `data_base64`, isteğe bağlı `default_folder`, `dry_run`, `skip_dedup`).
- **Çoklu Pod Eşitliği**: Podbridge üzerinden farklı podlardaki posta kutularında doğrudan çalışır.
