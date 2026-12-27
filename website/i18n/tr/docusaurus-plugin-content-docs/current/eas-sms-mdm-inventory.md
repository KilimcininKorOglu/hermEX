# ActiveSync SMS Eşitleme ve MDM Cihaz Envanteri

Bu doküman hermEX içinde Exchange ActiveSync SMS eşitleme (`[MS-ASMS]`) desteğini ve MDM uyumlu cihaz envanteri dışa aktarımını açıklar.

## Genel Bakış

- **EAS SMS Eşitleme (`[MS-ASMS]`, `[MS-ASCMD]` 2.2.3.27.6):** Mobil cihazlar `airsync:Class` değerini `SMS` yaparak mail klasörleri içinde SMS öğelerini eşitler. SMS iletileri `IPM.Note.Mobile.SMS` sınıfıyla saklanır ve `"Ad" [MOBILE:numara]` adres biçimi kayıpsız korunur.
- **Outbound SMS Bildirimi (`[MS-ASMS]` 3.1.4.3):** Cihazlar `Settings > DeviceInformation > Set` (`EnableOutboundSMS` ve `PhoneNumber`) üzerinden aktarım yeteneğini bildirir. `EnableOutboundSMS` (`0` veya `1`) ve `PhoneNumber` uzunluğu (`<= 1024` byte) doğrulanır; harici GSM/SMS gateway entegrasyonu yoktur.
- **Politika Zorlaması (`[MS-ASPROV]` 2.2.2.16):** Çözümlenen EAS politikası (varsayılan, domain, posta kutusu) `AllowTextMessaging = 0` olduğunda SMS `Sync` ve `GetItemEstimate` istekleri status `4`, `Settings` `EnableOutboundSMS=1` isteği status `7` döndürür.
- **MDM Cihaz Envanteri İhracı:** Yöneticiler kalıcı ActiveSync cihaz bilgilerini (kullanıcı, domain, OS, OS dili, model, IMEI, telefon numarası, operatör, outbound SMS bayrağı, EAS sürümü, senkron zamanları, remote wipe durumu, onaylanan/beklenen policy key ve uyum durumu) JSON veya CWE-1236 korumalı RFC 4180 CSV olarak dışa aktarır.

## Protokol Davranışı

### Sync ve GetItemEstimate

- İstemciler koleksiyon bazında `<Options><Class>SMS</Class></Options>` göndererek SMS eşitlemesini seçer. Bir mail koleksiyonunda en fazla iki `<Options>` bloğu (`Email` ve `SMS`) kabul edilir.
- İstemci `Class=SMS` istemedikçe sunucu SMS öğelerini göndermez.
- Protokol `14.0` yalnızca `Inbox`, `Outbox` ve `Sent Items` klasörlerinde SMS destekler. Protokol `14.1`, `16.0` ve `16.1` tüm mail klasörlerinde SMS destekler.
- İkiden fazla `<Options>` bloğu, yinelenen sınıf, bilinmeyen sınıf, nesne klasöründe `Email`/`SMS` veya geçersiz `FilterType` (`> 5`) status `4` döndürür.
- Sticky option kuralları `[MS-ASMS]` 3.1.4.1.1.1 ile uyumludur: daha önce açık olan bir sınıf bırakıldığında `<SoftDelete>` gönderilir (`14.1+` için `<Class>SMS</Class>` eklenir, `14.0` için eklenmez).

### Add, Change, Delete, ItemOperations, Search ve Find

- **Add (`Class=SMS`):** İstemcinin gönderdiği `email2:ConversationId` veya `email2:ConversationIndex` alanlarını öğe status `6` ile reddeder. `Importance` (`0..2`), `Read` (`0`/`1`), `InternetCPID`, `Flag` ve `From`/`To` uzunluğunu (`<= 32768`) doğrular. Yanıtta `ServerId`, `email2:ConversationId` ve `email2:ConversationIndex` döndürür.
- **Change:** SMS öğesinde yalnızca `email:Read` ve `email:Flag` güncellenebilir. Diğer alanlar status `6` ile reddedilir.
- **Delete:** Öğeyi soft-delete eder ve `14.1+` yanıtlarında `<Class>SMS</Class>` ekler.
- **ItemOperations / Search / Find:** `Fetch`, `Search` (`<And>` içinde `<Class>SMS</Class>` filtresi dahil) ve `Find`, SMS öğeleri için `<Class>SMS</Class>` ve `[MS-ASMS]` alanlarını döndürür.

### Politika Uyum Durumları

Her cihaz kaydında `ackedPolicyKey`, `expectedPolicyKey` ve `policyCompliance` alanları bulunur:

| Durum                | Anlamı                                                                    |
|----------------------|---------------------------------------------------------------------------|
| `no_policy`          | Geçerli politika temel `1` anahtarına karşılık gelir.                     |
| `compliant`          | Cihaz güncel `expectedPolicyKey` değerini onayladı.                       |
| `pending`            | Politika provizyon gerektiriyor; cihaz güncel anahtarı henüz onaylamadı.  |
| `not_compliant`      | Cihaz politikayı eksik uyguladı veya reddetti (`Provision` status `139`). |
| `externally_managed` | Cihaz harici MDM tarafından yönetiliyor (`Provision` status `145`).       |
| `wipe_pending`       | Tam veya hesap silme isteği kuyrukta veya onay bekliyor.                  |
| `wiped`              | Cihaz uzaktan silme işlemini onayladı.                                    |

## Admin Panel, API, CLI ve MCP

Canlı ActiveSync oturumları (`/admin/mobile-devices`, `/admin/ui/mobile-devices`) yalnızca sistem yöneticilerine açıktır. Kalıcı MDM cihaz envanterine sistem yöneticileri (tüm domainler) ve domain yöneticileri (yalnızca kendi domainleri, fail-closed) erişebilir:

- **Web UI:** `/admin/ui/mobile-devices/inventory` (domain, kullanıcı, OS ve uyum filtresi; CSV/JSON indirme bağlantıları).
- **REST API:**
  - `GET /admin/mobile-devices/inventory?domain=&user=&compliance=&os=&format=json|csv`
  - `GET /admin/mobile-devices/export?format=csv|json&domain=&user=&compliance=&os=`
- **CLI:**
  ```sh
  hermex-admin -config /etc/hermex/config.json device-inventory --domain=example.com --format=csv --output=devices.csv
  ```
- **MCP:** `list_device_inventory` ve `export_device_inventory` (`domain`, `user`, `compliance`, `os`, `format`).

Tüm CSV çıktıları CRLF satır sonu kullanır ve `=`, `+`, `-`, `@`, sekme veya CR ile başlayan hücrelerin önüne `'` ekleyerek spreadsheet formula injection (CWE-1236) riskini engeller. Boş JSON listeleri `"devices": []` döndürür.
