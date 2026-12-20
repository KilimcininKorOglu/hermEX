# Toplantı Odası Kiosk Ekran Modu ve Ekipman/İkram Rezervasyonu

hermEX, toplantı odası kapı tabletleri için `/rooms/<slug>/display` adresinde tam ekran kiosk görünümü, check-in ve gelinmeyen toplantıları otomatik serbest bırakma (auto-release), akıllı süreli hızlı rezervasyon ("Book Now"), gizli toplantı maskeleme, bağlı `DT_EQUIPMENT` ekipman rezervasyonu ve yönetici tanımlı ikram kataloğu sunar.

## Tablet Eşleştirme ve Güvenlik

**Odalar ve Ekipman** ekranından yapılandırılan her oda bir URL slug ve 64 karakter hex eşleştirme token'ı (`kiosk_token`) alır. Tablet üzerinde eşleştirme bağlantısı bir kez açılır:

```text
https://mail.example.com/rooms/<slug>/display?token=<kiosk_token>
```

SPA token'ı `POST /api/v1/public/rooms/<slug>/session` üzerinden doğrular, `HttpOnly`, `Secure` (TLS açıkken), `SameSite=Lax` imzalı `hermex_kiosk` cookie'sini saklar ve token'ı adres çubuğundan `history.replaceState` ile temizler. Token yenilendiğinde önceki tüm tablet cookie oturumları anında geçersiz olur.

İsteğe bağlı olarak oda başına 4-12 rakamlık PIN tanımlanabilir. PIN açıkken tüm mutasyon işlemleri (`book-now`, `check-in`, `end-early`, `service-requests`) PIN doğrulaması ve brute-force rate-limit kontrolünden geçer.

## Check-in ve Otomatik Serbest Bırakma (Auto-Release)

- Varsayılan genel politika (**Limitler ve Politikalar** altından yeniden başlatmadan değiştirilebilir): toplantı başlangıcından **10 dk önce** check-in açılır, **15 dk sonra** check-in yoksa oda serbest bırakılır. Oda ayarında `0` değeri genel varsayılanı devralır.
- `hermex-webmail` içindeki arka plan işçisi her 30 saniyede bir yalnızca yerel sunucudaki odaları tarar.
- Check-in süresi dolduğunda işlem `room_meeting_checkins` üzerinde atomik olarak sahiplenilir, oda takvimindeki oturum serbest bırakılır (yinelenen serilerde yalnızca o oturum `RECURRENCE-ID` + `STATUS:CANCELLED` ile iptal edilir), düzenleyene isteğe bağlı iTIP `METHOD:REPLY` (`PARTSTAT=DECLINED`) bildirimi gider ve bağlı aktif ikram/ekipman talepleri `auto_cancelled` olarak işaretlenir.

## Hızlı Rezervasyon ("Book Now") ve Gizlilik

- 15, 30 ve 60 dakikalık seçenekler sıradaki meşgul toplantıya kadar kalan süreyle otomatik sınırlandırılır (5-14 dk boşluk kaldıysa o süre teklif edilir).
- Rezervasyonlar doğrudan oda posta kutusuna standart `IPM.Appointment` olarak yazıldığı için EWS, CalDAV, ActiveSync, MAPI/HTTP ve Webmail aynı durumu görür.
- Özel veya gizli toplantılar (`PR_SENSITIVITY >= 2` veya `CLASS:PRIVATE`/`CONFIDENTIAL`) ekranda konu ve düzenleyen bilgisi gizlenerek gösterilir.

## Bağlı Ekipman ve İkram Kataloğu

Yöneticiler ikram ürünlerini (kategori, birim, varsayılan bildirim e-postası) ve odalara bağlı paylaşılabilir `DT_EQUIPMENT` kaynaklarını tanımlar. Kullanıcılar takvim davetinde veya doğrudan kapı tabletinde ikram/ekipman talebi oluşturabilir.

## Admin CLI ve MCP

`hermex-admin` alt komutları: `room-kiosk-settings`, `show-room-kiosk`, `set-room-kiosk`, `rotate-room-kiosk-token`, `list-catering-items`, `create-catering-item`, `delete-catering-item`, `list-room-requests`, `set-room-request-status`, `list-room-checkins`.

MCP araçları: `show_room_kiosk_settings`, `set_room_kiosk_settings`, `list_room_kiosks`, `show_room_kiosk`, `set_room_kiosk`, `rotate_room_kiosk_token`, `list_catering_items`, `create_catering_item`, `delete_catering_item`, `list_room_service_requests`, `set_room_service_request_status`, `list_room_checkins`.
