---
title: IMAP UIDONLY, INPROGRESS, LIST-MYRIGHTS ve LITERAL-
---

# IMAP UIDONLY, INPROGRESS, LIST-MYRIGHTS ve LITERAL-

hermEX, `internal/imap` katmanında hem STARTTLS (`143`) hem implicit TLS (`993`) dinleyicilerinde dört modern IMAP uzantısını destekler.

## UIDONLY (RFC 9586)

- `CAPABILITY` yanıtında `UIDONLY` olarak duyurulur ve oturum bazında `ENABLE UIDONLY` ile etkinleştirilir.
- Sıra numarası kullanan komutları (`FETCH`, `STORE`, `SEARCH`, `SORT`, `THREAD`, `COPY`, `MOVE` ve `REPLACE`) etiketli `BAD [UIDREQUIRED]` ile reddeder.
- `UID SEARCH`, `ESEARCH`, `UID SORT` ve `UID THREAD` içinde (`NOT`, `OR` ve parantez içleri dahil) çıplak `<sequence-set>` ölçütlerini `BAD [UIDREQUIRED]` ile reddeder; `UID <sequence-set>` ve kayıtlı arama `$` kullanımına izin verir.
- `SELECT` / `EXAMINE` sırasında 4. `QRESYNC` parametresi (sequence match data) geldiğinde `BAD [UIDREQUIRED]` döner.
- `UID FETCH`, `UID STORE`, `QRESYNC` ve `NOTIFY` güncellemelerinde `* <seq> FETCH (...)` yerine `* <uid> UIDFETCH (...)` üretir.
- `EXPUNGE`, `UID EXPUNGE`, `UID MOVE`, `UID REPLACE`, mailbox poll ve `NOTIFY` silmelerinde `* <seq> EXPUNGE` yerine `* VANISHED <uid-set>` üretir.

## INPROGRESS (RFC 9585)

- `CAPABILITY` yanıtında `INPROGRESS` olarak duyurulur.
- Uzun süren `FETCH`, `STORE`, `SEARCH`, `ESEARCH`, `SORT`, `THREAD`, `COPY`, `MOVE` ve `EXPUNGE` döngülerinde `* OK [INPROGRESS ("<tag>" <progress> <goal>)] Processing` yanıtı gönderir.
- Varsayılan bildirim aralığı 10 saniyedir (RFC 9585 §4 önerisi 10 ila 15 saniyedir).
- Boş veya `]` karakteri içeren tag değerlerini `NIL` olarak yazar.
- `progress >= goal` durumunda veya final tagged yanıtta `INPROGRESS` göndermez.

## LIST-MYRIGHTS (RFC 8440)

- `CAPABILITY` yanıtında `LIST-MYRIGHTS` olarak duyurulur.
- Kişisel klasörler, Online Archive klasörleri, paylaşılan `Other Users` klasörleri ve yerel veya uzak public folder kayıtları için `LIST ... RETURN (MYRIGHTS)` destekler.
- Eşleşen her `* LIST ...` satırının hemen ardından `* MYRIGHTS <mailbox> <rights>` satırını gönderir.
- Seçilemeyen namespace kök klasörlerini ve doğrudan eşleşmeyen `RECURSIVEMATCH` üst klasörlerini atlar.

## LITERAL- ve LITERAL+ (RFC 7888)

- Varsayılan olarak `LITERAL-` (`imap_literal_plus = false`) aktiftir; non-synchronizing literal (`{n+}` ve `~{n+}`) boyutu `4096` bayt ile sınırlıdır.
- RFC 7888 §5 gereği `LITERAL-` ve `LITERAL+` aynı anda asla duyurulmaz.
- `LITERAL-` modunda `4096` baytı aşan non-synchronizing literal reddedilir:
  - Kimlik doğrulamalı ve sunucu literal tavanı içindeki `APPEND` komutları yük boşaltıldıktan sonra etiketli `BAD [TOOBIG]` alır ve bağlantı açık kalır.
  - Diğer tüm komutlar (ve kimliksiz veya tavan üstü literaller) etiketsiz `BYE [TOOBIG]` alır ve bağlantı kapanır.
- Operatörler `cmd/imap` yeniden başlatmadan `LITERAL-` ve `LITERAL+` arasında geçiş yapabilir:
  - **Admin UI:** Sınırlar sayfası, `IMAP LITERAL+ aç` onay kutusu.
  - **CLI:** `hermex-admin set-size-limits --imap-literal-plus=on|off`
  - **MCP:** `set_size_limits` ile `{"settings": {"imap_literal_plus": true}}`

## FETCH Sırasında Güncel Flag Yenileme (RFC 9051 §5.2)

- `FETCH` ve `UID FETCH`; istek `FLAGS`, `MODSEQ`, `CHANGEDSINCE` içerdiğinde veya `BODY[...]` gibi non-peek bir gövde okuduğunda bellek içi flag durumunu posta kutusundan yeniler.
- Dışarıdan yapılan flag değişiklikleri (örneğin Webmail takip bayrağı, EWS, MAPI veya ActiveSync) öncesinde `NOOP` gerekmeden hemen görünür.
- Non-peek `BODY[...]` istekleri `\Seen` eklerken dışarıdan konan flag'leri ezmez.
- `FETCH` sırasında sıra numaraları sabit kalır; etiketsiz `EXPUNGE` ve `EXISTS` güncellemeleri RFC 9051 §7.5.1 gereği `NOOP`, `CHECK` veya `IDLE` komutuna bırakılır.
