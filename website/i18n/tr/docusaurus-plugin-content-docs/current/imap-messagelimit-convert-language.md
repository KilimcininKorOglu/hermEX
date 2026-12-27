---
title: IMAP MESSAGELIMIT, CONVERT ve LANGUAGE / I18NLEVEL=2
---

# IMAP MESSAGELIMIT, CONVERT ve LANGUAGE / I18NLEVEL=2

hermEX, hem STARTTLS (`143`) hem de implicit TLS (`993`) dinleyicilerinde `internal/imap` içinde üç IMAP uzantısını daha uygular.

> RFC numarası notu: IMAP `MESSAGELIMIT` uzantısını **RFC 9738** (Mart 2025, Experimental) tanımlar. **RFC 9755** (Mart 2025) ise hermEX'in zaten desteklediği IMAP UTF-8 (`UTF8=ACCEPT`) standardıdır.

## MESSAGELIMIT (RFC 9738)

- Büyük posta kutularına sahip mevcut istemcileri etkilememek için `size_limits.imap_message_limit` varsayılan olarak `0` (kapalı) gelir.
- Pozitif bir `N` değeri girildiğinde `CAPABILITY` yanıtında `MESSAGELIMIT=N` duyurulur. Değişiklikler `cmd/imap` yeniden başlatılmadan canlı uygulanır.
- Atomik komutlar:
  - `N` iletiyi aşan `COPY` / `UID COPY` komutları `NO [MESSAGELIMIT N <lastUID>]` ile reddedilir ve hiç ileti kopyalanmaz.
  - `N` adetten fazla ileti grubu içeren `APPEND` (`MULTIAPPEND` dahil) komutları `NO [MESSAGELIMIT N]` ile reddedilir ve hiç ileti eklenmez.
- Kısmi azalan komutlar (RFC 9738 bölüm 3.1):
  - `FETCH` / `UID FETCH` (`PARTIAL` olmadan), `SEARCH` / `UID SEARCH`, `STORE` / `UID STORE`, `MOVE` / `UID MOVE` ve `UID EXPUNGE` en fazla en yüksek UID'li `N` iletiyi büyükten küçüğe işler ve `OK [MESSAGELIMIT N <lastUID>]` döndürür.
  - `PARTIAL` aralığı `N` değerini aşan `FETCH` / `UID FETCH` komutları `NO [MESSAGELIMIT N]` ile reddedilir.
  - `SEARCH RETURN (SAVE)` komutu kaydedilen `SEARCHRES` (`$`) sonucunu işlenen alt kümeye kırpar (RFC 9738 bölüm 3.4).
  - Posta kutusu `N` iletiden büyükse `SORT` / `THREAD` komutları `NO [MESSAGELIMIT N]` döndürür (RFC 9738 bölüm 3.3).
- `EXPUNGE`, `CLOSE` ve `STATUS UNSEEN` komutlarına hiçbir sınır uygulanmaz (RFC 9738 bölüm 3.1).
- Normal ve `UIDONLY` oturumlarında geçerli `UIDAFTER <uid>` ve `UIDBEFORE <uid>` `SEARCH` anahtarları eklenir (RFC 9738 bölüm 3.2).
- Yönetim seçenekleri:
  - **Admin UI:** Limits sayfası, `IMAP komut başına ileti sınırı (0 = kapalı)`.
  - **CLI:** `hermex-admin set-size-limits --imap-message-limit=<N>`
  - **MCP:** `set_size_limits` (`{"settings": {"imap_message_limit": N}}`)

## CONVERT (RFC 5259)

- `CAPABILITY` yanıtında `BINARY` ile birlikte `CONVERT` olarak duyurulur.
- Saklanan iletileri hiçbir zaman değiştirmez ve `\Seen` bayrağını işaretlemez.
- `CONVERSIONS <src-mime> <dst-mime>` komutu tam ve joker (`*`, `type/*`) sorguları destekler ve desteklenen parametrelerle (`"charset"`, `"unknown-character-replacement"`) `CONVERSION` satırları döndürür.
- `CONVERT` ve `UID CONVERT` komutları şu öğeleri destekler:
  - `BINARY[part]<partial>`, `BINARY.SIZE[part]`, `BODYPARTSTRUCTURE[part]` ve `AVAILABLECONVERSIONS[part]`.
  - `BODY[HEADER]`, `BODY[part.HEADER]` ve `BODY[part.MIME]` (`NIL` hedef ve `CHARSET` parametresi zorunludur; RFC 2047 encoded-word değerlerini dönüştürür, tanınmayanları korur).
  - Varsayılan hedef `NIL` (`text/html` içeriğini `text/plain` biçimine dönüştürür; diğer metin türlerini korur).
- Saf Go dönüşüm kapsamı:
  - `text/plain` -> `text/plain` (ISO-8859-1 ile ISO-8859-8 arası, ISO-8859-15, Windows-1254, US-ASCII, UTF-8 ve diğer IANA charset tabloları).
  - `text/html` -> `text/plain` (`<script>`/`<style>` içeriklerini temizler, satır ve tablo ayraçlarını korur, HTML entity değerlerini çözer) ve `text/html` -> `text/html`.
  - `text/csv`, `text/css`, `text/enriched` ve `text/xml` için charset dönüşümü.
- Hata kuralları:
  - `unknown-character-replacement` olmadan hedef charset'te temsil edilemeyen karakterler veya 4 bayttan uzun replacement değerleri `(ERROR ... BADPARAMETERS ...)` döndürür.
  - Üstbilgi dönüşümünde `CHARSET` eksikse `(ERROR ... MISSINGPARAMETERS ...)` döndürür.
  - `UID CONVERT` çıktısında `UID` ilk sırada, `BODYPARTSTRUCTURE` ise `BINARY` öğesinden önce yer alır.
  - `MESSAGELIMIT=N` etkinken `N` adetten fazla ileti istenirse `NO [MAXCONVERTMESSAGES N]` döndürülür.

## LANGUAGE ve I18NLEVEL=2 (RFC 5255)

- `CAPABILITY` yanıtında `LANGUAGE` ve `I18NLEVEL=2` olarak duyurulur.
- `LANGUAGE` kimlik doğrulama öncesi dahil tüm bağlantı durumlarında geçerlidir:
  - Argümansız çağrıldığında `* LANGUAGE (EN TR i-default)` döndürür.
  - RFC 4647 dil aralıklarıyla (veya `"default"` ile) oturum dilini değiştirir, `* LANGUAGE (<tag>)` döndürür ve oturum açılmışsa RFC 5255 bölüm 3.4 `TRANSLATION` alanlarını içeren `* NAMESPACE` yanıtını gönderir (rev1'de Modified UTF-7, `UTF8=ACCEPT`/`IMAP4rev2` etkinken UTF-8).
  - `[RESP-CODE]` belirteçlerini koruyarak okunabilir durum metinlerini yerelleştirir.
- `COMPARATOR` (`I18NLEVEL=2`, RFC 4790) kimlik doğrulamalı ve seçili durumlarda geçerlidir:
  - `i;unicode-casemap` (varsayılan, RFC 5051), `i;ascii-casemap` ve `i;octet` desteklenir.
  - `"default"` ve joker kalıplar (örneğin `"i;*"`) desteklenir.
  - Eşleşen comparator yoksa `NO [BADCOMPARATOR]` döndürür.
  - RFC 2047 MIME üstbilgi çözümlemesinden sonra `SEARCH`, `ESEARCH`, `SORT` ve `THREAD` işlemlerinde uygulanır (RFC 5255 bölüm 4.6).
