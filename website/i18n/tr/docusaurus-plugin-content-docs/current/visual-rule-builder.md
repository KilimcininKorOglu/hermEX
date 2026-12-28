---
id: visual-rule-builder
title: Görsel Kural Oluşturucu ve Kuru Çalıştırma Önizlemesi (Test Rule)
sidebar_label: Görsel Kural Oluşturucu
sidebar_position: 36
description: Sürükle-bırak koşul paletiyle Inbox ve Sieve kuralları oluşturun; kaydetmeden önce seçili klasördeki son 100 iletide eşleşmeleri önizleyin.
keywords: [hermEX gelen kutusu kuralları, Sieve kural oluşturucu, sürükle bırak kurallar, kural testi, kuru çalıştırma]
---

# Görsel Kural Oluşturucu ve Kuru Çalıştırma Önizlemesi (Test Rule)

Webmail, **Filtreler -> Gelen Kutusu Kuralları** içinde sürükle-bırak destekli görsel kural oluşturucuyu ve hem Inbox kuralları hem RFC 5228 Sieve script'leri için salt-okunur kuru çalıştırma (Test Rule) önizlemesini içerir.

## Görsel Oluşturucu

- **Koşul ve Aksiyon Paletleri**: Palet üzerindeki kartları sürükleyip **Koşullar**, **İstisnalar** veya **Aksiyonlar** alanına bırakın. Klavye ve dokunmatik cihaz kullanıcıları karta tıklayarak da satır ekleyebilir.
- **Yeniden Sıralama**: Satırları tutamaçtan sürükleyerek veya erişilebilir yukarı ve aşağı ok düğmeleriyle sıralayın.
- **Eşleşme Operatörleri**: Metin koşullarında `contains`, `equals`, `startsWith`, `endsWith` ve `matches` (en fazla 1024 bayt regex) operatörleri teslimatta, **Şimdi çalıştır** işleminde, kuru çalıştırmada ve Sieve dönüşümünde (`internal/ruleconv`) aynı şekilde çalışır.
- **Sieve Önizleme ve Aktarım**: **Sieve önizleme** düğmesiyle RFC 5228 çıktısını anında görün veya **Sieve editöründe aç** ile taslağı doğrudan **Sieve Scriptleri** sekmesine taşıyın.

## Kuru Çalıştırma Önizlemesi (Test Rule)

Kaydedilmemiş Inbox kural taslakları ve Sieve script'leri herhangi bir iletiyi, bayrağı, klasörü veya veritabanı kaydını değiştirmeden test edilebilir:

| Yüzey              | Endpoint                    | Yetki                                       |
|--------------------|-----------------------------|---------------------------------------------|
| Inbox kural testi  | `POST /api/v1/filters/test` | Oturum açmış Webmail kullanıcısı            |
| Sieve script testi | `POST /api/v1/sieve/test`   | `Sieve` yetkisine sahip Webmail kullanıcısı |

### İstek Alanları

- Inbox kural testi: `{"filter": { ... }, "folder": "inbox", "limit": 100}`
- Sieve script testi: `{"script": "require ...", "folder": "inbox", "limit": 100}`

`folder` alanı tüm yerleşik (`inbox`, `archive`, `sent`, `drafts`, `spam`, `trash`) ve özel kullanıcı klasör slug'larını kabul eder. `limit` varsayılan olarak `100` değerindedir (`1` ile `100` arası).

### Yanıt Biçimi

```json
{
  "folder": "inbox",
  "evaluated": 42,
  "matched": 2,
  "skipped": 0,
  "matches": [
    {
      "messageId": 104,
      "subject": "Monthly invoice #2026-12",
      "from": "billing@vendor.example",
      "date": "2026-12-28T10:15:00Z",
      "actions": ["move", "mark_read"],
      "targetFolder": "Archive",
      "wouldDiscard": false
    }
  ]
}
```

### Salt-Okunur Garantiler ve Sınırlar

- `POST /api/v1/filters/test` taslak kuralı kaydetmeden bellek içinde mesaj özellikleri üzerinde değerlendirir.
- `POST /api/v1/sieve/test` önbellekteki veya dışa aktarılan RFC 822 baytlarını `.eml` dosyasına veya SQLite indeksine yazmadan okur; yapılandırılmış `MaxScriptBytes`, `MaxActions` ve `MaxRedirects` kotalarını uygular.
- Bilinmeyen klasör slug'ı `404` döner. Bozuk JSON, aralık dışı `limit`, geçersiz regex, bilinmeyen operatör, boş veya limit üstü script ve Sieve sözdizimi hataları `400` döner.
