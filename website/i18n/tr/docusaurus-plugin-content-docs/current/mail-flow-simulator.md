---
title: Etkileşimli Mail Akışı ve Kural Simülatörü
sidebar_label: Mail Akışı Simülatörü
description: Ham .eml dosyalarını veya sentetik mesajları yönlendirme, antispam, uyumluluk, Sieve, inbox kuralları ve egress IP havuzlarında teslimat yapmadan test eden salt-okunur dry-run simülatör.
---

# Etkileşimli Mail Akışı ve Kural Simülatörü

hermEX; Admin Panel, REST API, CLI (`hermex-admin simulate-mail-flow`) ve MCP (`simulate_mail_flow`) üzerinde salt-okunur bir dry-run mail akışı simülatörü sunar. Ham bir RFC 5322 `.eml` dosyasını veya sentetik bir mesajı kuyruğa almadan, teslim etmeden, posta kutularını değiştirmeden, Sieve duplicate kaydı tutmadan ve egress IP warmup kotasını tüketmeden canlı politika hattında değerlendirir.

## Salt-Okunur Güvenlik Garantileri

- Simülatör hiçbir zaman mail teslim etmez, relay spool'a yazmaz veya mesaj izleme (message trace) kaydı oluşturmaz.
- Posta kutusu okuma işlemi `objectstore.OpenExisting` kullanır; Exchange Inbox Rules (`MS-OXORULE`) ve Out-of-Office durumu SQLite üzerine yazmadan bellek içinde değerlendirilir.
- Sieve çalıştırması `duplicate` uzantısı hash'lerini kaydetmeden çalışır.
- Egress IP havuzu seçimi aktif havuzları, gateway geçersiz kılmalarını, split-domain sunucularını ve warmup sınırlarını günlük/saatlik sayaçları artırmadan okur.
- Girdi sınırları ham `.eml` boyutunu `2 MiB` (`2097152` byte), alıcı sayısını `25` ve sentetik ek sayısını `10` ile sınırlar.

## Değerlendirilen Pipeline Aşamaları

Simülatör aşamaları kronolojik sırada çalıştırır ve yapılandırılmış `steps`, alıcı bazlı `outcomes`, `antispam` metrikleri, `egress` adayları, `added_headers`, `journal_targets` ve `warnings` alanlarını döndürür:

1. **Envelope ve Send-As**: Mesaj yönünü (`inbound`, `outbound`, `internal` veya açık seçim) belirler; Send-As yetkisini ve kimlik doğrulamasız yerel domain spoofing girişimini kontrol eder.
2. **Yönlendirme (Routing)**: Domain alias kayıtlarını, posta listelerini ve dinamik dağıtım gruplarını, posta kutularını, kullanıcı alias'larını, plus-addressing rotalarını, yönlendirmeleri (forward), catch-all kurallarını, split-domain relay hedeflerini ve harici alıcıları çözer.
3. **Antispam, Bayes ve SpamAssassin Kuralları**: Varsayılan olarak canlı Bayes modelini, SpamAssassin kural setini, operatör sender access kurallarını, alıcı bazlı izin/engel kurallarını ve alıcı spam eşiğini kullanarak çevrimdışı (deterministik) değerlendirme yapar. İsteğe bağlı olarak `SPF`, `DKIM`, `DMARC`, `DMARCPolicy`, `DNSBL` ve `URIBL` sonuçları simüle edilebilir. Canlı DNS sorguları için `run_dns_checks` (`--live-dns`) seçeneğini açın.
4. **Anti-BEC**: Dış gönderen uyarı bandını, VIP görünen ad taklidini ve benzer (lookalike) domain eşleşmelerini değerlendirir.
5. **Transport Rules ve Moderasyon**: Aktif Transport Rules kurallarını ve domain moderasyon ayarlarını değerlendirir.
6. **DLP**: Aktif Data Loss Prevention kurallarını tarar ve eşleşen aksiyonları raporlar.
7. **Journaling**: Aktif uyumluluk journaling kurallarını eşleştirir ve hedef adresleri listeler.
8. **Sieve ve Inbox Rules**: Global/kullanıcı Sieve script'lerini ve Exchange Inbox Rules kurallarını domain'in etkin moduna göre (`sieve_first`, `sieve_only` veya `rules_first`) değerlendirir.
9. **Egress Seçimi**: Split-domain relay hedeflerini, domain/global SMTP gateway ayarlarını ve `HELO`, `PTR`, duraklatma durumu ile warmup limitlerini içeren egress IP havuzu adaylarını raporlar.

## RBAC ve Kiracı Kapsamı

- **Global erişim**: `SystemAdmin`, `SystemAdminRO` ve `ComplianceAdmin` tüm domain'ler için simülasyon çalıştırabilir.
- **Kapsamlı erişim**: `OrgAdmin`, `DomainAdmin` ve `DomainAdminRO` yalnızca yerel gönderen ve alıcı domain'lerin tamamı kendi yetkili kapsamındaysa ve en az bir yerel domain varsa simülasyon çalıştırabilir. Kapsam dışı domain'ler `403 Forbidden` döndürür.
- **En düşük yetki**: Uyumluluk okuma yetkisi olmayan roller (örneğin yalnızca `ResetPasswd` yetkili `Helpdesk`) `403 Forbidden` alır.

## Admin Panel ve REST API

- **Admin UI**: `/admin/ui/mailflow-simulator` sayfasını açın (sol menüde `Message trace` öğesinin hemen altındadır). Ham RFC 5322 metni yapıştırın, en fazla `2 MiB` boyutunda `.eml` dosyası yükleyin veya sentetik `header`, gövde ve kimlik doğrulama alanlarını doldurun. Form gönderimi (`POST /admin/ui/mailflow-simulator/run`) CSRF koruması (`_csrf`) uygular.
- **REST API**: `POST /admin/mailflow/simulate` JSON `SimulateRequest` gövdesi alır ve JSON `SimulateResponse` döndürür:

```json
{
  "from": "sender@example.org",
  "recipients": ["alice@hermesdns.com"],
  "subject": "Fatura incelemesi",
  "body": "Lütfen ekli faturayı kontrol edin.",
  "direction": "inbound",
  "run_dns_checks": false,
  "simulated_spf": "pass",
  "simulated_dkim": "pass",
  "simulated_dmarc": "fail",
  "simulated_dmarc_policy": "reject",
  "simulated_dnsbl_hit": false,
  "simulated_uribl_hit": false
}
```

Başlıca istek alanları: `raw`, `from`, `from_header`, `recipients`, `cc`, `subject`, `body`, `headers`, `attachments` (`filename`, `content_type`, `content`), `client_ip`, `helo_name`, `auth_user`, `direction` (`auto`, `inbound`, `outbound`, `internal`), `run_dns_checks`, `simulated_spf`, `simulated_dkim`, `simulated_dmarc`, `simulated_dmarc_policy`, `simulated_dnsbl_hit` ve `simulated_uribl_hit`.

Başlıca yanıt alanları: `dry_run` (her zaman `true`), `direction`, `sender`, `auth_user`, `recipients`, `final_action`, `message_size`, `antispam`, `steps`, `outcomes`, `egress`, `added_headers`, `journal_targets` ve `warnings`.

## CLI Kullanımı

SSH üzerinden herhangi bir düğümde `hermex-admin simulate-mail-flow` komutunu çalıştırın:

```bash
hermex-admin -config /etc/hermex/config.json simulate-mail-flow \
  --from=sender@example.org \
  --to=alice@hermesdns.com \
  --subject="DMARC testi" \
  --body="Simülasyon içeriği" \
  --spf=fail \
  --dkim=fail \
  --dmarc=fail \
  --dmarc-policy=reject \
  --json
```

Mevcut bir `.eml` dosyasını canlı DNS kontrolleriyle analiz etmek için:

```bash
hermex-admin -config /etc/hermex/config.json simulate-mail-flow \
  --eml=/path/to/sample.eml \
  --direction=inbound \
  --live-dns
```

Desteklenen `flag`'ler: `--eml=<file>`, `--from=<addr>`, `--from-header=<val>`, `--to=<a,b>`, `--cc=<a,b>`, `--subject=<text>`, `--body=<text>`, `--auth-user=<addr>`, `--direction=auto|inbound|outbound|internal`, `--client-ip=<ip>`, `--helo=<host>`, `--spf=<res>`, `--dkim=<res>`, `--dmarc=<res>`, `--dmarc-policy=<pol>`, `--dnsbl`, `--uribl`, `--live-dns` ve `--json`.

CLI, Bayes modelini ve SpamAssassin kurallarını önce MariaDB (`antispam_artifacts`) üzerinden, bulunamazsa `data_dir` dizininden, ardından gömülü varsayılan kural setinden yükler.

## MCP Aracı

`tierComplianceRead` yetkisine sahip otomasyon istemcileri `/admin/mcp` üzerinden salt-okunur `simulate_mail_flow` aracını çağırabilir. Araç, `POST /admin/mailflow/simulate` ile aynı JSON şemasını kabul eder ve yapılandırılmış `SimulateResponse` döndürür.
