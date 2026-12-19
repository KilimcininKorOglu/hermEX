---
title: Phishing Simülasyonu ve Güvenlik Farkındalık Kampanyaları
sidebar_label: Phishing Simülasyonu
description: Doğrudan posta kutusu teslimatı, parola saklamayan eğitim sayfaları, Webmail Oltalama Bildir korelasyonu ve farkındalık metrikleri ile yerleşik attack simulator.
---

# Phishing Simülasyonu ve Güvenlik Farkındalık Kampanyaları

hermEX, yerleşik bir oltalama (phishing) simülasyonu ve güvenlik farkındalık kampanya modülü içerir. Yöneticiler seçili domain, dağıtım grubu veya kullanıcı listelerine kontrollü simüle iletiler gönderir; tıklama, form gönderim ve Oltalama Bildir oranlarını ölçer ve kullanıcılara anlık eğitim ekranları gösterir.

## Simülasyon Modları ve Gizlilik

Her şablon iki moddan birini kullanır:

- **`link_click`**: Kullanıcıyı doğrudan uyarı işaretlerini ve tatbikat bilgisini gösteren farkındalık eğitim sayfasına yönlendirir.
- **`credential_harvest`**: `autocomplete="off"` ayarlı simüle bir giriş formu gösterir. Form gönderildiğinde `POST /phishsim/{token}/submit` yalnızca olay zamanını (ile istemci IP ve `User-Agent` bilgisini) kaydeder. **Gönderilen parola veya form gövdesi hiçbir zaman okunmaz, ayrıştırılmaz, günlüğe yazılmaz ve saklanmaz.**

Her kurulumda İngilizce (`en`) ve Türkçe (`tr`) olmak üzere iki modu kapsayan 4 değiştirilemez yerleşik şablon gelir.

## Doğrudan Teslimat ve Webmail Korelasyonu

- **Doğrudan Posta Kutusu Teslimatı (`mta.DeliverDirect`)**: Kampanyalar Antispam, Anti-BEC ve DLP adımlarını atlayarak tekil veya kümeli pod ortamında doğrudan hedef Inbox klasörüne ulaşır. Boş envelope gönderen kullanılarak ofis dışı otomatik yanıtların sahte domain'lere dönmesi engellenir.
- **Kapsam Koruması**: Hedef genişletme (`domain`, `group` veya `users`), kampanyanın `org` veya `domain` kapsamındaki etkin kullanıcı posta kutularıyla (`display_type = 0`, `address_status = 0`) kesiştirilir (kampanya başına en fazla `5000` alıcı).
- **Webmail "Oltalama Bildir" Entegrasyonu**: Simüle iletiler `X-Hermex-Simulation: <64-hex-token>` header'ı ve benzersiz `Message-ID` taşır. Kullanıcı Webmail üzerinde **Oltalama bildir** düğmesine tıkladığında kampanya için `reported` olayı kaydedilir, sahte SOC `phishing_reports` kaydı veya ARF bildirimi üretilmez, simüle gönderen engelleme listesine eklenmez ve `simulation: true` dönülerek kullanıcıya tebrik mesajı gösterilir.

## Landing Sayfası Güvenlik Header'ları

Hem `GET /phishsim/{token}` hem `POST /phishsim/{token}/submit` 64 karakterlik küçük harf hex token doğrular ve sıkı güvenlik header'ları gönderir:

- `Cache-Control: no-store`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; form-action 'self'`

Bozuk token'lar `404 Not Found` döner. İptal edilmiş veya süresi dolmuş kampanyalar yeni olay kaydetmeden `410 Gone` döner.

## RBAC ve Kapsam İzolasyonu

- `SystemAdmin` ve `ComplianceAdmin` tüm organizasyon ve domain'lerde global şablonları ve kampanyaları yönetebilir.
- `SystemAdminRO` şablonları, kampanyaları ve metrikleri listeleyebilir; ekleme, düzenleme, başlatma, iptal veya silme yapamaz (`403 Forbidden`).
- `OrgAdmin` ve `DomainAdmin` yalnızca yetkili olduğu organizasyon ve domain'lerle sınırlıdır. Global şablon yazma, başka domain kampanyası oluşturma ve yabancı özel şablon kullanma `403 Forbidden` döner.
- Yerleşik şablonlar değiştirilemez veya silinemez (`409 Conflict`).
- Uyumluluk okuma yetkisi olmayan roller (`Helpdesk` gibi) `403 Forbidden` alır.

## Admin Panel ve REST API

- **Admin UI**: `/admin/ui/phishing-sim` (`Posta akışı` altında, `Phishing bildirimleri` bağlantısının hemen altında).
- **REST endpoint'leri**:
  - `GET /admin/phishing-sim/templates`
  - `POST /admin/phishing-sim/templates`
  - `GET /admin/phishing-sim/templates/{id}`
  - `PUT /admin/phishing-sim/templates/{id}`
  - `DELETE /admin/phishing-sim/templates/{id}`
  - `GET /admin/phishing-sim/campaigns`
  - `POST /admin/phishing-sim/campaigns`
  - `GET /admin/phishing-sim/campaigns/{id}`
  - `POST /admin/phishing-sim/campaigns/{id}/launch`
  - `POST /admin/phishing-sim/campaigns/{id}/cancel`
  - `DELETE /admin/phishing-sim/campaigns/{id}`
  - `GET /admin/phishing-sim/campaigns/{id}/metrics`
  - `GET /admin/phishing-sim/campaigns/{id}/targets` (ham takip token'ları döndürülmez)
  - `GET /admin/phishing-sim/campaigns/{id}/events`

## CLI Komutları

```bash
hermex-admin -config /etc/hermex/config.json list-phishing-sim-templates --json

hermex-admin -config /etc/hermex/config.json create-phishing-sim-template \
  --name="Dahili Belge Tatbikatı" \
  --mode=credential_harvest --lang=tr \
  --sender-name="BT Destek" --sender-email="destek@sim-check.example" \
  --subject="Hesap kontrolü" \
  --html=/tmp/template.html --text=/tmp/template.txt \
  --training-title="Simülasyon" --training-body="Parola saklanmadı." \
  --red-flags="Tanınmayan alan adı,Aciliyet" \
  --scope=domain --scope-id=1 --json

hermex-admin -config /etc/hermex/config.json create-phishing-sim-campaign \
  --name="Q4 Farkındalık" --template-id=3 \
  --scope=domain --scope-id=1 \
  --target-type=users --targets="alice@hermesdns.com" \
  --base-url="https://mail.hermesdns.com" --lang=tr --json

hermex-admin -config /etc/hermex/config.json launch-phishing-sim-campaign 1 --json
hermex-admin -config /etc/hermex/config.json phishing-sim-metrics 1 --json
hermex-admin -config /etc/hermex/config.json cancel-phishing-sim-campaign 1
hermex-admin -config /etc/hermex/config.json list-phishing-sim-campaigns
hermex-admin -config /etc/hermex/config.json delete-phishing-sim-template 5
```

Zamanlanmış kampanyalar `cmd/admin` içindeki arka plan zamanlayıcısı tarafından `hermex_phishing_sim` advisory lock'u ile otomatik çalıştırılır.

## MCP Araçları

- **Salt-okunur (`tierComplianceRead`, `read` MCP token ile kullanılabilir)**: `list_phishing_sim_templates`, `show_phishing_sim_template`, `list_phishing_sim_campaigns`, `show_phishing_sim_campaign`, `get_phishing_sim_metrics`.
- **Yazma (`tierComplianceWrite`)**: `create_phishing_sim_template`, `update_phishing_sim_template`, `delete_phishing_sim_template`, `create_phishing_sim_campaign`, `launch_phishing_sim_campaign`, `cancel_phishing_sim_campaign`.
