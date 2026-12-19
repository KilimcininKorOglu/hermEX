---
title: Dinamik Dağıtım Grupları ve Domain Alias
sidebar_label: Dinamik Gruplar ve Domain Alias
description: Gerçek zamanlı sorgu tabanlı dağıtım grupları ile birincil domain posta kutularını, alias kayıtlarını, listelerini ve politikalarını aynalayan ikincil domain alias desteği.
---

# Dinamik Dağıtım Grupları ve Domain Alias

hermEX, sorgu tabanlı dinamik dağıtım gruplarını (`list_type = 3`) ve domain alias (`domain_aliases`) desteğini MariaDB, SMTP/MTA, istemci protokolleri, Admin Panel, Webmail, DNS, CLI ve MCP katmanlarında birlikte sunar.

## Dinamik Dağıtım Grupları

Dinamik dağıtım grupları, sabit bir üye tablosu tutmak yerine üyelerini her istekte dizin niteliklerinden gerçek zamanlı hesaplar.

- **Kapsam izolasyonu**: Hesaplama, listenin organizasyonu (`org_id != 0`) veya birincil domain'i (`org_id == 0`) içinde kalır.
- **Desteklenen nitelikler**: `department`, `office`, `title`, `company` ve `domain`.
- **Yapılandırılmış kurallar**: Kurallar `match_mode` (`all` veya `any`) ile birleşir; `equals`, `not_equals`, `contains`, `not_contains` ve `starts_with` operatörlerini destekler.
- **Filtre ifadesi**: İsteğe bağlı Exchange benzeri boolean ifade `=`, `==`, `-eq`, `!=`, `<>`, `-ne`, `CONTAINS`, `-contains`, `NOT CONTAINS`, `-notcontains`, `STARTS_WITH`, `-startswith`, `LIKE`, `-like`, `NOT LIKE`, `-notlike`, `AND`, `-and`, `OR`, `-or`, `NOT`, `-not` ve parantez destekler. Hem `rules` hem `expression` tanımlandığında ikisi `AND` ile birleşir. İfade, bellek içi AST olarak ayrıştırılır (`2048` byte, derinlik `16`, token `128` sınırı) ve SQL birleştirme yapılmaz.
- **Hariç tutma ve posta kutusu türleri**: `exclude_addresses` ile belirli adresler hariç tutulur; `include_shared` ile paylaşılan posta kutuları ve `include_rooms` ile oda/ekipman kayıtları dahil edilebilir.

### Admin Panel, REST, CLI ve MCP

- **REST endpoint'leri**: `GET /admin/mlists`, `POST /admin/mlists/dynamic`, `POST /admin/mlists/dynamic/preview`, `GET/PUT /admin/mlists/{addr}/filter`.
- **Admin UI**: Mailing Lists sayfalarından yapılandırılmış kurallar, boolean ifade, hariç tutma listesi ve canlı üye önizleme yönetilir.
- **CLI komutları**:
  - `hermex-admin create-mlist <list@domain> --type=dynamic [--priv=...] [--match=all|any] [--rule=field:op:value] [--expr="..."] [--exclude=a@b] [--include-shared] [--include-rooms]`
  - `hermex-admin set-mlist-filter <list@domain> ...`
  - `hermex-admin preview-mlist-filter <domain> ...`
  - `hermex-admin show-mlist <list@domain>` (kayıtlı filtreyi ve canlı hesaplanan üyeleri gösterir)
- **MCP araçları**: `create_mlist` (`type: 3` ve `filter` ile), `show_mlist`, `set_mlist_filter` ve `preview_mlist_filter`.
- **Webmail ve protokoller**: Webmail dinamik grupları salt-okunur hesaplanan grup (`computed: true`, `dynamic: true`) olarak listeler ve canlı üyeleri gösterir. EWS `ExpandDL` ve NSPI genişletme işlemleri üyeleri otomatik hesaplar.

## Domain Alias (Alias Domain)

Domain alias, bir birincil hedef domain'deki tüm aktif posta kutularını, kullanıcı alias'larını, altname kayıtlarını, plus-addressing yönlendirmesini, catch-all kuralını, yönlendirmeleri ve dağıtım listelerini (dinamik gruplar dahil) ikincil bir domain adı altında aynalar.

- **Çakışma ve zincir engeli**: Bir ad aynı anda hem birincil domain hem domain alias olamaz. Alias domain üzerinde bağımsız posta kutusu, liste veya başka bir alias zinciri açılamaz.
- **Kimlik doğrulama ve giriş**: Kullanıcılar `user@alias.domain` adresiyle SMTP, IMAP, POP3, Sieve, EWS, ActiveSync, MAPI/HTTP, DAV, JMAP ve Webmail üzerinden giriş yapar. Webmail oturumu birincil kullanıcı adına normalize eder.
- **Send-As ve DKIM**: `allow_send_as` açık olduğunda `@alias.domain` kimlikleri `Identities()` üzerinden açılır ve tüm protokollerde `sendas.Resolve` ile doğrulanır. Alias domain kendi DKIM anahtarlarını ve rotasyon politikasını `dkim_keys` ile `dkim_rotation_policies` tablolarında tutar; alias silindiğinde veya hedef domain temizlendiğinde bu anahtarlar da silinir.
- **Politika mirası**: AV tarama politikası, spam eşiği, split-domain relay sunucusu, branding, gönderen görünen ad şablonları, SMTP gateway yönlendirmesi, egress IP havuzu eşlemesi, OAB proxy adresleri ve Anti-BEC dahili domain listesi hedef domain'den otomatik miras alınır.
- **Gateway keşfi**: Aktif alias domain'ler `autoconfig.<alias>`, `mta-sts.<alias>` (`mta_sts_enabled` açıksa), WKD (`wkd_enabled` açıksa) ve ACME SAN kayıtlarını sunar.

### Admin Panel, REST, DNS, CLI ve MCP

- **REST endpoint'leri**: `GET/POST /admin/domain-aliases`, `GET/PUT/DELETE /admin/domain-aliases/{id}`, `GET /admin/domain-aliases/{id}/dns`, `GET /admin/domain-aliases/{id}/dnscheck`, `POST /admin/domain-aliases/{id}/dkim/generate`, `PUT /admin/domain-aliases/{id}/dkim/enable`, `POST /admin/domain-aliases/{id}/dkim/delete`. Domain alias ekleme ve silme sistem yöneticisi yetkisi gerektirir.
- **CLI komutları**:
  - `hermex-admin list-domain-aliases [target-domain]`
  - `hermex-admin show-domain-alias <alias-domain|id>`
  - `hermex-admin create-domain-alias <alias-domain> <target-domain> [--allow-send-as=on|off] [--mta-sts=on|off] [--wkd=on|off] [--dane=on|off]`
  - `hermex-admin update-domain-alias <alias-domain|id> [--status=active|suspended] [--allow-send-as=on|off] [--mta-sts=on|off] [--wkd=on|off] [--dane=on|off]`
  - `hermex-admin delete-domain-alias <alias-domain|id>`
  - Mevcut `dns-records`, `check-dns`, `generate-dkim`, `list-dkim`, `enable-dkim`, `activate-dkim` ve `delete-dkim` komutları alias domain adlarını da kabul eder.
- **MCP araçları**: `list_domain_aliases`, `show_domain_alias`, `create_domain_alias`, `update_domain_alias`, `delete_domain_alias` ile `dns_records`, `check_dns`, `list_dkim`, `generate_dkim`, `enable_dkim`, `activate_dkim` ve `delete_dkim` araçlarında alias desteği.
