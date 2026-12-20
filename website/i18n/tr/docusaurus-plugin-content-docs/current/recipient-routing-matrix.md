---
id: recipient-routing-matrix
title: Wildcard Subdomain ve Regex Alıcı Yönlendirme Matrisi
sidebar_label: Yönlendirme Matrisi
description: Wildcard alt alan adlarını ve regex yerel kısım desenlerini paylaşılan posta kutularına, dinamik klasörlere, dağıtım listelerine, inbound webhook'lara veya öncelikli relay hatlarına yönlendirin.
keywords: [wildcard subdomain, regex yönlendirme, alıcı yönlendirme matrisi, inbound webhook, MT-PRIORITY]
---

# Wildcard Subdomain ve Regex Alıcı Yönlendirme Matrisi

Alıcı yönlendirme matrisi, gelen ve dahili gönderim alıcılarını tek seviye wildcard alt alan adı (`*.domain.tld`), çok seviye wildcard alt alan adı (`**.domain.tld`), alt alan adı regex deseni ve yerel kısım desenlerine (`exact`, `glob`, `regex`) göre değerlendirir.

## Değerlendirme Sırası

1. Mevcut posta kutuları, alias'lar, dağıtım listeleri ve aktif spam trap kayıtları önce çözümlenir.
2. Mevcut bir posta kutusu bulunduğunda matris kuralları yalnızca `apply_to_existing` etkinse çalışır (`copy` orijinal teslimatı korur; `override` veya `consume` değiştirir).
3. Eşleşen yerel hesap, liste veya spam trap yoksa aktif matris kuralları özgüllük sırasıyla değerlendirilir: önce tam domain eşleşmesi, sonra en uzun ana domain, ardından `priority ASC, id ASC`.
4. Mevcut `inbound_routes` eşleştiricisi de `*.domain.tld`, `**.domain.tld` ve `re:` yerel kısım desenlerini destekler.

## Desteklenen Hedefler

| Hedef Türü        | Davranış                                                                                                                                       |
|-------------------|------------------------------------------------------------------------------------------------------------------------------------------------|
| `mailbox`         | Aynı domain içindeki bir posta kutusuna opsiyonel `target_folder` şablon genişletmesiyle (`${subdomain}`, `${local}`, `$1`..`$9`) teslim eder. |
| `mlist`           | Aynı domain içindeki bir dağıtım listesini genişletir.                                                                                         |
| `inbound_webhook` | Aynı domain içindeki aktif bir `inbound_routes` webhook kuyruğuna iletir.                                                                      |
| `relay`           | Kimlik doğrulamasız alımda ARC/SRS0 imzasıyla ve opsiyonel `MT-PRIORITY` (`-9..9`) önceliğiyle harici adrese aktarır.                          |
| `reject`          | SMTP `RCPT TO` aşamasında `550 5.7.1` ile reddeder.                                                                                            |
| `drop`            | Kopya saklamadan sessizce kabul eder.                                                                                                          |

## DNS Reçetesi ve Kontrolü

Bir domain üzerinde en az bir etkin wildcard (`wildcard_single`, `wildcard_multi` veya `regex`) kuralı bulunduğunda DNS reçetesi, DNS kontrolü ve otomatik DNS sync şu kaydı ekler:

```text
*.domain.tld  MX  10 <mail-hostname>
```

## Yönetim Yüzeyleri

- **Admin Panel**: `/admin/ui/routing-matrix`
- **REST API**: `GET/POST /admin/routing-matrix`, `GET/PUT/DELETE /admin/routing-matrix/{id}`, `POST /admin/routing-matrix/simulate`, `GET /admin/routing-matrix/hits`, `GET /admin/routing-matrix/stats`
- **CLI**: `list-routing-rules`, `create-routing-rule`, `update-routing-rule`, `delete-routing-rule`, `simulate-routing-rule`, `list-routing-hits`, `routing-matrix-stats`
- **MCP**: `list_routing_rules`, `create_routing_rule`, `update_routing_rule`, `delete_routing_rule`, `simulate_routing_rule`, `list_routing_hits`, `routing_matrix_stats`
- **Metrik**: `hermex_routing_matrix_matches_total{target_type,action}`
