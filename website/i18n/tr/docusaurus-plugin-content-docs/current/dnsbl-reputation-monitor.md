---
id: dnsbl-reputation-monitor
title: DNSBL / RBL ve Gönderen IP İtibarı İzleyici
sidebar_label: DNSBL İtibar İzleyici
description: Giden egress, sunucu ve manuel gateway IP adreslerini DNSBL listelerinde (RFC 5782) periyodik tarayın, listelenen IP'yi güvenle duraklatın ve anlık alarm gönderin.
keywords: [DNSBL, RBL, IP itibarı, egress pool, auto-pause, RFC 5782, RFC 6471]
---

# DNSBL / RBL ve Gönderen IP İtibarı İzleyici

hermEX, giden egress havuzundaki etkin IP adreslerini, sunucu `hostname` kayıtlarından çözümlenen public A/AAAA adreslerini ve manuel eklenen gateway/NAT IP'lerini RFC 5782 uyumlu DNSBL bölgelerinde periyodik olarak tarar. Bir IP belirlenen eşiğe ulaştığında tüm MTA pod'larında otomatik duraklatılır (son aktif IP koruma seçeneğiyle), imzalı webhook yayımlanır, Prometheus metrikleri güncellenir ve tanımlı alarm hedeflerine anlık bildirim gönderilir.

## Mimari ve Güvenlik Korumaları

- **RFC 5782 Ters Sorgu**: IPv4 ters oktet (§2.1) ve IPv6 32-nibble ters sorgularını (§2.4) destekler. Yalnızca `127.0.0.0/8` A yanıtlarını listeleme sayar ve TXT neden kayıtlarını saklar.
- **RFC 5782 Sağlık Doğrulaması**: `verify_rfc5782` açıkken her tarama başında `127.0.0.2` kaydının pozitif, `127.0.0.1` kaydının negatif döndüğü (§5) doğrulanır. Wildcard veya ölü zone'lar `unhealthy` işaretlenir ve yanlış pozitif duraklatmayı önlemek için atlanır.
- **Sorgu Engel (Query-Blocked) Filtresi**: `127.255.255.252`, `127.255.255.254`, `127.255.255.255` ve `127.0.1.255` hata kodları `query_blocked` olarak sınıflandırılır ve listeleme sayılmaz. Geçici DNS hataları fail-open işlenir.
- **Son Aktif IP Koruması**: `prevent_pause_last_ip` açıkken (varsayılan) bir havuzdaki son aktif ve duraklatılmamış egress IP duraklatılmaz; `pause_skipped_reason` yazılır ve kritik alarm gönderilir.
- **Kontrollü Auto-Resume**: `auto_resume_on_delist` varsayılan olarak `false` tutulur (operatör onayıyla devam). Açıldığında yalnızca `pause_reason` öneki `dnsbl:` olan IP'ler listeden çıkınca otomatik açılır; operatörün manuel duraklattığı IP'lere dokunulmaz.
- **Yatay Eşitlik**: `SetEgressIPPaused` çağrısı tüm `mta` pod'ları tarafından `LoadEgressRuntimeSnapshot` ile yeniden başlatma gerekmeden algılanır. Çoklu pod kurulumlarda `hermex_dnsbl_monitor` advisory lock'u tek lider tarama garantisi sağlar.

## Varsayılan Sağlayıcılar

`0139_dnsbl_reputation_monitor.sql` migrasyonu 6 etkin DNSBL sağlayıcısını hazır olarak ekler: `zen.spamhaus.org`, `bl.spamcop.net`, `b.barracudacentral.org`, `bl.mailspike.net`, `psbl.surriel.com` ve `dnsbl.dronebl.org`.

## Yönetim Yüzeyleri

### Admin Panel ve REST API

**Posta akışı -> DNSBL itibarı** (`/admin/ui/dnsbl-reputation`) sayfasından ayarları, sağlayıcıları, izlenen IP durumlarını, manuel taramayı ve geçmiş kayıtları yönetebilirsiniz. **Giden IP havuzları** (`/admin/ui/egress-pools`) sayfasında da her IP'nin son DNSBL durumu ve **DNSBL denetle** butonu yer alır.

REST `endpoint`'leri:

- `GET / PUT /admin/dnsbl/settings`
- `GET / POST /admin/dnsbl/providers`, `PUT / DELETE /admin/dnsbl/providers/{id}`
- `GET /admin/dnsbl/status`
- `POST /admin/dnsbl/sweep`
- `GET /admin/dnsbl/runs`, `GET /admin/dnsbl/runs/{id}`
- `POST /admin/egress-ips/{ipID}/check-dnsbl`

### CLI (`hermex-admin`)

```bash
hermex-admin -config /etc/hermex/config.json show-dnsbl-settings
hermex-admin -config /etc/hermex/config.json set-dnsbl-settings --interval=15 --auto-pause=true --prevent-last-ip=true --auto-resume=false
hermex-admin -config /etc/hermex/config.json list-dnsbl-providers
hermex-admin -config /etc/hermex/config.json run-dnsbl-sweep
hermex-admin -config /etc/hermex/config.json list-dnsbl-status
hermex-admin -config /etc/hermex/config.json list-dnsbl-runs --limit=20
```

### MCP Araçları

`show_dnsbl_settings`, `set_dnsbl_settings`, `list_dnsbl_providers`, `create_dnsbl_provider`, `update_dnsbl_provider`, `delete_dnsbl_provider`, `list_dnsbl_status`, `run_dnsbl_sweep`, `check_egress_dnsbl`, `list_dnsbl_runs`, `show_dnsbl_run`.

## Alarmlar, Webhook'lar ve Metrikler

- **Doğrudan Alarm Hedefleri**: Durum geçişlerinde (`listed`, `auto_paused`, `skipped_last_ip`, `delisted`) tanımlı `alert_target_ids` hedeflerine (boşsa tüm etkin hedeflere) anlık bildirim gönderilir ve `alert_events` tablosuna kaydedilir.
- **Webhook Event'leri**: `egress.dnsbl.listed`, `egress.dnsbl.delisted`, `egress.dnsbl.auto_paused`, `egress.dnsbl.auto_resumed`.
- **Prometheus Metrikleri**: `hermex_dnsbl_listed_ips`, `hermex_dnsbl_paused_ips`, `hermex_dnsbl_checks_total{trigger,outcome}`.
- **Alert Rule Metrikleri**: `dnsbl_listed_ips`, `dnsbl_paused_ips`.
