---
title: Geçici Yetki Yükseltme (JIT Privileged Access)
description: SystemAdmin, ComplianceAdmin veya DiscoveryManagement yetkilerini zorunlu gerekçe, onay, otomatik süre bitimi ve audit etiketleme ile geçici etkinleştirme.
---

# Geçici Yetki Yükseltme (JIT Privileged Access)

`hermEX`, operatörlere kalıcı `SystemAdmin`, `ComplianceAdmin` veya `DiscoveryManagement` rolü atamak yerine geçici yetki yükseltme (JIT) imkanı sunar. Aktif JIT izinleri `EffectivePermissions` içinde dinamik olarak birleştirilir ve restart gerektirmeden anında devreye girer. `expires_at` geçtiği anda, arka plan tarayıcısı henüz çalışmamış olsa bile yetki anında düşer.

## Akışlar

1. **Doğrudan Geçici Yetki**: `SystemAdmin`, izin verilen bir yetkiyi zorunlu gerekçe notu ve sınırlı süreyle (varsayılan 60 dk, maks. 240 dk, ayarlanabilir 5-1440 dk) doğrudan verir.
2. **Uygunluk (Eligibility) + Self-Activate / Onay**: `SystemAdmin`, kullanıcıya kalıcı rol vermeden `jit_eligibilities` kaydı tanımlar. Uygun kullanıcılar `/admin/ui/jit` üzerinden gerekçeyle kendi yetkilerini etkinleştirir veya onay zorunluysa bekleyen talep oluşturur. Kendi talebini onaylama her zaman yasaktır.

## Yüzeyler ve Denetim

- **Admin Panel**: `/admin/ui/jit` ve `/admin/jit/{settings,me,eligibilities,grants,requests,sweep}`
- **CLI**: `show-jit-settings`, `set-jit-settings`, `list-jit-eligibilities`, `add-jit-eligibility`, `delete-jit-eligibility`, `list-jit-grants`, `grant-jit-access`, `approve-jit-grant`, `deny-jit-grant`, `revoke-jit-grant`, `run-jit-sweep`
- **Admin MCP**: `show_jit_settings`, `set_jit_settings`, `list_jit_eligibilities`, `create_jit_eligibility`, `delete_jit_eligibility`, `list_jit_grants`, `show_jit_grant`, `grant_jit_access`, `approve_jit_grant`, `deny_jit_grant`, `revoke_jit_grant`, `run_jit_sweep`
- **Deklaratif Yapılandırma**: `jit_access` bölümü

## Süre Bitimi, Bildirim ve Audit

60 saniyelik arka plan worker'ı (`LockJITGrants`) süresi dolmuş aktif kayıtları `expired` durumuna alır, `jit_grant.expire` audit kaydı üretir ve bildirim açıksa e-posta gönderir. Operatör aktif JIT yetkisi taşırken yapılan tüm admin audit kayıtlarında `details_json` içinde `jit_grant_ids` yer alır.
