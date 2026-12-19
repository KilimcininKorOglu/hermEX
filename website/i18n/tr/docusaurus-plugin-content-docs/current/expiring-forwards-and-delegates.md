---
id: expiring-forwards-and-delegates
title: Süreli Yönlendirme ve Geçici Yetkiler
sidebar_label: Süreli Yönlendirme ve Yetkiler
description: Posta yönlendirme, delegate, send-as ve send-on-behalf izinleri için otomatik bitiş, ön hatırlatma, iptal bildirimi ve politika sınırlarını yapılandırın.
keywords: [süreli yönlendirme, geçici delegate, send-as bitiş, send-on-behalf, yönlendirme politikası, hermEX]
---

# Süreli Yönlendirme ve Geçici Yetkiler

hermEX üzerinde yöneticiler ve posta kutusu sahipleri dört geçici erişim kuralına otomatik bitiş zamanı (`expires_at`) ekleyebilir:

- **Otomatik Yönlendirme (`forward`)**: dahili veya harici `CC` (yerel kopyayı koru) ve `Redirect` kuralları.
- **Temsilci Yetkisi (`delegate`)**: public delegate listesi (`PrAbDelegates`), delegate klasör izinleri ve toplantı/özel öğe bayrakları.
- **Yerine Gönderme (`send_as`)**: başka bir hesabın doğrudan posta kutusu sahibi olarak gönderim izni.
- **Adına Gönderme (`send_on_behalf`)**: başka bir hesabın posta kutusu sahibi adına gönderim izni.

## Bitiş Politikası ve Sınırlar

Genel güvenlik kuralları MariaDB üzerinde (`expiring_grant_settings`) tutulur ve Admin API/UI, CLI, MCP ile Webmail genelinde dinamik olarak uygulanır:

| Alan                              | Varsayılan | Açıklama                                                                         |
|-----------------------------------|------------|----------------------------------------------------------------------------------|
| `notifications_enabled`           | `true`     | Ön hatırlatma ve iptal bildirim e-postalarını gönderir.                          |
| `pre_expiry_warning_hours`        | `24`       | Bitişten kaç saat önce hatırlatma gönderileceği (`0` kapatır).                   |
| `max_forward_days`                | `0`        | Yönlendirme için maksimum gün sınırı (`0` = sınırsız).                           |
| `max_delegate_days`               | `0`        | Delegate ve gönderim yetkileri için maksimum gün sınırı (`0` = sınırsız).        |
| `require_expiry_external_forward` | `false`    | Harici domain yönlendirmelerinde bitiş tarihini zorunlu kılar.                   |
| `allow_user_self_forward`         | `true`     | Kullanıcıların Webmail üzerinden kendi yönlendirmelerini yönetmesine izin verir. |
| `allow_user_external_forward`     | `false`    | Kullanıcıların Webmail üzerinden harici yönlendirme tanımlamasına izin verir.    |

## Uygulama ve Bildirim Akışı

1. **Sıfır gecikmeli kesinti**: `GetForward`, MTA teslimat yönlendirmesi ve `sendas.Resolve`, `now >= expires_at` olduğu anda süresi dolan izni reddeder.
2. **Arka plan kontrol işçisi**: `hermex-admin`, `hermex_expiring_grants` kilidi altında her 60 saniyede bir kontrol yapar. Yeni tanımlanmış bir yönlendirmeyi korumak için hedef eşleşme kontrolü uygular; delegate kaldırırken liste, klasör yetkileri ve delegate bayraklarını birlikte temizler.
3. **Bildirim alıcıları**: Çok parçalı (`text/plain` + `text/html`) hatırlatma ve iptal e-postaları posta kutusu sahibine, dahili ise yetkiliye ve kaydı oluşturan yöneticiye gönderilir. Harici yönlendirme hedeflerine dahili güvenlik bildirimi gönderilmez.
4. **Denetim ve webhook**: Her hatırlatma ve otomatik iptal `expiring_grant.pre_notified` / `expiring_grant.expired` denetim kaydı ve `directory.grant.expiring` / `directory.grant.expired` webhook olayı üretir.

## Yönetim Yüzeyleri

- **Admin Panel**: **Mail akışı -> Süreli yönlendirme ve yetkiler** (`/admin/ui/expiring-grants`) veya kullanıcı detayındaki **Yönlendirme** kartı.
- **Webmail**: **Ayarlar -> Temsilciler** ve **Ayarlar -> Otomatik Yönlendirme** kartları (global politikaya tabidir).
- **REST API**: `/admin/expiring-grants`, `/admin/expiring-grants/settings`, `/admin/expiring-grants/sweep`, `/admin/expiring-grants/{id}/{extend,revoke}`, `/api/v1/settings/forward`, `/api/v1/delegations`.
- **CLI**: `list-expiring-grants`, `create-expiring-grant`, `extend-expiring-grant`, `revoke-expiring-grant`, `run-expiring-grants-sweep`, `show-expiring-grant-settings`, `set-expiring-grant-settings`, `set-forward --expires-at=<rfc3339|unix|dur> --note=<text>`.
- **MCP**: `list_expiring_grants`, `show_expiring_grant`, `show_expiring_grant_settings`, `create_expiring_grant`, `extend_expiring_grant`, `revoke_expiring_grant`, `run_expiring_grants_sweep`, `set_expiring_grant_settings`, `set_forward`.
