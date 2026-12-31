---
title: Salt-Okunur LDAP / LDAPS Sunucusu (GAL Dışa Aktarım)
sidebar_label: LDAP / LDAPS Sunucusu
---

# Salt-Okunur LDAP / LDAPS Sunucusu (GAL Dışa Aktarım)

hermEX, PBX santralleri, IP telefonlar, çok fonksiyonlu yazıcılar ve dahili dizin istemcileri için GAL kullanıcı, oda, kişi ve dağıtım listesi kayıtlarını sunan bağımsız, salt-okunur bir RFC 4511 LDAPv3 ve LDAPS daemon'ı (`hermex-ldap`) içerir.

## Protokol ve Güvenlik Modeli

- **Salt-okunur zorlama**: Yazma işlemleri (`Add`, `Modify`, `Delete`, `ModifyDN`, `Compare`) her zaman `unwillingToPerform (53)` döndürür.
- **Dinleyiciler**: `:389` üzerinde LDAPv3 (StartTLS OID `1.3.6.1.4.1.1466.20037`) ve `:636` üzerinde implicit-TLS LDAPS (geliştirme compose: `127.0.0.1:8453` ve `127.0.0.1:8454`, sağlık `endpoint`'i `:8715`).
- **Fail-closed varsayılanlar**: Sunucu veritabanında açılana kadar kapalıdır (`enabled: false`), anonim olmayan bind ve aramalardan önce TLS zorunludur (`require_tls: true`), posta kutusu kullanıcısı bind'i (`allow_user_bind: false`) ve anonim aramalar (`allow_anonymous: false`) kapalıdır. RootDSE kimlik doğrulama olmadan okunabilir ve `namingContexts` alanını gizli tutar.
- **Kapsamlı servis bind hesapları**: Yöneticiler `sha512-crypt` hash'li, iptal edilebilir servis hesapları (`cn=<ad>,ou=services,<baseDN>`) oluşturur. Parola yalnızca oluşturma ve yenileme (rotate) sırasında bir kez gösterilir.
- **Kiracı izolasyonu**: Domain kapsamlı bind yalnızca o domain'deki etkin ve gizli olmayan kayıtları döner; kurum (`org`) kapsamlı bind yalnızca o kuruma bağlı etkin domain'leri görür. Posta kutusu kullanıcısı bind'i açıldığında `AuthenticateClient` ve koşullu erişim politikaları (`protocol: "ldap"`) uygulanır.
- **Brute-force koruması**: Başarısız bind denemeleri `ldap` protokolü altında `authlimit` ve `ipdefense` katmanına işlenir.

## Dışa Aktarılan Şema

- Kullanıcılar ve kaynaklar (`inetOrgPerson`, `organizationalPerson`, `person`, `top`): `uid`, `cn`, `sn`, `givenName`, `displayName`, `mail`, `title`, `departmentNumber`, `ou`, `o`, `physicalDeliveryOfficeName`, `telephoneNumber`, `mobile`, `roomNumber`, `memberOf` (bind kapsamındaki doğrudan dağıtım listesi DN'leri; filtrelenebilir ve açık istek, `*` veya `+` ile döner).
- Harici kişiler (`inetOrgPerson`): `include_contacts` açıksa döner (kapsamdaki gruplara üyeyse `memberOf` dahil).
- Dağıtım listeleri ve gruplar (`groupOfNames`, `top`): `include_groups` açıksa `cn`, `displayName`, `mail` ve `member` DN listesini döner.

## Desteklenen Kontroller ve Sayfalama (RFC 2696)

- **Simple Paged Results (`1.2.840.113556.1.4.319`)**: RootDSE `supportedControl` alanında duyurulur. Kimlik doğrulanmış bind'ler sayfa başına `max_results` sınırını koruyarak toplam `5000` kayda (`MaxLDAPResultsCap`) kadar sayfalama yapabilir. Anonim sayfalı aramalar (açıksa) `max_results` sınırında kalır.
- **Cookie ve iptal kuralları**: Her sayfa tek kullanımlık opak bir cookie döndürür ve her istekte yeniler; tüketilmiş, süresi dolmuş (2 dakika bekleme TTL) veya sorgusu değiştirilmiş cookie ile devam etmek `unwillingToPerform (53)` döndürür. Etkin cookie ile `size=0` göndermek aramayı iptal eder. Bağlantı başına en fazla 8 eşzamanlı sayfalı arama tutulur.
- **Bilinmeyen kontroller (RFC 4511 Bölüm 4.1.11)**: Bilinmeyen kritik kontroller `unavailableCriticalExtension (12)` döndürür; kritik olmayanlar yoksayılır.

## Yönetim (UI, REST, CLI, MCP)

- **Yönetim Paneli**: Sunucu ayarları ve kapsamlı servis bind hesaplarını **Dizin eşitleme** (`/admin/ui/ldap`) sayfasından yönetin. Domain detay sayfasından **`_ldap._tcp` ve `_ldaps._tcp` DNS SRV kayıtlarını yayınla** seçeneğini açıp kapatın.
- **REST API**: `GET/PUT /admin/ldap-server/settings`, `GET/POST /admin/ldap-server/binds`, `PUT /admin/ldap-server/binds/{id}`, `POST /admin/ldap-server/binds/{id}/rotate`, `DELETE /admin/ldap-server/binds/{id}`.
- **CLI**: `show-ldap-server-settings`, `set-ldap-server-settings`, `list-ldap-server-binds`, `create-ldap-server-bind`, `update-ldap-server-bind`, `rotate-ldap-server-bind`, `delete-ldap-server-bind` ve `update-domain <domain> --ldap-srv=on|off`.
- **MCP**: `show_ldap_server_settings`, `set_ldap_server_settings`, `list_ldap_server_binds`, `create_ldap_server_bind`, `update_ldap_server_bind`, `rotate_ldap_server_bind`, `delete_ldap_server_bind` ve `update_domain` içinde `ldap_srv_enabled`.

## DNS SRV Kayıtları (İsteğe Bağlı)

Bir domain'de `ldap_srv_enabled` etkin olduğunda `PrescribeDomainDNS`, `check-dns` ve Managed DNS Sync şu kayıtları kapsar:

- `_ldap._tcp.<domain> SRV 0 0 389 <hostname>`
- `_ldaps._tcp.<domain> SRV 0 0 636 <hostname>`

## Yapılandırma Anahtarları (`config.json`)

- `ldap_addr`: LDAPv3 + StartTLS TCP dinleme adresi (varsayılan `:389`).
- `ldaps_addr`: Implicit-TLS LDAPS için isteğe bağlı TCP dinleme adresi (örneğin `:636`).
- `health_addrs.ldap`: Bare-metal kurulumlarda sağlık `endpoint` adresi (varsayılan `127.0.0.1:8715`).

## Firewall (`install.sh`)

- `install.sh`, hem `install` hem `update` sırasında `firewalld` ve `ufw` üzerinde TCP `389` ve `636` portlarını varsayılan olarak kapalı bırakır.
- Harici istemcilere dizin erişimi açmak için `install.sh install` veya `install.sh update` komutuna `--open-ldap` parametresi ekleyin.
