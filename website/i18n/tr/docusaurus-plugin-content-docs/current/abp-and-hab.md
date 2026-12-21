---
id: abp-and-hab
title: Adres Defteri Politikaları (ABP) ve Hiyerarşik Adres Defteri (HAB)
sidebar_label: ABP ve HAB
description: Exchange uyumlu Adres Defteri Politikaları ile GAL, oda listesi ve OAB kayıtlarını segmentlere ayırın; NSPI, OAB v4 ve Webmail üzerinden departman ağacı ve organizasyon şeması sunun.
keywords: [ABP, Adres Defteri Politikası, HAB, Hiyerarşik Adres Defteri, GAL, OAB, NSPI, Organizasyon Şeması]
---

# Adres Defteri Politikaları (ABP) ve Hiyerarşik Adres Defteri (HAB)

hermEX, çok markalı veya departman bazlı kurumlarda GAL segmentasyonu için Exchange uyumlu **Adres Defteri Politikaları (ABP)** ve NSPI (`[MS-NSPI]`), OAB v4 (`[MS-OXOAB]`, `[MS-OXWOAB]`) ile Webmail üzerinde çalışan hibrit **Hiyerarşik Adres Defteri (HAB)** sunar.

## ABP Nasıl Çalışır?

Bir ABP kaydı `org` veya `domain` kapsamında iki filtre içerir:

- **GAL Filtresi**: `gal_domains`, `gal_departments`, `gal_offices`, `gal_companies` ve isteğe bağlı dinamik filtre ifadesi (`gal_filter_expr`).
- **Oda Listesi Filtresi**: `room_domains`, `room_departments`, `room_offices` ve isteğe bağlı dinamik filtre ifadesi (`room_filter_expr`).

### Öncelik Sırası

Her dizin sorgusunda (`SearchGAL`, `CountGAL`, `ListRooms`, `BuildHABTree` ve `ResolveUserOABScope`):

1. **Kullanıcıya özel atama** (`abp_user_assignments`) politika etkinse en yüksek önceliğe sahiptir.
2. **Domain varsayılan ataması** (`abp_domain_defaults`) politika etkinse ikinci sırada uygulanır.
3. Atama yoksa standart organizasyon/domain kapsamı geçerlidir.

Arayan kullanıcı kendi GAL görünümünde her zaman yer alır. İsteğe bağlı `block_cross_abp_freebusy` (varsayılan `false`) aynı kurumda farklı ABP'lere atanan kullanıcılar arasındaki Free/Busy kapsam kontrolünü de daraltır.

### OAB Segmentasyonu

Kullanıcı etkin bir ABP ile eşleştiğinde `ResolveUserOABScope` işlevi `scope_type="abp"` ve `scope_id=<abp_id>` döndürür. OAB oluşturucu her ABP için ayrı bir OAB GUID ve dosya kümesi üretir.

## HAB Nasıl Çalışır?

HAB iki yapıyı birleştirir ve ikisi de arayanın etkin ABP kapsamına göre filtrelenir:

1. **Departman Ağacı (`hab_groups` / `hab_members`)**: `seniority_index DESC, name ASC` sırasına göre dizilir. `auto_department` eşleşmesi veya açık `hab_members` ataması ile dolar.
2. **Yönetici Organizasyon Şeması (`user_org_hierarchy`)**: Döngü korumalı `manager_email` ve `seniority_index` kaydı tutar ve `PidTagManagerName` (`0x3A0C001F`) özelliğini günceller.

### Wire Özellikleri (`[MS-OXPROPS]`, `[MS-OXOAB]`, `[MS-OXOABK]`)

- `PidTagAddressBookSeniorityIndex` (`0x8CA00003`)
- `PidTagAddressBookHierarchicalIsHierarchicalGroup` (`0x8CDD000B`)
- `PidTagAddressBookManagerDistinguishedName` (`0x8005001F` NSPI, `0x8005001E` OAB v4)

## Yönetim Yüzeyleri

### Admin Panel UI ve REST API

`/admin/ui/abp-hab` sayfasından ABP tanımlayın, önizleme yapın, domain/kullanıcı ataması yönetin, HAB düğümleri ve üyeleri oluşturun ve yönetici hiyerarşisini düzenleyin.

### CLI (`hermex-admin`)

- `list-abps`, `create-abp`, `update-abp`, `delete-abp`, `preview-abp`
- `set-domain-default-abp`, `assign-user-abp`, `clear-user-abp`
- `list-hab-groups`, `create-hab-group`, `delete-hab-group`, `set-hab-members`
- `set-user-hierarchy`, `show-hab-tree`

### MCP Araçları

15 MCP aracı RBAC kontrolü ile Web UI ve CLI ile aynı işlemleri sunar: `list_abps`, `create_abp`, `update_abp`, `delete_abp`, `preview_abp`, `set_domain_default_abp`, `assign_user_abp`, `list_abp_assignments`, `list_hab_groups`, `create_hab_group`, `update_hab_group`, `delete_hab_group`, `set_hab_group_members`, `set_user_hierarchy`, `get_hab_tree`.

## Webmail

**Kişiler > Genel Adres Listesi** bölümünde **Liste** ve **Hiyerarşi (HAB)** görünümleri arasında geçiş yapılabilir. Görünüm `GET /api/v1/directory/hab` endpoint'ini kullanır ve bir e-postaya tıklandığında ileti oluşturma ekranını açar.
