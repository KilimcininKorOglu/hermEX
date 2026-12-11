---
id: rbac-and-mcp
title: Rol Tabanlı Erişim Kontrolü (RBAC) ve MCP Sunucu Rehberi
sidebar_label: RBAC ve MCP
sidebar_position: 17
description: hermEX'in 14 RBAC yetkisi ile Görev Ayrılığı (SoD) rolleri tasarlayın ve Streamable HTTP MCP (/admin/mcp) endpoint'ine scope'lu Bearer token'lar ile güvenle bağlanın.
keywords: [hermEX RBAC, görev ayrılığı, DiscoveryManagement, ComplianceAdmin, AuditReader, QueueOperator, QuarantineOperator, BackupOperator, MCP sunucusu]
---

# Rol Tabanlı Erişim Kontrolü (RBAC) ve MCP Sunucu Rehberi

hermEX; ince taneli **14 yetkili RBAC motorunu** (`internal/directory/roles.go`) yerel **Streamable HTTP Model Context Protocol (MCP) sunucusuyla** (`/admin/mcp`) birleştirerek yöneticilerin, uyumluluk uzmanlarının, operatörlerin ve otomasyon istemcilerinin en az ayrıcalık ilkesiyle Görev Ayrılığı (Separation of Duties, SoD) altında çalışmasını sağlar.

---

## 1. 14 RBAC Yetkisi ve Kapsam Modeli

Özel roller (`roles` + `role_permissions` + `user_roles`) ile eski `admin_roles` atamaları `(*SQLDirectory).EffectivePermissions(userID)` içinde birleştirilir.

### Temel Yönetim ve Protokol Yetkileri

| Yetki | Scope (`params`) | Amaç ve Kapsam |
|---|---|---|
| `SystemAdmin` | `none` | Tüm sistem ayarları, domain'ler, küme düğümleri, güvenlik ve operatörler üzerinde tam okuma/yazma yetkisi |
| `SystemAdminRO` | `none` | Sistem genelinde salt-okunur denetçi (hassas yasal içerik export ve ham karantina indirme işlemleri hariç tutulur) |
| `OrgAdmin` | `<org-id>` veya `*` | Atanan organizasyon(lar) içinde kullanıcı, domain ve uyumluluk yönetimi |
| `DomainAdmin` | `<domain-id>` veya `*` | Scope içindeki domain'lerde kullanıcı, alias, dağıtım listesi, kişi, hold ve ayar yönetimi |
| `DomainAdminRO` | `<domain-id>` veya `*` | Scope içindeki domain yapılandırması için salt-okunur görünüm |
| `DomainPurge` | `none` | Geri alınamaz domain kalıcı silme işlemi (`DELETE /admin/domains/{domainID}`) için açık yıkıcı yetki |
| `ResetPasswd` | `none` | Helpdesk ekipleri için kullanıcı görüntüleme ve parola sıfırlama (`POST /admin/users/{email}/password`) |
| `ApplicationImpersonation` | `<domain-id>` veya `*` | Yalnızca Exchange EWS `ExchangeImpersonation` servis hesabı yetkisi (Admin Panel erişimi vermez) |

### Görev Ayrılığına Dayalı (SoD) 6 Operatör Yetkisi

| Yetki | Scope | Yetkili Operasyon Alanı |
|---|---|---|
| `DiscoveryManagement` | `none` | Litigation Hold, eDiscovery Davaları, Custodian'lar, Sorgu Hold'ları, KQL Aramaları, Öğe Önizleme, Saklı Öğe Export ve Chain-of-Custody PST/ZIP Paketleri |
| `ComplianceAdmin` | `none` | Transport Rules, Moderasyon Kuyruğu kararları, DLP Kuralları ve Olayları, `[MS-XJRNL]` Journal Kuralları, Retention Tag/Policy (`MRM`) ve kullanıcı Online Archive yönetimi |
| `AuditReader` | `none` | `audit_events` kayıtlarını okuma, filtreleme, export (`json`/`ndjson`/`csv`) ve SHA-256 zincir doğrulama (saklama ayarını değiştiremez) |
| `QueueOperator` | `none` | Giden relay `mailq` inceleme/flush/silme, `tasq_status` kontrolü ve Outbound Egress IP pause/resume/FCrDNS denetimi |
| `QuarantineOperator` | `none` | AV Karantina öğelerini inceleme, şifreli ZIP/ham `.eml` indirme, serbest bırakma, talebi reddetme veya silme ve Phishing bildirimlerini triyaj etme |
| `BackupOperator` | `none` | Backup Target (`test`), Policy (`run`), Object ve Backup Run (`verify`) operasyonları |

:::important Yasal ve Hassas İçeriklerin Salt-Okunur Rollerden Ayrılması
`SystemAdminRO` veya `DomainAdminRO` rolleri altyapıyı inceleyebilir ancak şirket postalarını, zararlı yazılım örneklerini veya yasal saklama içeriklerini indiremez. `/admin/ediscovery/*`, `/admin/av-quarantine/{id}` ve `/admin/phishing-reports/{id}` endpoint'leri yalnızca `DiscoveryManagement`/`QuarantineOperator` veya `SystemAdmin` yetkisine sahip hesaplara açılır; salt-okunur hesaplara `403 Forbidden` döner.
:::

---

## 2. Özel Rol Oluşturma ve Atama

hermEX standart operatör profillerini (`Discovery Management`, `Compliance Admin`, `Audit Reader`, `Queue Operator`, `Quarantine Operator`, `Backup Operator`) hazır olarak sunar. Yöneticiler UI (`/admin/ui/roles`), REST (`/admin/roles`, `/admin/roles/permissions`), CLI veya MCP ile özel birleşik roller oluşturabilir:

```bash
hermex-admin list-role-permissions
hermex-admin list-roles

hermex-admin create-role "SecOps Analyst" \
  --desc="Quarantine triage + audit verification" \
  --perm=QuarantineOperator \
  --perm=AuditReader \
  --user=charlie@example.com

hermex-admin show-role 2
hermex-admin update-role 2 --perm=QuarantineOperator --perm=AuditReader --perm=QueueOperator
hermex-admin delete-role 2
```

---

## 3. Admin MCP Sunucusu (`POST /admin/mcp`)

Admin Panel, `JSON-RPC 2.0` (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`) protokollerini uygulayan yerleşik bir **Streamable HTTP MCP sunucusu** (`github.com/modelcontextprotocol/go-sdk/mcp`) sunar.

### İkili Yetki Kesişimi (`Token Scope ∩ RBAC`)

Her MCP tool çağrısı iki bağımsız katmandan birden geçer (`sessionAllows`):

1. **MCP Bearer Token (`mcp_tokens`)**: Bir yönetici için `read` veya `read_write` scope'u ile üretilir. Ham token yalnızca oluşturulurken bir kez gösterilir, veritabanında hash'lenerek tutulur.
2. **Kullanıcının Etkin RBAC Yetkileri**: Her MCP tool'u kendi `accessTier` (`tierDomainRead`, `tierDiscovery`, `tierQuarantineSystemWrite`, `tierAuditVerify` vb.) ve `isWrite` değerine sahiptir:
   - `read` scope'lu token, kullanıcının rolü ne olursa olsun tüm `isWrite=true` araçlarını gizler ve engeller.
   - `read_write` token kullanan bir `AuditReader` veya `DiscoveryManagement` hesabı **yalnızca** kendi RBAC katmanının izin verdiği tool'ları görür ve çağırabilir (`tools/list` çıktısı çağırana göre dinamik filtrelenir).
   - Her `tools/call` çağrısı aktör, `auth_token_id`, kaynak IP, correlation ID ve tool adıyla SHA-256 `audit_events` zincirine yazılır.

### MCP Token Yönetimi

```bash
# AuditReader hesabı için 30 gün geçerli salt-okunur token oluştur
hermex-admin create-mcp-token auditor@example.com "SIEM Audit Reader" --scope=read --expires-days=30

hermex-admin list-mcp-tokens
hermex-admin revoke-mcp-token 1
```

Aynı işlemler `/admin/ui/mcp-tokens`, REST (`/admin/mcp-tokens`) veya MCP (`list_mcp_tokens`, `create_mcp_token`, `revoke_mcp_token`) üzerinden de yapılabilir.

### MCP İstemci Yapılandırma Örneği

```json
{
  "mcpServers": {
    "hermex-admin": {
      "type": "http",
      "url": "https://admin.example.com/admin/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_MCP_TOKEN>"
      }
    }
  }
}
```

### Başlıca MCP Tool Aileleri

- **Dizin, Domain ve Kullanıcılar**: `list_domains`, `show_domain`, `create_domain`, `update_domain`, `delete_domain`, `dns_records`, `check_dns`, `list_users`, `show_user`, `create_user`, `update_user`, `delete_user`, `set_password`, `clear_user_2fa`, `list_user_webauthn`, `delete_user_webauthn`, `list_ldap_connections`, `bind_ldap_domain`, `ldap_sync`, `list_roles`, `create_role`, `grant_admin`, `revoke_admin`
- **Uyumluluk, DLP ve MRM**: `list_transport_rules`, `create_transport_rule`, `approve_moderation`, `reject_moderation`, `list_dlp_rules`, `test_dlp`, `list_dlp_incidents`, `list_journal_rules`, `create_litigation_hold`, `list_ediscovery_cases`, `create_ediscovery_hold`, `validate_kql`, `create_ediscovery_search`, `create_ediscovery_export`, `show_ediscovery_export_manifest`, `list_retention_tags`, `create_retention_policy`, `enable_user_archive`, `run_mrm`
- **Güvenlik, AV Karantina, Phishing ve Egress**: `show_antispam`, `set_antispam`, `retrain_bayes`, `list_sender_rules`, `add_bimi_root`, `show_av_quarantine`, `download_av_quarantine`, `release_quarantine`, `list_phishing_reports`, `decide_phishing_report`, `create_egress_pool`, `add_egress_ip`, `pause_egress_ip`, `check_egress_fcrdns`
- **Migrasyon, Küme HA, Yedekleme ve Audit**: `list_migrations`, `create_migration_endpoint`, `test_migration_endpoint`, `create_migration_batch`, `trigger_migration_batch_cutover`, `move_mailbox`, `export_pst`, `import_pst`, `list_cluster_health`, `plan_cluster_rebalance`, `list_dag_policies`, `create_backup_target`, `run_backup_policy`, `verify_backup_run`, `verify_audit_chain`, `export_audit_events`
