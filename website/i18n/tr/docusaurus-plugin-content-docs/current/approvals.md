# Dört Göz Yönetici Onayları

Dört göz (ikili kontrol) mekanizması, kritik yönetici işlemlerinin yürütülmeden önce ikinci bir yetkili yönetici tarafından onaylanmasını zorunlu kılar.

## Politika Ayarları

Ayarlar MariaDB (`admin_approval_settings`) tablosunda tutulur ve servis yeniden başlatmadan dinamik olarak devreye girer:

- `enabled` (varsayılan `false`): tek yöneticili kurulumlarda kilitlenme olmaması için varsayılan olarak kapalıdır.
- `ttl_hours` (varsayılan `24`, aralık `1..720`): bekleyen taleplerin geçerlilik süresi.
- `min_reason_len` (varsayılan `0`, aralık `0..200`): `X-Approval-Reason` başlığı, `approval_reason` sorgu parametresi veya `approval_reason` form alanıyla gönderilen en az gerekçe uzunluğu.
- `required_actions`: `ediscovery_export`, `system_admin_grant`, `domain_delete`, `archive_purge` ve `litigation_hold_remove` anahtarlarının alt kümesi.

## Kapsanan İşlemler

| Politika Anahtarı        | Kapsanan İşlemler                                                                                                                                            | Onay Yetkilileri                                                                                                                   |
|--------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------|
| `ediscovery_export`      | Dava export oluşturma (REST/UI) ve tekil saklı ileti EML export                                                                                              | `SystemAdmin`, `DiscoveryManagement`                                                                                               |
| `system_admin_grant`     | Doğrudan `system` admin rolü verme, `SystemAdmin` içeren rol oluşturma/güncelleme, bu role yeni kullanıcı ekleme ve doğrudan `SystemAdmin` JIT yetkisi verme | `SystemAdmin`                                                                                                                      |
| `domain_delete`          | Domain silme/temizleme (REST/UI)                                                                                                                             | `SystemAdmin`                                                                                                                      |
| `archive_purge`          | Çevrimiçi arşiv temizleme (REST/UI)                                                                                                                          | `SystemAdmin`, `ComplianceAdmin`                                                                                                   |
| `litigation_hold_remove` | Yasal saklama silme/kapatma/süre kısaltma (REST/UI) ve eDiscovery in-place hold silme/kapatma/süre kısaltma                                                  | `SystemAdmin`, `ComplianceAdmin`, kapsam içi `OrgAdmin`/`DomainAdmin` (yasal saklama) veya `DiscoveryManagement` (eDiscovery hold) |

Kendi talebini onaylama veya reddetme SQL seviyesinde engellenir (`requested_by_user_id <> approver_user_id`). Talep kuyruğa alındığında REST ve MCP çağrıları `202 Accepted` ile `status: "pending_approval"` döndürür. Onaylanan işlem hemen yürütülür ve sonuç audit zincirine kaydedilir. Tekil saklı ileti dışa aktarmada onay, `expires_at` süresine kadar dönen `download_path` (`?approval_id=<id>`) üzerinden indirme izni verir.

## Admin UI, REST, CLI ve MCP

- **Admin UI**: `/admin/ui/approvals`
- **REST**: `GET/PUT /admin/approvals/settings`, `GET /admin/approvals`, `GET /admin/approvals/{id}`, `POST /admin/approvals/{id}/approve`, `POST /admin/approvals/{id}/deny`, `POST /admin/approvals/{id}/cancel`
- **CLI**: `show-approval-settings`, `set-approval-settings`, `list-approvals`, `show-approval`, `approve-request`, `deny-request`, `cancel-approval`
- **MCP**: `show_approval_settings`, `set_approval_settings`, `list_approvals`, `show_approval`, `approve_request`, `deny_request`, `cancel_approval`

SSH üzerinden doğrudan çalıştırılan `hermex-admin` break-glass komutları kilitlenme kurtarma amacıyla kısıtlamadan muaftır.
