# Çalışan İşten Çıkış Sihirbazı

Çalışan İşten Çıkış Sihirbazı (Employee Offboarding Wizard), ayrılan çalışanların kapatılmasını Admin UI, REST API, CLI ve MCP üzerinden tek idempotent akışta çalıştırır.

## Çalıştırılan Adımlar

Varsayılan ayarlarda işten çıkış akışı şu adımları sırayla uygular:

1. `revoke_sessions_tokens`: Tüm Webmail ve Admin oturumlarını, OAuth2 grant'lerini, app password kayıtlarını ve kişisel MCP token'larını iptal eder.
2. `revoke_admin_roles`: Doğrudan `admin_roles`, özel `user_roles` ve aktif/bekleyen JIT yetki kayıtlarını temizler.
3. `clear_2fa_push`: TOTP, WebAuthn/Passkey, kurtarma kodları ve mobil push cihaz kayıtlarını siler.
4. `reset_password`: Hesap parolasını kriptografik rastgele bir değerle değiştirir (parola loglanmaz veya yanıtta döndürülmez).
5. `convert_shared_and_disable_protocols`: Posta kutusunu `Shared` (`status = 4`) durumuna alır ve tüm protokol yetkilerini (`POP3/IMAP`, `SMTP`, `Web`, `EAS`, `DAV`, `Sieve`, `JMAP`, `ChgPasswd`) kapatır.
6. `hide_from_gal`: `PR_ATTR_HIDDEN` maskesine `HideFromGAL | HideFromResolve` ekler ve `users.hide_mask` alanını günceller.
7. `eas_devices`: ActiveSync cihaz kayıtlarını siler (`delete`, varsayılan), `wipe-account`, tam `wipe` uygular veya cihazlara dokunmaz (`none`).
8. `grant_manager_access`: Yönetici girildiyse `store_owners` (Full Access), `delegates` (`write`), `send_as` ve `send_on_behalf` izinlerini ayrı ayrı açılıp kapatılabilir şekilde tanımlar.
9. `oof`: İsteğe bağlı olarak iç ve/veya dış Out-of-Office otomatik yanıtını açar.
10. `forward`: İsteğe bağlı olarak `cc` veya `redirect` mail yönlendirmesi tanımlar.
11. `distribution_lists`: Normal dağıtım listelerinin `associations` ve `specifieds` kayıtlarından çıkarır, sahibi olduğu listeleri yöneticiye devreder (yoksa `owner` alanını temizler) ve LDAP-mastered veya domain-type listeleri uyarı olarak atlar.
12. `team_workspaces`: Team Workspace üyeliklerinden çıkarır, `transfer_ownership` açıksa yöneticiyi `owner` olarak atar ve posta kutusu izinlerini senkronize eder.
13. `litigation_hold`: Varsayılan olarak süresiz kullanıcı Litigation Hold kaydı oluşturur (zaten aktifse idempotent olarak atlar).
14. `online_archive`: İsteğe bağlı olarak In-Place Online Archive açar (varsayılan kapalı).

## Güvenlik Kuralları

- Yönetici kendi hesabını offboard edemez.
- Başka bir `SystemAdmin` hesabını yalnızca `SystemAdmin` offboard edebilir.
- Domain admin yalnızca kendi yazma kapsamındaki kullanıcı ve yöneticiler üzerinde işlem yapabilir.
- `manager` hesabı hedef kullanıcıyla aynı kurum/domain kapsamında aktif bir kullanıcı olmalıdır.
- Değişiklik yapmadan önce planı görmek için `dry_run: true`, CLI'da `--dry-run` veya Admin UI'da **Önizle (dry-run)** kullanılır.
- Kısmi adım hataları önceki adımları geri almaz; yanıt her adım için `ok`, `planned`, `skipped` veya `failed` durumu döndürür.

## Erişim Yüzeyleri

- **Admin UI:** `/admin/ui/offboarding` (kullanıcı detayındaki Danger sekmesinden de bağlantı vardır).
- **REST API:** `POST /admin/users/{email}/offboard`
- **CLI:** `hermex-admin -config /etc/hermex/config.json offboard-user <email> [--manager=<addr>] [--dry-run] ...`
- **MCP:** `offboard_user`
