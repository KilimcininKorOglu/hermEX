# Self-Service Güvenlik Merkezi ve Oturum Geçmişi

Güvenlik Merkezi; Webmail, Admin Panel, IMAP, POP3, SMTP submission, ActiveSync, EWS, MAPI/HTTP, CalDAV/CardDAV, JMAP ve ManageSieve protokollerindeki giriş denemelerini tek yerde izler.

## Özellikler

- **Protokoller arası giriş geçmişi**: IP adresi, IP öneki (`/24` veya `/48`), konum etiketi, protokol, kimlik doğrulama yöntemi, cihaz özeti, User-Agent ve sonucu (`success` / `failure`) kaydeder.
- **Yerel GeoIP çözümleme**: `geoip_mmdb_path` alanına yerel bir MaxMind/DB-IP `.mmdb` dosyası verildiğinde şehir/ülke bilgisini çözer. Dosya yoksa dış HTTP isteği atmadan `local`, `private`, `public`, `unknown` etiketine döner.
- **Yeni cihaz ve şüpheli giriş uyarıları**: Kullanıcının ilk başarılı girişinden sonra görülmemiş `(ip_prefix, protocol, device_label)` parmak izlerini ve `suspicious_window_min` içinde `suspicious_fail_threshold` hata sonrası başarılı girişleri işaretler. Uyarılar Webmail banner'ında hemen görünür ve isteğe bağlı e-posta bildirimi gönderilir.
- **Tek tıkla tüm oturum ve token iptali**: Kullanıcılar tek işlemde diğer Webmail oturumlarını, Admin oturumlarını, OAuth2 izinlerini, uygulama parolalarını ve kişisel MCP token'larını iptal edebilir; isterlerse mevcut Webmail oturumunu da kapatabilir.

## Yönetim

- **Web UI**: `/admin/ui/security-center`
- **REST API**: `/admin/security-center/settings`, `/admin/security-center/login-history`, `/admin/security-center/sweep`, `/admin/users/{email}/revoke-all-access`
- **CLI**: `show-security-center-settings`, `set-security-center-settings`, `list-login-history`, `revoke-all-access`, `run-login-alert-sweep`
- **MCP**: `show_security_center_settings`, `set_security_center_settings`, `list_login_history`, `revoke_all_user_access`, `run_login_alert_sweep`
- **Declarative config**: `security_center` bölümü
