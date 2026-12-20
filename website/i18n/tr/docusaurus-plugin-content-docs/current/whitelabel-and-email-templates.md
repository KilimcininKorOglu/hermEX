# Çoklu Kurum White-Label Tema ve Sistem E-posta Şablon Motoru

Bu kılavuz, hermEX içinde kurum ve domain bazında white-label marka kalıtımını, güvenli görsel yükleme akışını ve sistem e-posta HTML/metin şablon motorunu açıklar.

## Kalıtım Sırası

White-label tema alanları ve sistem e-posta şablonları aşağıdaki öncelik sırasıyla birleştirilir:

1. Domain alias (`domain_aliases`) canonical domain'e çözülür.
2. Canonical domain (`domains.branding_json` ve `scope_type='domain'`).
3. Kurum (`orgs.branding_json` ve `scope_type='org'`).
4. Global override (`scope_type='global'`, `scope_id=0`).
5. Yerleşik varsayılanlar.

## White-Label Tema ve Görseller

Domain ve kurumlar açık/koyu CSS renk token'larını (`primary_color`, `accent_color`, `background_color`, `surface_color`, `text_color`, `sidebar_color`, `dark_primary_color`, `dark_background_color`, `dark_surface_color`, `dark_text_color`), giriş ekranı arka planını (`login_bg_color`, `login_bg_url`), `logo_url`, `favicon_url` ve yasal bağlantıları (`privacy_url`, `terms_url`, `support_url`, `legal_notice`) tanımlayabilir.

Yüklenen görseller `branding_assets` tablosunda magic-byte (PNG, JPEG, GIF, WebP, ICO) veya sıkı SVG XSS/XXE denetiminden sonra saklanır. `/api/v1/branding/assets/{scope}/{id}/{kind}` yolu `nosniff`, `ETag`/`304` ve SVG için `sandbox` CSP başlıklarıyla sunulur.

## Sistem E-posta Şablon Motoru

`internal/systpl` paketi dört sistem e-postası için Go `html/template` ve `text/template` kullanır:

- `oof`: Ofis dışı otomatik yanıtlar (`Auto-Submitted: auto-replied`).
- `quarantine`: Periyodik karantina özetleri (`Auto-Submitted: auto-generated`).
- `welcome`: `welcome_auto_send` açık olduğunda yeni posta kutusu açılışında gönderilir (varsayılan `false`).
- `quota_warning`: `cmd/mta` içinde advisory lock altında `StorageKB` veya `ReceiveKB` eşiği aşıldığında cooldown kurallı olarak Gelen Kutusu'na bırakılır.

Tehlikeli HTML etiketleri, inline event handler'lar, güvensiz URL şemaları ve konu satırı yeni satır karakterleri kaydetme ve önizleme aşamasında reddedilir.
