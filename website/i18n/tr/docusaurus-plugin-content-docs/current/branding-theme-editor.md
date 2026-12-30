# Beyaz Etiket CSS Tema Düzenleyici ve Canlı Önizleme

Admin Panel, domain ve kurumlar için yan yana çalışan bir beyaz etiket tema düzenleyici sunar. Yöneticiler açık ve koyu tema renk token'larını, logo yerleşimini ve güvenli CSS token'larını düzenleyebilir, WCAG 2.1 AA kontrast oranlarını kontrol edebilir, taslak kaydedip canlı önizleyebilir, yayınlayabilir ve önceki sürüme geri dönebilir.

## Güvenli CSS Token Allowlist'i

CSS injection ve dış veri sızıntısını önlemek için serbest stil sayfası kabul edilmez. Tüm alanlar sıkı allowlist kontrolünden geçer:

- **Renkler (`#rgb` veya `#rrggbb`)**: `primary_color`, `button_text_color`, `accent_color`, `background_color`, `surface_color`, `text_color`, `sidebar_color`, `sidebar_text_color`, `border_color`, `muted_color`, `input_color`, `ring_color`, `login_bg_color`, `login_card_color` ve eşleşen `dark_*` alanları.
- **Köşe yarıçapı (`border_radius`, `login_card_radius`)**: `none`, `sm`, `md`, `lg`, `xl`.
- **Yazı tipi (`font_family`)**: `system`, `inter`, `ibm-plex-sans`, `source-sans`, `georgia`, `mono`.
- **Giriş kartı gölgesi (`login_card_shadow`)**: `none`, `flat`, `soft`, `elevated`.
- **Buton stili (`button_style`)**: `solid`, `outline`.
- **Logo yerleşimi**: `login_layout` (`split`, `centered`), `logo_align` (`left`, `center`, `right`), `logo_size` (`sm`, `md`, `lg`), `sidebar_logo_mode` (`logo-and-name`, `logo-only`, `name-only`).

## Taslak, Yayınlama ve Geri Alma Akışı

1. Admin Panel'de **Tema düzenleyici** sayfasını açın (`/admin/ui/branding/editor?scope=domain&id=<id>` veya `scope=org&id=<id>`).
2. Düzenleme sırasında **Giriş** / **Webmail** ve **Açık** / **Koyu** önizleme görünümleri arasında geçiş yapın.
3. **Kontrast kontrolü (WCAG 2.1 AA)** tablosunda tüm açık ve koyu ön/arka plan çiftlerini inceleyin.
4. **Taslak kaydet** ile değişiklikleri canlı kullanıcıları etkilemeden `branding_draft_json` alanında saklayın. Public `/api/v1/branding` endpoint'i yalnızca yayınlanan `branding_json` alanını döndürür.
5. **Temayı yayınla** ile taslağı canlıya alın; önceki yayınlanmış tema otomatik olarak `branding_prev_json` alanına kaydedilir.
6. İstediğiniz zaman **Önceki sürüme dön** ile önceki sürüme geçiş yapın veya **Taslağı sil** ile bekleyen taslağı kaldırın.

## CLI Paritesi

- `hermex-admin branding-theme <domain|org> <name-or-id>`
- `hermex-admin set-branding-draft <domain|org> <name-or-id> [flag...]`
- `hermex-admin publish-branding <domain|org> <name-or-id>`
- `hermex-admin discard-branding-draft <domain|org> <name-or-id>`
- `hermex-admin rollback-branding <domain|org> <name-or-id>`

Mevcut `set-domain-branding` ve `set-org-branding` komutları da tüm yeni token ve yerleşim flag'lerini kabul eder (`--border-color=`, `--muted-color=`, `--sidebar-text=`, `--input-color=`, `--button-text=`, `--ring-color=`, `--login-card-color=`, `--dark-*`, `--radius=`, `--font=`, `--login-card-radius=`, `--login-card-shadow=`, `--button-style=`, `--logo-align=`, `--login-layout=`, `--logo-size=`, `--sidebar-logo-mode=`).

## MCP Paritesi

- `show_branding_theme`
- `set_branding_draft`
- `publish_branding`
- `discard_branding_draft`
- `rollback_branding`

Tüm MCP araçları kapsam bazlı RBAC (`domain` yazma yetkisi veya `org` kapsamı) uygular.

## Kalıtım

Yayınlanan temalar alan bazında `domain alias -> canonical domain -> organization -> global default` sırasıyla birleşir. Taslaklar kapsam bazında ayrı saklanır ve `/api/v1/branding` üzerinden asla sızdırılmaz.
