# Akıllı Karanlık Mod E-posta İşleyici ve WCAG 2.2 AA Erişilebilirlik

hermEX, HTML e-postaları marka logolarını ve grafikleri ters çevirmeden karanlık modda okunabilir hale getirir; Webmail ve Admin Panel genelinde WCAG 2.2 AA klavye gezinmesi, ekran okuyucu etiketleri, hareket azaltma ve yüksek kontrast modu sunar.

## Akıllı Karanlık Mod E-posta İşleyici

Webmail karanlık moddayken ve **E-postalarda akıllı karanlık mod** (`smartDarkMail`, varsayılan `true`) açıkken:

- Gelen Kutusu, Çevrimiçi Arşiv ve Genel Klasörler genelinde DOMPurify temizliğinden (`sanitizeEmailBody`) sonra çalışır.
- Satır içi CSS (`color`, `background`, `background-color`, `border-color`) ve eski HTML e-posta özniteliklerini (`bgcolor`, `color`, `text`) çözümler.
- WCAG 2.2 bağıl parlaklık ve kontrast oranını (`>= 4.5:1`) hesaplayarak açık nötr zeminleri koyu nötr yüzeylere, koyu metinleri okunabilir açık tonlara taşır.
- `<img>`, `<svg>`, `<picture>`, `<video>` ve `<canvas>` öğelerine hiçbir zaman `filter: invert()` uygulamaz; logolar, fotoğraflar ve grafikler bozulmadan kalır. Koyu zemindeki şeffaf logo/grafiklerde hafif açık arka plaka kullanılır.
- Canlı marka düğmeleri ve zaten koyu olan bölümler renklerini korurken üzerindeki metin okunabilir tutulur.
- Her iletide geçici **Orijinal açık görünüm** / **Akıllı karanlık görünüm** düğmesi (`aria-pressed`) yer alır.

Kalıcı `smartDarkMail` tercihi **Webmail > Ayarlar > Görünüm** altında `PrWebmailSettings` içinde saklanır (`localStorage` kullanılmaz).

## Yüksek Kontrast Modu

Ortak `users.high_contrast` tercihi (varsayılan `false`), Webmail ve Admin Panel arasında `GET /api/v1/auth/me`, `PUT /api/v1/account/prefs` (`{"high_contrast": true}`) ve `PUT /admin/ui/prefs` (`contrast=high|normal`) üzerinden eşzamanlanır.

- İlk boyama cookie'leri (`webmail-contrast` ve `admin_contrast`), oturum yüklenmeden önce ekran parlamasını önler.
- Açık ve koyu temada `data-contrast="high"` ile yüksek kontrast token'larını (`#000000`/`#FFFFFF`, belirgin kenarlıklar ve odak halkaları) etkinleştirir.
- Kullanıcı açıkça `normal` seçmediğinde işletim sisteminin `@media (prefers-contrast: more)` ayarını otomatik uygular.
- Hızlı geçiş düğmeleri Webmail üst çubuğunda, Webmail giriş ekranında, Admin Panel üst çubuğunda ve Admin Panel giriş ekranında bulunur.

## WCAG 2.2 AA Temelleri

- **İçeriğe atlama:** "Ana içeriğe geç" bağlantısı klavye odağında görünür ve odağı doğrudan `<main id="main-content" tabindex="-1">` öğesine taşır.
- **Odak görünürlüğü:** Bağlantılar, düğmeler, form alanları, sekmeler ve özet öğelerinde `2px` yüksek kontrastlı `:focus-visible` halkası bulunur.
- **Hedef boyutu (SC 2.5.8):** Düğmeler, simge düğmeleri, onay kutuları ve radyo denetimleri en az `24x24px` tıklanabilir alana sahiptir.
- **Ekran okuyucu desteği:** Webmail'de sayfa geçişi için `aria-live="polite"` alanı, Admin Panel'de `role="alert"` / `role="status"` bildirimleri ve tüm geçiş düğmelerinde açık `aria-label` / `aria-pressed` değerleri yer alır.
- **Hareket azaltma:** `@media (prefers-reduced-motion: reduce)` kuralı hem Webmail hem Admin Panel'de gereksiz animasyon ve geçişleri kapatır.
