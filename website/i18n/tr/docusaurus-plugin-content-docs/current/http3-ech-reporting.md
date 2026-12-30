# HTTP/3 (QUIC), TLS ECH ve CSP/NEL Raporlaması

Gateway ön kapısı isteğe bağlı **HTTP/3 (QUIC, RFC 9114)**, **TLS Encrypted Client Hello (ECH, RFC 9849)** ve CSP ihlalleri ile ağ hataları için **W3C Reporting API (`Reporting-Endpoints` / `NEL`)** toplamayı destekler. Tüm ayarlar veritabanında saklanır ve gateway tarafından yeniden başlatma olmadan 15 saniyede bir okunur.

## HTTP/3 (QUIC)

- Varsayılan olarak kapalıdır (`http3_enabled = false`).
- Açıldığında gateway, `gateway_addr` ile aynı UDP portunda (bare-metal kurulumda `443/udp`, geliştirme Compose ortamında `8149:8080/udp`) TLS 1.3 ve `h3` ALPN ile QUIC dinleyicisi açar.
- HTTP/3 açıkken yanıtlara `Alt-Svc: h3=":<port>"; ma=86400`, kapalıyken `Alt-Svc: clear` başlığı eklenir.
- `install.sh`, `firewalld` ve `ufw` üzerinde `443/udp` portunu açar.

## TLS ECH (RFC 9849) ve DNS HTTPS (RFC 9460)

- ECH anahtarları `DHKEM(X25519, HKDF-SHA256)` (`0x0020`), `HKDF-SHA256` ve `AES-128-GCM` / `ChaCha20Poly1305` kullanır (`ECHConfig` sürüm `0xfe0d`).
- Private key'ler `ech_keys` tablosunda `key_secret` (AES-GCM) ile şifreli saklanır; API, CLI, MCP ve UI çıktılarında asla döndürülmez.
- Rotasyonda önceki aktif anahtar `retiring` (`send_as_retry = false`) durumuna geçer; böylece devam eden el sıkışmalar kesilmez.
- HTTP/3 veya ECH açıkken `PrescribeDomainDNS`, `CheckDomainDNS` ve `dnssync` çıktısına `HTTPS` (type 65) DNS kaydı eklenir: `1 . alpn="h3,h2" ech="<base64>"`.
- Not: Gerçek tarayıcılar ECH bilgisini yalnızca proxy kapalı (DNS-only) hostname'lerin DNS `HTTPS` kaydından keşfeder.

## CSP ve NEL Raporlama Endpoint'leri

- Endpoint'ler: gateway üzerinde `POST /_reports/csp` ve `POST /_reports/nel`.
- Güvenlik kontrolleri: yalnızca `POST` (`405`), izinli MIME türleri (`application/reports+json`, `application/csp-report`, `application/json`, aksi halde `415`), Host allowlist (`403`), `32 KiB` gövde sınırı (`413`), rate limit ve istek başına `20` rapor sınırı.
- Gizlilik koruması: URL query string, fragment ve userinfo silinir; istemci IP'si IPv4 `/24` veya IPv6 `/48` olarak maskelenir; kayıtlar `report_retention_days` (`1..365`, varsayılan `30`) süresine göre saatlik temizlenir.
- Doğrudan backend yanıtları (`webmailapi` genel CSP, SVG branding asset sandbox CSP ve Admin public `/status` CSP) `Reporting-Endpoints: hermex-csp="/_reports/csp"` ve `report-to hermex-csp` üretir; gateway arkasında başlıklar canlı DB ayarlarından dinamik uygulanır.

## Admin Panel, CLI ve MCP Paritesi

- **Admin Panel**: Ayarlar, ECH anahtarları ve son raporlar **TLS Sertifikaları** (`/admin/ui/tls`) sayfasından yönetilir.
- **CLI**:
  - `hermex-admin show-transport-security`
  - `hermex-admin set-transport-security --http3=true --ech=true --ech-public-name=mail.example.com --csp-report=true --nel=true`
  - `hermex-admin list-ech-keys` / `rotate-ech-key [--public-name=]` / `delete-ech-key <id>`
  - `hermex-admin list-browser-reports [--kind=csp|nel] [--limit=50]`
  - `hermex-admin summarize-browser-reports [--hours=24]`
  - `hermex-admin prune-browser-reports [--days=30]`
- **MCP**: `show_transport_security`, `set_transport_security`, `list_ech_keys`, `rotate_ech_key`, `delete_ech_key`, `list_browser_reports`, `summarize_browser_reports`, `prune_browser_reports`.