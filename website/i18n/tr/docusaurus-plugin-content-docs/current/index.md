---
id: index
title: hermEX Dokümantasyonu
sidebar_label: Genel Bakış
sidebar_position: 1
slug: /
description: Go ile yazılmış, modüler ve yerel Microsoft Exchange Server alternatifi hermEX için kurulum, çoklu sunucu kümeleme ve yönetim dokümantasyonu.
keywords: [hermEX, Exchange alternatifi, Go mail sunucusu, ActiveSync, EWS, MAPI/HTTP, IMAP, JMAP]
---

# hermEX Dokümantasyonu

hermEX, Go ile yazılmış, modüler ve yerel bir Microsoft Exchange Server alternatifidir. Exchange wire protokollerini ve açık e-posta standartlarını tek bir sunucu yığınında çalıştırır; böylece Outlook, mobil ActiveSync istemcileri, IMAP/POP3/SMTP istemcileri, CalDAV/CardDAV uygulamaları ve webmail değişiklik gerektirmeden bağlanır.

## Başlangıç

- **[Tek Sunucu Kurulumu](./install.md)**: Tek bir Linux sunucusunu hazırlayın, `install.sh` komutunu çalıştırın, DNS record'larını (Cloudflare veya başka bir DNS panelinde) yayınlayın, DKIM imzalamayı açın ve 14 daemon'ın tamamını doğrulayın.
- **[Çoklu Sunucu Kurulumu](./multi-node-install.md)**: Ortak MariaDB kullanan çok pod'lu küme kurun, `node_id` ve altı ortak secret değerini yapılandırın, pod'ları `servers` kayıt defterine ekleyin, `homeserver` atamalarını yapın ve çapraz pod akışını doğrulayın.
- **[Tek Sunucudan Çokluya Geçiş](./single-to-multi-node-migration.md)**: Mevcut bir tek sunuculu kurulumu `Pod 0` düğümüne dönüştürün, MariaDB veritabanını paylaşın veya taşıyın, yeni pod'lar ekleyin, Canlı durum ekranından tüm pod'ları izleyin ve dolu posta kutularını pod'lar arasında canlı taşıyın.
- **[Paylaşımlı MariaDB 11.8 Kümesi](./cluster/shared-mariadb-cluster.md)**: HAProxy veya MaxScale + Keepalived VIP (`10.0.0.5:3306`) arkasında 3 düğümlü MariaDB 11.8 Galera kümesinin yanı sıra 2 düğümlü `garbd` ve GTID Salt-Okunur Replica (`promote-mariadb.sh`) topolojilerini kurun.
- **Trafik Giriş Seçenekleri**: **[DNS Round-Robin](./cluster/ingress-dns-round-robin.md)** (ek proxy olmadan), **[Durumsuz Edge Proxy Düğümü](./cluster/ingress-edge-proxy.md)** (`cluster_edge_only: true`) veya **[L4 TCP Load Balancer](./cluster/ingress-l4-load-balancer.md)** (HAProxy, Envoy, Keepalived VIP veya Bulut LB) kurulumunu seçin.
- **[Hızlı Exchange Kurulumu](./quick-exchange-setup.md)**: Admin Panel üzerinden tek sayfada adım adım eksiksiz bir Exchange organizasyonu ve alan adı kurun: kullanıcılar, alan adı yöneticileri, paylaşılan posta kutuları, delegate'ler, takma adlar, posta listeleri, odalar, harici kişiler ve genel klasörler.
- **[HA ve Rolling Update](./high-availability-and-rolling-updates.md)**: Çok pod'lu yatay ölçekleme, imzalı pod'lar arası HTTP yönlendirme, Aktif-Pasif failover pod'ları, paylaşımlı MariaDB giden relay kuyruğu (`relay_database_dsn`) ve Expand-and-Contract rolling update işlemleri için mimari ve operasyon rehberi.
- **[OpenLDAP ve Active Directory Eşitleme](./ldap-and-ad-sync.md)**: OpenLDAP (`inetorgperson`) veya Microsoft Active Directory (`ad`) dizinlerinden kullanıcı, profil, alias (`proxyAddresses`), fotoğraf, grup ve GAL kişilerini eşitleyin ve tüm servislerde LDAPS/StartTLS üzerinden canlı kimlik doğrulayın.
- **[OAuth2, OIDC ve SASL Modern Auth](./oauth2-modern-auth.md)**: Harici IdP JWKS/Introspection doğrulaması veya yerleşik OAuth2/OIDC PKCE sunucusu ile `OAUTHBEARER`, `XOAUTH2`, HTTP Bearer, `require_oauth` politikası ve Thunderbird Autoconfig yapılandırın.
- **[Web SSO (OIDC, OAuth2 ve SAML 2.0)](./sso-oidc-saml.md)**: Webmail ve Admin Panel için Keycloak, Microsoft Entra ID ve Authentik ile kurumsal Single Sign-On, SAML SP/IdP metadata aktarımı, Single Logout, alan adı bazlı zorunlu SSO ve `?local=1` break-glass kurtarma yapılandırın.
- **[Gözlemlenebilirlik ve Alarmlar](./observability-metrics-tracing-alerts.md)**: `/metrics` ve birleşik `/admin/metrics` endpoint'lerini scrape edin, W3C Trace Context uyumlu OTLP/HTTP trace aktarımı kurun ve HMAC imzalı eşik alarm bildirimleri gönderin.
- **[Zamanlanmış ve Uzak Yedekleme](./scheduled-offsite-backups.md)**: Canlı sistemlerde S3, SFTP veya yerel hedeflere AES-256-GCM şifrelemeli zamanlanmış MariaDB ve posta kutusu yedekleri alın, GFS budama ve `REPLGUID` uyumlu geri yükleme uygulayın.
- **[Uyumluluk, DLP, Journaling, eDiscovery ve MRM](./compliance-dlp-ediscovery-audit.md)**: Transport Rules, moderasyon kuyruğu, DLP, `[MS-XJRNL]` journaling, Litigation Hold, çoklu posta kutusu KQL eDiscovery, MRM Online Archive ve SHA-256 hash zincirli audit kayıtlarını yapılandırın.
- **[Posta Kutusu ve Bulut Migrasyon Rehberi](./migration-guide.md)**: Microsoft 365 Graph, Exchange EWS, Google Workspace, IMAP `XOAUTH2`, PST/MBOX/vCard arşivleri, toplu CSV ve canlı cross-pod `pod_move` ile taşıma yapın.
- **[Antispam, Antivirus, DKIM, BIMI, DANE ve Giden IP Havuzları](./antispam-av-dkim-bimi.md)**: SPF, RSA/Ed25519 DKIM, DMARC, ARC, SRS0, BIMI VMC, DANE TLSA, MTA-STS, `REQUIRETLS`, URIBL/Bayes antispam, ClamAV karantina portalları, ARF phishing bildirimi ve egress IP warmup yönetin.
- **[Uçtan Uca Şifreleme ve Güçlü Kimlik Doğrulama](./smime-openpgp-webauthn.md)**: CRL/OCSP kontrollü S/MIME 4.0, OpenPGP RFC 9580 + WKD, uygulama parolalı TOTP 2FA ve Webmail ile Admin Panel için FIDO2 WebAuthn passkey akışlarını kurun.
- **[RBAC ve MCP Sunucu Rehberi](./rbac-and-mcp.md)**: 14 RBAC yetkisiyle Görev Ayrılığı (SoD) rolleri kurun ve scope'lu Bearer token'lar ile `/admin/mcp` endpoint'ine bağlanın.
- **[Dinamik Dağıtım Grupları ve Domain Alias](./dynamic-groups-and-domain-aliases.md)**: Gerçek zamanlı sorgu tabanlı dağıtım grupları ile DNS, DKIM, Send-As, giriş ve politika mirası sunan domain alias kayıtlarını yönetin.
- **[Etkileşimli Mail Akışı ve Kural Simülatörü](./mail-flow-simulator.md)**: Ham `.eml` dosyalarını veya sentetik mesajları yönlendirme, antispam, uyumluluk, Sieve, inbox kuralları ve egress IP havuzlarında teslimat yapmadan test edin.
- **[Yönetici Haftalık Güvenlik ve Teslimat Özet Raporu](./executive-security-brief.md)**: Engellenen tehditleri, hedef kullanıcıları, DLP olaylarını, SPF/DKIM/DMARC/BIMI uyum puanını ve kota trendlerini HTML/PDF olarak haftalık gönderin.
- **[Phishing Simülasyonu ve Güvenlik Farkındalık Kampanyaları](./phishing-simulation.md)**: Doğrudan posta kutusu teslimatı, parola saklamayan eğitim sayfaları, Webmail Oltalama Bildir korelasyonu ve kampanya metrikleri ile tatbikat yürütün.
- **[Değiştirilemez WORM Uyumluluk Arşivi](./worm-compliance-archive.md)**: Journaling ve Online Archive `.eml` kayıtlarını RFC 3161/5816 zaman damgası, S3 Object Lock (`COMPLIANCE`/`GOVERNANCE`), legal hold ve SHA-256 hash zinciriyle mühürleyin.
- **[Exchange Oylama Butonları (PidLidVerbStream)](./voting-buttons.md)**: Webmail, MAPI ve EWS üzerinden TNEF uyumlu oylama butonları gönderin ve yanıtları otomatik Sent Items özet tablosunda toplayın.
- **[Ortak Çalışma Alanı Paketleri (Team Workspace Bundles)](./team-workspaces.md)**: Tek bir müşteri veya proje için paylaşılan posta kutusu, ortak takvim, ortak kişi defteri ve ortak görev listesini tek grup kimliği altında oluşturun ve `owner`, `member`, `viewer` rollerini tüm protokollerde otomatik eşitleyin.
- **[Gelen E-postadan Webhook / Ticket Otomasyonu](./inbound-routes.md)**: `support+ticket@`, `invoices@` veya kurala uyan gelen iletileri alıntıları temizlenmiş JSON ve hibrit ek referanslarıyla imzalı webhook olarak Jira, Linear, GitHub, ERP veya özel HTTP `endpoint`'lerine aktarın.

## Desteklenen Protokoller

| Hizmet                   | Protokol / Port                                         | Amaç                                                                           |
|--------------------------|---------------------------------------------------------|--------------------------------------------------------------------------------|
| Posta aktarımı           | SMTP `25`, SMTPS `465`, Submission `587`                | Gelen/giden posta, SPF/DKIM/DMARC/ARC, MTA-STS                                 |
| Posta kutusu erişimi     | IMAP `143`, IMAPS `993`, POP3 `110`, POP3S `995`        | Standart posta istemcileri, IDLE, CONDSTORE, ACL, NOTIFY, MULTISEARCH, REPLACE |
| Sieve filtreleme         | ManageSieve `4190`                                      | Sunucu tarafı posta filtreleme script'leri                                     |
| Tek HTTPS kapısı         | Gateway HTTPS `443`, HTTP `80` (ACME / yönlendirme)     | Webmail SPA, Admin Panel, Autodiscover, Autoconfig, MTA-STS                    |
| Exchange protokolleri    | EWS, ActiveSync, MAPI/HTTP, RPC/HTTP, NSPI, OAB (`443`) | Yerel Outlook masaüstü ve mobil Exchange istemcileri                           |
| Açık PIM ve modern posta | CalDAV, CardDAV, JMAP (`443`)                           | Takvim, kişiler ve JMAP istemcileri                                            |

Ayrıca bakınız: [Kişi Tekilleştirme ve Zenginleştirme](contact-dedup.md), [Otomatik DNS Kayıt Senkronizasyonu](managed-dns-sync.md), [Otomatik Kota Uyarıları ve Depolama Asistanı](quota-warnings-and-storage-assistant.md), [Bakım Modu ve Kontrollü Pod Tahliyesi](pod-drain-maintenance.md), [DNSBL / RBL İtibar İzleyici](dnsbl-reputation-monitor.md), [Bildirimsel Yapılandırma (GitOps)](declarative-config-gitops.md), [Teslimat ve TLS Gözlemevi](deliverability-tls-observatory.md), [Mobil Push Köprüsü](mobile-push-bridge.md), [Otomatik S/MIME Yaşam Döngüsü ve Gateway Şifreleme](smime-lifecycle-and-gateway-encryption.md), [Öncelikli Giden Kuyruk Şeritleri (MT-PRIORITY)](priority-relay-lanes.md), [CalDAV Zaman Dilimi Normalizasyonu ve Seri Kısmi Çakışma Raporu](caldav-timezone-and-series-conflicts.md), [SMTP Honeypot ve Spam Tuzakları](spam-traps-honeypot.md), [Wildcard Subdomain ve Regex Alıcı Yönlendirme Matrisi](recipient-routing-matrix.md), [MailTips (MS-OXWMT)](mailtips.md), [Autodiscover Otomatik Eşleme](autodiscover-automapping.md), [Kurumlar Arası Free/Busy Federasyonu](freebusy-federation.md), [Adres Defteri Politikaları (ABP) ve Hiyerarşik Adres Defteri (HAB)](abp-and-hab.md), [ActiveSync (EAS) 16.1 Paritesi](eas161-parity.md), [MAPI / Outlook SearchFolder, QuickSteps ve Kategori Senkronizasyonu](mapi-outlook-sync.md).
