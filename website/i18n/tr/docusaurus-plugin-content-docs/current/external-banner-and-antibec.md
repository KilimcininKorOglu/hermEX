# Dış Gönderen Uyarı Bandı ve Anti-BEC Koruması

hermEX, Exchange `Set-ExternalInOutlook` benzeri yapılandırılabilir dış gönderen etiketleme ve uyarı bandını Anti-BEC koruma motoruyla birlikte sunar. Motor; VIP görünen ad taklidi, görünen ad içinde korunan e-posta gizleme, IDN/punycode homograph domain'ler, Damerau-Levenshtein yazım hatası benzerlikleri ve marka kombinasyonu (`brand-*`, `*-brand`) taklitlerini algılar.

## Mimari ve Politika Önceliği

Politikalar MariaDB içinde (`antibec_policies`, `antibec_vips`, `antibec_events`) saklanır ve daemon yeniden başlatılmadan dinamik olarak değerlendirilir. Denetim; gelen SMTP kabulü, kurumlar arası kimlik doğrulamalı gönderim ve fetchmail alımı üzerinde çalışır.

Etkin politika öncelik sırası şöyledir:

1. `domain` geçersiz kılması
2. `org` geçersiz kılması
3. `global` varsayılanı (dış etiketleme ve Anti-BEC `tag` modunda etkin başlar)

Aynı domain veya aynı organizasyondaki etkin domain'lerden gelen iletiler iç ileti sayılır. Farklı organizasyonlardan veya dış domain'lerden gelen iletiler dış gönderen olarak sınıflandırılır. Kimlik doğrulamasız SMTP kabulünde istemcinin eklediği `X-Hermex-External*` ve `X-Hermex-BEC-*` header'ları değerlendirme öncesinde silinir.

## Tespit Kuralları

- **İzin listesi (`allowlist`)**: tam e-posta (`user@partner.example`), tam domain (`partner.example`) veya wildcard alt domain (`*.partner.example`). İzin listesindeki dış gönderenler etiketleme ve Anti-BEC kontrolünden muaf tutulur.
- **Görünen ad içinde adres taklidi (`display_email_spoof`)**: dış gönderenin `From` görünen adı içinde korunan bir kurum adresini geçirmesini yakalar.
- **VIP ve dizin taklidi (`vip_impersonation`)**: sıfır genişlikli/bidi karakterleri, birleştirici işaretleri ve Kiril/Yunan görsel benzerlerini NFKD normalizasyonuyla temizleyerek `antibec_vips` listesi ve `auto_protect_directory` açıksa kurum/domain dizin kullanıcılarıyla karşılaştırır.
- **Homograph ve benzer domain (`homograph_domain`, `lookalike_domain`)**: `From`, zarf `MAIL FROM` ve `Reply-To` domain'lerini IDNA A-label/U-label normalizasyonu, görsel iskelet (`rn` -> `m`, `vv` -> `w`, `0` -> `o`, `1/l` -> `i`, `5` -> `s`, `3` -> `e`, `4` -> `a`, `8` -> `b`), Damerau-Levenshtein mesafesi (`1` veya `2`, `<= 6` karakterlik kısa etiketlerde `1` ile sınırlı) ve marka kombinasyonlarıyla denetler.

## Uygulama Aksiyonları

`vip_action` ve `lookalike_action` ayrı ayrı yapılandırılır:

- `tag`: `X-Hermex-External: true` ve `X-Hermex-BEC-*` header'larını ekler; yapılandırıldıysa RFC 2047 uyumlu konu ön eki ve HTML/düz metin uyarı bandı uygular.
- `junk`: `tag` davranışını uygular ve iletiyi alıcının Junk klasörüne taşır.
- `quarantine`: ham RFC 5322 iletiyi merkezi karantinada (`direction='bec'`) saklar ve posta kutusuna teslimatı atlar.
- `reject`: teslimatı SMTP `550 5.7.1` ile reddeder.

HTML ve düz metin gövde bantları `ignore` fallback moduyla eklenir; bu nedenle S/MIME ve OpenPGP imzalı veya şifreli iletiler bozulmadan korunur. Her tespit `antibec_events` kaydı üretir, `security.bec.detected` webhook olayını yayar ve message trace zaman çizelgesine `antibec` aşaması ekler.

## Korunan Header'lar ve Webmail Rozetleri

`X-Hermex-External`, `X-Hermex-BEC-Alert`, `X-Hermex-BEC-Reason`, `X-Hermex-BEC-Target` ve `X-Hermex-BEC-Action` header'ları IMAP, POP3, EWS, ActiveSync, JMAP ve Webmail dışa aktarımlarında korunur.

Webmail liste API'si (`GET /api/v1/mail/{folder}`) toplu sorguyla `external`, `becAlert` ve `becReason` alanlarını döner. Detay `endpoint`'i (`GET /api/v1/mail/message`) buna ek olarak `becTarget` ve `becAction` alanlarını iletir. Webmail SPA arayüzü kehribar rengi Dış rozeti/uyarı bandını ve kırmızı BEC uyarı bandını güvenli düz metin olarak gösterir.

## RBAC Matrisi

| Rol | Okuma Kapsamı | Yazma Kapsamı |
|---|---|---|
| `SystemAdmin`, `ComplianceAdmin` | Tüm kapsamlar | Tüm kapsamlar (`global`, `org`, `domain`) |
| `OrgAdmin`, `DomainAdmin` | Kendi org/domain'i | Kendi org/domain'i (`global` için `403`) |
| `SystemAdminRO`, `DomainAdminRO`, `QuarantineOperator`, `AuditReader` | Kapsam içi | Reddedilir (`403`) |
| `ResetPasswd` / Helpdesk | Reddedilir (`403`) | Reddedilir (`403`) |

## REST API, CLI ve MCP Paritesi

### Admin REST `endpoint`'leri

- `GET /admin/antibec/policies`
- `GET /admin/antibec/policy?scope_type=global|org|domain&scope_id=N&effective=1`
- `PUT /admin/antibec/policy`
- `DELETE /admin/antibec/policy?scope_type=org|domain&scope_id=N`
- `GET /admin/antibec/vips`
- `POST /admin/antibec/vips`
- `DELETE /admin/antibec/vips/{id}`
- `GET /admin/antibec/events`
- `POST /admin/antibec/test`

Yönetim arayüzü `/admin/ui/antibec` yolunda CSRF korumalı formlarla kapsam seçimi, politika düzenleme, VIP listesi, canlı simülatör ve son olay tablosu sunar.

### CLI Komutları (`hermex-admin`)

- `antibec-policy [--scope=global|org|domain] [--scope-id=N] [--effective] [--json]`
- `set-antibec-policy [seçenekler]...`
- `delete-antibec-policy --scope=org|domain --scope-id=N`
- `list-antibec-vips [--scope=global|org|domain] [--scope-id=N] [--json]`
- `add-antibec-vip --name=AD [--scope=...] [--scope-id=N] [--email=ADRES] [--aliases=A,B]`
- `delete-antibec-vip <id>`
- `list-antibec-events [--match-type=TUR] [--action=AKSIYON] [--limit=N] [--offset=N] [--json]`
- `test-antibec --from=BASLIK [--domain-id=N] [--envelope-from=ADRES] [--reply-to=BASLIK] [--subject=KONU] [--json]`

### MCP Araçları

- `show_antibec_policy`
- `set_antibec_policy`
- `delete_antibec_policy`
- `list_antibec_vips`
- `create_antibec_vip`
- `delete_antibec_vip`
- `list_antibec_events`
- `test_antibec`
