# IRM Zorlama ve Dinamik Filigran

hermEX, Information Rights Management (IRM) şablonlarını Webmail, Exchange ActiveSync (EAS), Exchange Web Services (EWS), MAPI/HTTP (ROP) ve klasik protokollerde (IMAP, POP3, JMAP) zorlar. Webmail ileti görünümü ve sandboxed belge önizlemelerinde alıcı e-posta adresli dinamik filigran uygular.

## Mimari ve Standartlar

- **[MS-ASRM] Bölüm 3.2.5.1**: ActiveSync `SendMail`, `SmartReply` ve `SmartForward` isteklerinde `TemplateID` ve kaynak ileti alıcı kuralları doğrulanır (`Status` `168` kapalı, `171` geçersiz veya devre dışı template, `172` yasak eylem). `RemoveRightsManagementProtection` yalnızca içerik sahibi veya `ExportAllowed` açıkken çalışır.
- **[MS-OXWSCORE] Bölüm 2.2.4.42**: EWS, `GetItem` yanıtlarında salt okunur `<t:RightsManagementLicenseData>` üretir (`AllProperties` veya `item:RightsManagementLicenseData`). `CreateItem` veya `UpdateItem` üzerinden yazma girişimleri `ErrorInvalidPropertySet` döndürür. `ReplyToItem`, `ReplyAllToItem`, `ForwardItem`, `GetAttachment`, `ExportItems` ve `IncludeMimeContent` etkin lisansı zorlar.
- **[MS-OXORMMS] Bölüm 2.2.1.1 ve [MS-OXPROPS] Bölüm 2.474**: MAPI/ROP katmanı `PidNameRightsManagementLicense` (`PS_PUBLIC_STRINGS` / `DRMLicense`, `PtypMultipleBinary`) özelliğini RFC 1950 zlib sıkıştırmalı, UTF-16LE uzunluk önekli Use License XML olarak sentezler. `RopSubmitMessage`, `RopOpenAttachment` ve `RopSaveChangesMessage` etkin hakları denetler.

## Yerleşik "Do Not Forward" Template'i

`0150_irm_enforcement_watermark.sql` migration'ı, standart Exchange UUID `00000000-0000-0000-0000-000000000000` ile yerleşik `Do Not Forward` kaydını ekler (`is_builtin = 1`). `Reply` ve `ReplyAll` izinli, `Forward`, `Edit`, `ModifyRecipients`, `Extract`, `Print`, `Export` ve `ProgrammaticAccess` kapalıdır. Yerleşik template silinemez ve UUID değiştirilemez.

## Global Politika Ayarları

| Ayar                     | Varsayılan                                                              | Açıklama                                                                                                                                                                                         |
|--------------------------|-------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `enabled`                | `false`                                                                 | IRM şablonlarını ve zorlamasını global olarak etkinleştirir.                                                                                                                                     |
| `external_policy`        | `allow_with_headers`                                                    | `allow_with_headers` doğrulanmış `X-Hermex-IRM-*` header'larını ekler; `block_external` harici alıcıları reddeder.                                                                               |
| `enforce_imap_pop3_jmap` | `true`                                                                  | Sahip olmayan alıcıda `ExportAllowed` veya `ProgrammaticAccessAllowed` kapalıysa ya da süre dolmuşsa IMAP, POP3 ve JMAP üzerinde koruma bildirimi döndürür. JMAP ek blob indirmeleri `403` alır. |
| `watermark_enabled`      | `true`                                                                  | Webmail ileti görünümü, belge önizleme ve yazdırma katmanında dinamik SVG filigranını açar.                                                                                                      |
| `watermark_text`         | `&#123;email&#125; &#124; &#123;template&#125; &#124; &#123;date&#125;` | Görüntüleyiciye göre genişletilen desen; kontrol karakterleri temizlenir ve XML karakterleri kaçışlanır.                                                                                         |
| `watermark_opacity`      | `14`                                                                    | Opaklık yüzdesi (`5` ile `50` arası).                                                                                                                                                            |

## Sahte Header Önleme ve Miras

MTA, istemciden gelen `X-Hermex-IRM-*` header'larını temizler, şablonu doğrular ve yetkili `X-Hermex-IRM-Template`, `X-Hermex-IRM-Owner`, `X-Hermex-IRM-Expires`, `X-Hermex-IRM-Policy` header'larını yazar. Transport Rule aksiyonu `apply_irm_template` ile kurallar otomatik IRM uygulayabilir. `ExportAllowed` kapalı korumalı bir iletiye yanıt verilirken ActiveSync, EWS, MAPI ve Webmail kaynak template UUID değerini giden yanıta aktarır.

## Yönetim Yüzeyleri

- **Admin Panel**: Sistem Ayarları > IRM altında global politika, filigran ve template yönetimi bulunur. Transport Rules sayfasından `apply_irm_template` seçilir.
- **CLI (`hermex-admin`)**:
  - `show-irm-settings`
  - `set-irm-settings [--enabled=true|false] [--external-policy=allow_with_headers|block_external] [--enforce-imap-pop3-jmap=true|false] [--watermark-enabled=true|false] [--watermark-text=...] [--watermark-opacity=5..50]`
  - `list-irm-templates`, `create-irm-template`, `update-irm-template`, `delete-irm-template` (`--watermark-enabled=` ve `--watermark-text=` destekler)
  - `create-transport-rule` ve `update-transport-rule`, `actions.apply_irm_template` alanını kabul eder.
- **MCP**: `show_irm_settings`, `set_irm_settings`, `list_irm_templates`, `create_irm_template`, `update_irm_template`, `delete_irm_template`.
- **Bildirimsel Yapılandırma (`gitops`)**: `irm` bölümü global ayarları ve template'leri UUID üzerinden dışa aktarır, farkını gösterir ve uygular; yerleşik template silinmez.
