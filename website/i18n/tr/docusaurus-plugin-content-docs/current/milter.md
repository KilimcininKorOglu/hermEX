# Milter İstemci ve Sunucu Entegrasyonu

hermEX, `github.com/d--j/go-milter` üzerine kurulu standart Sendmail/Postfix Milter v6 istemci ve sunucu köprüsü içerir.

## Mimari

- **Milter İstemcisi (`hermex-mta`)**: Gelen SMTP, kimlik doğrulamalı submission ve LMTP `DATA` akışında Rspamd, OpenDMARC veya özel harici Milter eklentilerini çağırır.
- **Milter Sunucusu (`hermex-mta`)**: Harici Postfix veya Sendmail sunucularının iletiyi hermEX posta kutularına teslim etmeden anti-spam, antivirüs, DLP, Anti-BEC ve aktarım kuralları denetimlerinden geçirebilmesi için TCP veya Unix socket dinleyicisi açar.
- **Dinamik Politika**: Sunucu ayarları ve istemci filtreleri MariaDB içinde tutulur ve `hermex-mta` yeniden başlatılmadan her dakika yenilenir. Yalnızca dinleme adresi (`milter_addr`) `config.json` dosyasında yer alır.

## Yapılandırma (`config.json`)

Milter sunucu dinleyicisini etkinleştirmek için `/etc/hermex/config.json` dosyasına `milter_addr` ekleyin. Boş bırakıldığında dinleyici kapalı kalır.

```json
{
  "milter_addr": "127.0.0.1:7357"
}
```

Unix domain socket için `unix://` ön ekini kullanın:

```json
{
  "milter_addr": "unix:///run/hermex/milter.sock"
}
```

## Milter Sunucu Politikası

Milter sunucusu varsayılan olarak kapalı (`enabled: false`) başlar ve açılana kadar bağlantıları `451 4.3.2 Milter service disabled` ile reddeder.

| Ayar                  | Varsayılan | Açıklama                                                                                                                        |
|-----------------------|------------|---------------------------------------------------------------------------------------------------------------------------------|
| `enabled`             | `false`    | Milter sunucu dinleyicisini dinamik olarak açar veya duraklatır.                                                                |
| `allowed_cidrs`       | `[]`       | İstemci IP kısıtlaması; boş liste socket'e erişen tüm eşlere izin verir.                                                        |
| `run_antispam`        | `true`     | `X-Spam-Flag`, `X-Spam-Score`, `X-Spam-Status` ve `Authentication-Results` başlıklarını ekler, DMARC reject durumunda reddeder. |
| `run_antivirus`       | `true`     | `clamd_addr` tanımlıysa ClamAV taraması yapar (virüs tespitinde `554 5.7.1`, tarayıcı hatasında `451 4.7.1`).                   |
| `run_dlp`             | `true`     | `X-Hermex-DLP-Action` başlığı ekler, `block` kararında reddeder, `moderate` kararında karantina ister.                          |
| `run_antibec`         | `true`     | `X-Hermex-BEC-Alert` başlığı ekler, eşleşen harici kimlik taklidini reddeder veya karantinaya alır.                             |
| `run_transport_rules` | `true`     | Başlık eklemelerini uygular, engelleme kurallarında reddeder ve moderasyon kurallarında karantina ister.                        |

## Postfix ve Sendmail Entegrasyonu

### Postfix (`main.cf`)

```text
smtpd_milters = inet:127.0.0.1:7357
non_smtpd_milters = inet:127.0.0.1:7357
milter_protocol = 6
milter_default_action = tempfail
```

### Sendmail (`sendmail.mc`)

```text
INPUT_MAIL_FILTER(`hermex', `S=inet:7357@127.0.0.1, F=T, T=S:30s;R:5m;E:5m')
```

## Harici Milter Filtresi Bağlama (Rspamd Örneği)

Harici filtreler artan `priority` sırasıyla çalışır. Her filtre kendi `fail_mode` (`open`, `tempfail` veya `closed`) ve `allowed_actions` (`add_header`, `ins_header`, `chg_header`, `chg_body`, `add_rcpt`, `del_rcpt`, `quarantine`, `chg_from`) maskesini tanımlar.

### CLI Örnekleri

```bash
hermex-admin -config /etc/hermex/config.json show-milter-settings

hermex-admin -config /etc/hermex/config.json set-milter-settings \
  --enabled=on --allowed-cidrs=127.0.0.1/32,10.0.0.0/8 \
  --run-antispam=on --run-antivirus=on --run-dlp=on --run-antibec=on --run-transport-rules=on

hermex-admin -config /etc/hermex/config.json create-milter-filter \
  --name=rspamd --network=tcp --address=127.0.0.1:11332 \
  --priority=10 --timeout-ms=5000 --fail-mode=tempfail \
  --inbound=on --submission=off --enabled=on \
  --actions=add_header,ins_header,chg_header,quarantine

hermex-admin -config /etc/hermex/config.json list-milter-filters
hermex-admin -config /etc/hermex/config.json update-milter-filter 1 --enabled=off
hermex-admin -config /etc/hermex/config.json delete-milter-filter 1
```

## Admin Panel, REST API ve MCP Paritesi

- **Admin Panel**: **Posta akışı -> Milter filtreleri** (`/admin/ui/milter`).
- **REST API**:
  - `GET /admin/milter/settings` ve `PUT /admin/milter/settings`
  - `GET /admin/milter/filters`, `POST /admin/milter/filters`
  - `GET /admin/milter/filters/{id}`, `PUT /admin/milter/filters/{id}`, `DELETE /admin/milter/filters/{id}`
- **MCP Tool'ları**: `show_milter_settings`, `set_milter_settings`, `list_milter_filters`, `create_milter_filter`, `update_milter_filter`, `delete_milter_filter`.

## Protokol Notları

- Gövde parçaları Milter v6 `MILTER_CHUNK_SIZE` sınırı olan 65.535 byte boyutuna uyar ve `SMFIS_SKIP` yanıtını destekler.
- LMTP oturumlarında `del_rcpt` alıcıları RFC 2033 yanıt sırasını bozmadan atlar; `add_rcpt` 1:1 `RCPT TO` yanıt sözleşmesini korumak için uygulanmaz.
- Milter istemci anlaşması Rspamd ve OpenDMARC uyumluluğu için tüm aksiyonları sunar, ancak izin verilmeyen aksiyonlar ileti veya zarf değiştirilmeden önce düşürülür.
- Webmail ve DNS ayarları Milter yapılandırmasından etkilenmez.
