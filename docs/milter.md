# Milter Client and Server Integration

hermEX includes a Sendmail/Postfix Milter v6 client and server bridge built on `github.com/d--j/go-milter`.

## Architecture

- **Milter Client (`hermex-mta`)**: Calls external filters such as Rspamd, OpenDMARC, or custom Milter plugins during inbound SMTP, authenticated submission, and LMTP `DATA` processing.
- **Milter Server (`hermex-mta`)**: Exposes hermEX anti-spam, antivirus, DLP, Anti-BEC, and transport rule checks over TCP or Unix socket so external Postfix or Sendmail servers can scan messages without delivering them into hermEX.
- **Dynamic Policy**: Server settings and client filters live in MariaDB and reload every minute without restarting `hermex-mta`. Only the listener address (`milter_addr`) lives in `config.json`.

## Configuration (`config.json`)

Set `milter_addr` in `/etc/hermex/config.json` to enable the Milter server listener. Leave it empty to disable listening.

```json
{
  "milter_addr": "127.0.0.1:7357"
}
```

Unix domain sockets use the `unix://` prefix:

```json
{
  "milter_addr": "unix:///run/hermex/milter.sock"
}
```

## Milter Server Policy

The Milter server starts disabled (`enabled: false`), refusing connections with `451 4.3.2 Milter service disabled` until enabled.

| Setting               | Default | Description                                                                                                            |
|-----------------------|---------|------------------------------------------------------------------------------------------------------------------------|
| `enabled`             | `false` | Enables or pauses the Milter server listener dynamically.                                                              |
| `allowed_cidrs`       | `[]`    | Restricts client IP addresses; empty allows all peers reaching the socket.                                             |
| `run_antispam`        | `true`  | Adds `X-Spam-Flag`, `X-Spam-Score`, `X-Spam-Status`, and `Authentication-Results`, and rejects on DMARC policy reject. |
| `run_antivirus`       | `true`  | Scans with ClamAV when `clamd_addr` is configured (`554 5.7.1` on virus, `451 4.7.1` when scanner fails).              |
| `run_dlp`             | `true`  | Adds `X-Hermex-DLP-Action`, rejects on `block`, and quarantines on `moderate`.                                         |
| `run_antibec`         | `true`  | Adds `X-Hermex-BEC-Alert`, rejects or quarantines matching external impersonation.                                     |
| `run_transport_rules` | `true`  | Applies header additions, rejects on blocked rules, and quarantines on moderation holds.                               |

## Postfix and Sendmail Integration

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

## Connecting External Milter Filters (Rspamd Example)

External filters execute sequentially by ascending `priority`. Each filter defines its own `fail_mode` (`open`, `tempfail`, or `closed`) and `allowed_actions` mask (`add_header`, `ins_header`, `chg_header`, `chg_body`, `add_rcpt`, `del_rcpt`, `quarantine`, `chg_from`).

### CLI Examples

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

## Admin Panel, REST API, and MCP Parity

- **Admin Panel**: **Mail flow -> Milter filters** (`/admin/ui/milter`).
- **REST API**:
  - `GET /admin/milter/settings` and `PUT /admin/milter/settings`
  - `GET /admin/milter/filters`, `POST /admin/milter/filters`
  - `GET /admin/milter/filters/{id}`, `PUT /admin/milter/filters/{id}`, `DELETE /admin/milter/filters/{id}`
- **MCP Tools**: `show_milter_settings`, `set_milter_settings`, `list_milter_filters`, `create_milter_filter`, `update_milter_filter`, `delete_milter_filter`.

## Protocol Notes

- Body chunks respect the Milter v6 `MILTER_CHUNK_SIZE` limit of 65,535 bytes and honor `SMFIS_SKIP`.
- On LMTP sessions, `del_rcpt` marks recipients skipped without shifting RFC 2033 per-recipient response ordering, and `add_rcpt` is ignored to preserve the 1:1 `RCPT TO` reply contract.
- Milter client negotiation offers all actions for compatibility with Rspamd and OpenDMARC, while disallowed actions are strictly dropped before mutating messages or envelopes.
- Webmail and DNS settings are not affected by Milter configuration.
