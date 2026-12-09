---
id: ingress-dns-round-robin
title: "Ingress Option 1: Direct DNS Round-Robin"
sidebar_label: DNS Round-Robin (No Extra Proxy)
sidebar_position: 2
description: Expose a multi-pod hermEX mail cluster without an extra load balancer using DNS round-robin A records, equal-priority MX, SPF, PTR, and BIND 9.
keywords: [DNS round-robin mail, multi-MX setup, BIND 9 zone, Cloudflare DNS only, mail cluster SPF]
---

# Ingress Option 1: Direct DNS Round-Robin (No Front Proxy)

Every backend hermEX pod (`Pod 0`, `Pod 1`, `Pod N`) runs the full proxy-capable stack (`gateway`, `imap`, `pop3`, `sieve`, `mta`). When a user or remote SMTP sender connects to any pod, that pod reads `users.homeserver` and `domains.homeserver` from MariaDB and proxies traffic transparently to the owning pod. Because of that design, small and medium clusters can expose backend pods **directly via DNS Round-Robin** without deploying any separate front-end load balancer.

When you need automated millisecond health eviction without waiting on client DNS caching, add **[Stateless Edge Proxy Nodes](./ingress-edge-proxy.md)** or a dedicated **[L4 TCP Load Balancer](./ingress-l4-load-balancer.md)** in front.

---

## 1. Architecture Overview

```text
                Internet / Mail Clients / Remote MTAs
     DNS returns A = [203.0.113.10, 203.0.113.11, 203.0.113.12]
     MX returns priority 10 -> mx0, mx1, mx2
                       |                        |
                       v                        v
            +---------------------+  +---------------------+
            | Pod 0 (node_id: 0)  |  | Pod 1 (node_id: 1)  |
            | Public 203.0.113.10 |  | Public 203.0.113.11 |
            | Private 10.0.0.10   |  | Private 10.0.0.11   |
            +----------+----------+  +----------+----------+
                       \                        /
                        \  Pod Bridge (10.0.0) /
                         +--------------------+
                         | Shared MariaDB VIP |
                         +--------------------+
```

---

## 2. Complete DNS Record Matrix (2 or 3 Pods)

The example below configures a 2-pod cluster hosting domain `example.com`:

- `Pod 0` (`node_id: 0`): public IP `203.0.113.10`, private IP `10.0.0.10`
- `Pod 1` (`node_id: 1`): public IP `203.0.113.11`, private IP `10.0.0.11`

Publish **all** records below at your DNS provider (keep TTL low, `60` to `300` seconds, so emergency DNS changes propagate quickly):

### Infrastructure & Shared Mail Hostnames

| Type | Name | Value | TTL | Purpose |
|---|---|---|---|---|
| `A` | `mx0` | `203.0.113.10` | `300` | Dedicated SMTP hostname for `Pod 0` (align PTR per the models below) |
| `A` | `mx1` | `203.0.113.11` | `300` | Dedicated SMTP hostname for `Pod 1` (align PTR per the models below) |
| `A` | `mail` | `203.0.113.10` | `120` | DNS round-robin target for Webmail, IMAP, POP3, Exchange, DAV |
| `A` | `mail` | `203.0.113.11` | `120` | DNS round-robin target 2 for `mail.example.com` |
| `A` | `admin` | `203.0.113.10` | `300` | Admin Panel endpoint (`Pod 0` runs `hermex-admin serve`) |
| `CNAME` | `autodiscover` | `mail.example.com` | `300` | Outlook / Exchange Autodiscover |
| `CNAME` | `autoconfig` | `mail.example.com` | `300` | Thunderbird / generic Autoconfig |
| `CNAME` | `mta-sts` | `mail.example.com` | `300` | MTA-STS HTTPS policy file host |

:::danger Set every Cloudflare mail record to DNS only (gray cloud)
If you use Cloudflare DNS, disable proxying (orange cloud off, **DNS only**) on `mx0`, `mx1`, `mail`, `admin`, `autodiscover`, `autoconfig`, and `mta-sts`. Cloudflare orange-cloud proxy blocks SMTP (`25`, `465`, `587`), IMAP (`143`, `993`), POP3 (`110`, `995`), ManageSieve (`4190`), and TLS-ALPN-01 ACME verification.
:::

### Hosted Mail Domain Records (`example.com`)

| Type | Name | Value / Target | Priority | Purpose |
|---|---|---|---|---|
| `MX` | `@` | `mx0.example.com` | `10` | Equal-weight inbound SMTP to `Pod 0` |
| `MX` | `@` | `mx1.example.com` | `10` | Equal-weight inbound SMTP to `Pod 1` (MTAs automatically fail over to the live pod) |
| `TXT` | `@` | `v=spf1 mx ip4:203.0.113.10 ip4:203.0.113.11 -all` | `n/a` | Authorizes **every** pod that runs outbound `hermex-mta` |
| `TXT` | `hermex._domainkey` | *(copy from `hermex-admin dns-records example.com`)* | `n/a` | DKIM public key (shared across all pods via MariaDB + `key_secret`) |
| `TXT` | `_dmarc` | `v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com` | `n/a` | DMARC enforcement and aggregate reporting |
| `TXT` | `_mta-sts` | `v=STSv1; id=2026120601` | `n/a` | MTA-STS version token |
| `TXT` | `_smtp._tls` | `v=TLSRPTv1; rua=mailto:postmaster@example.com,https://mail.example.com/tlsrpt` | `n/a` | TLS-RPT reporting destinations (email + HTTPS `/tlsrpt`) |
| `SRV` | `_imaps._tcp` | `0 1 993 mail.example.com` | `0` | Implicit-TLS IMAP discovery |
| `SRV` | `_pop3s._tcp` | `0 1 995 mail.example.com` | `0` | Implicit-TLS POP3 discovery |
| `SRV` | `_submission._tcp` | `0 1 587 mail.example.com` | `0` | SMTP submission discovery |
| `SRV` | `_sieve._tcp` | `0 1 4190 mail.example.com` | `0` | ManageSieve script discovery |
| `SRV` | `_jmap._tcp` | `0 1 443 mail.example.com` | `0` | JMAP service discovery |
| `SRV` | `_autodiscover._tcp` | `0 1 443 mail.example.com` | `0` | Exchange Autodiscover SRV |
| `SRV` | `_caldavs._tcp` / `_carddavs._tcp` | `0 1 443 mail.example.com` | `0` | CalDAV and CardDAV SSL service discovery |
| `TXT` | `_caldavs._tcp` / `_carddavs._tcp` | `path=/dav` | `n/a` | CalDAV and CardDAV discovery path |

### Pre-Flight Network Checks on Each New VPS

Before publishing new DNS records for `Pod 1`, verify host-level and external provider prerequisites:

- **Outbound TCP port `25`**: Many VPS providers block outbound SMTP (`25`) by default on new instances. Verify from `Pod 1` (`python3 -c 'import socket; s=socket.create_connection(("gmail-smtp-in.l.google.com", 25), 5); print(s.recv(80))'`) and request provider unblocking before routing outbound mail or placing accounts on `Pod 1`.
- **External DNS & ISP PTR readiness**: Confirm you have access to edit public DNS (`A`, `MX`, `TXT` SPF) at your DNS provider and reverse DNS (`PTR`) in each server provider's network panel.
- **WireGuard UDP port `51820`**: If using a WireGuard overlay instead of a private VLAN, verify peer UDP `51820` handshakes succeed through any upstream provider firewall.
- **IPv6 (`AAAA`) parity**: Publish `AAAA` records only when **every** pod has working public IPv6, matching IPv6 `PTR`, and IPv6 firewall rules. If any pod is IPv4-only, omit `AAAA` records on mail hostnames.

### Reverse DNS (PTR) at Your VPS / Cloud Provider

Every pod's outbound IPv4 address must pass Forward-Confirmed Reverse DNS (`FCrDNS`), where `PTR -> A -> same IP` matches the `hostname` in that pod's `/etc/hermex/config.json`:

- **Dedicated `mx0` / `mx1` PTR model (Recommended when provider supports per-IP PTR edits)**:
  - `203.0.113.10` `PTR` -> `mx0.example.com`, with `Pod 0` `/etc/hermex/config.json` `"hostname": "mx0.example.com"`
  - `203.0.113.11` `PTR` -> `mx1.example.com`, with `Pod 1` `/etc/hermex/config.json` `"hostname": "mx1.example.com"`
- **Shared `mail.example.com` PTR model (When existing/provider PTR records already point both IPs to `mail.example.com`)**:
  - `203.0.113.10` `PTR` -> `mail.example.com` and `203.0.113.11` `PTR` -> `mail.example.com`
  - Keep `"hostname": "mail.example.com"` in `/etc/hermex/config.json` on **both** pods so each pod's SMTP `EHLO` banner, `A mail.example.com` round-robin records, and `PTR` record resolve consistently without provider PTR changes.

:::warning Include every pod's public IP in SPF and verify PTR alignment
Outbound mail from any pod's `hermex-mta` worker connects using that pod's public IPv4 address. Remote receivers immediately check `PTR` (`rDNS`), `EHLO` banner hostname, and `SPF`. Missing `ip4:` entries or a mismatch between `config.json` `"hostname"` and the IP's actual `PTR` record will cause outbound mail from `Pod 1` to fail checks or land in spam.
:::

---

## 3. Complete BIND 9 Zone Example

If you self-host authoritative DNS on BIND 9 (`named`):

```zone
$ORIGIN example.com.
$TTL 300

@       IN SOA  ns1.example.com. hostmaster.example.com. (
                2026120601 ; serial
                3600       ; refresh
                900        ; retry
                1209600    ; expire
                300 )      ; minimum

@       IN NS   ns1.example.com.
@       IN NS   ns2.example.com.

; Per-pod SMTP endpoints and MX targets
mx0     300 IN A    203.0.113.10
mx1     300 IN A    203.0.113.11
@       300 IN MX   10 mx0.example.com.
@       300 IN MX   10 mx1.example.com.

; Client protocol round-robin across both pods
mail    120 IN A    203.0.113.10
mail    120 IN A    203.0.113.11

; Admin host pinned to Pod 0 (runs hermex-admin serve)
admin   300 IN A    203.0.113.10

autodiscover 300 IN CNAME mail.example.com.
autoconfig   300 IN CNAME mail.example.com.
mta-sts      300 IN CNAME mail.example.com.

@            300 IN TXT "v=spf1 mx ip4:203.0.113.10 ip4:203.0.113.11 -all"
_dmarc       300 IN TXT "v=DMARC1; p=quarantine; rua=mailto:postmaster@example.com"
_mta-sts     300 IN TXT "v=STSv1; id=2026120601"
_smtp._tls   300 IN TXT "v=TLSRPTv1; rua=mailto:postmaster@example.com,https://mail.example.com/tlsrpt"

_imaps._tcp        300 IN SRV 0 1 993 mail.example.com.
_pop3s._tcp        300 IN SRV 0 1 995 mail.example.com.
_submission._tcp   300 IN SRV 0 1 587 mail.example.com.
_sieve._tcp        300 IN SRV 0 1 4190 mail.example.com.
_jmap._tcp         300 IN SRV 0 1 443 mail.example.com.
_autodiscover._tcp 300 IN SRV 0 1 443 mail.example.com.
_caldavs._tcp      300 IN SRV 0 1 443 mail.example.com.
_carddavs._tcp     300 IN SRV 0 1 443 mail.example.com.
_caldavs._tcp      300 IN TXT "path=/dav"
_carddavs._tcp     300 IN TXT "path=/dav"
```

---

## 4. Shared ACME Certificates Across Pods

When `Pod 0` or `Pod 1` renews Let's Encrypt TLS certificates for `mail.example.com` or customer domains via TLS-ALPN-01 (`443`) or HTTP-01 (`80`), hermEX encrypts the issued certificate and private key using `key_secret` and stores it in MariaDB. Both pods poll the database every **15 seconds**, so clients hitting either `203.0.113.10` or `203.0.113.11` receive the exact same valid certificate without manual file copying.

---

## 5. Verification

Confirm DNS round-robin returns both pod IPs and that TLS, IMAP, and SMTP answer cleanly on each IP independently:

```bash
# Confirm multiple A and MX records resolve
dig +short A mail.example.com
dig +short MX example.com

# Test HTTPS gateway TLS certificate on each pod directly
for ip in 203.0.113.10 203.0.113.11; do
  echo "=== Pod $ip ==="
  curl -sk --resolve mail.example.com:443:"$ip" https://mail.example.com/api/v1/branding
  openssl s_client -connect "$ip":993 -servername mail.example.com </dev/null 2>/dev/null | openssl x509 -noout -subject -dates
done

# Run hermEX built-in DNS diagnostics (also checks multiple A/MX/SPF records)
sudo hermex-admin -config /etc/hermex/config.json check-dns example.com
```

### When to Upgrade From DNS Round-Robin to a Load Balancer

DNS Round-Robin works smoothly for SMTP (remote MTAs automatically try the other `MX` record) and for modern webmail browsers implementing Happy Eyeballs (`RFC 8305`). However, if one pod stops abruptly for maintenance or hardware failure, legacy desktop IMAP/POP3/ActiveSync clients that cache one IP from `A mail.example.com` can stall until their DNS TTL expires. When zero-stall pod failover is required, deploy **[Ingress Option 3: L4 TCP Load Balancer](./ingress-l4-load-balancer.md)**.
