---
id: ldap-and-ad-sync
title: OpenLDAP & Active Directory Sync
sidebar_label: LDAP & AD Sync
sidebar_position: 8
description: Configure OpenLDAP and Microsoft Active Directory user, profile, alias, group, and contact sync plus LDAPS and StartTLS authentication in hermEX.
keywords: [hermEX LDAP, OpenLDAP sync, Active Directory sync, LDAPS, StartTLS, proxyAddresses, inetOrgPerson, GAL sync]
---

# OpenLDAP & Active Directory Sync

hermEX provides native **Directory Sync** for both **OpenLDAP** (`inetorgperson` preset) and **Microsoft Active Directory** (`ad` preset). Accounts imported from a directory authenticate live against your directory server across every mail and Exchange protocol without duplicating passwords in MariaDB.

## Overview & Architecture

Directory integration uses a two-layer model stored in MariaDB (`ldap_connections` and `ldap_bindings`):

1. **Connections**: Define where a directory server lives and how hermEX reaches it (`URI`, `StartTLS`, service account `BindDN` and AES-GCM encrypted `BindPassword` wrapped with `key_secret`, default `BaseDN`, and `UsernameAttr`). Multiple domains can share one directory connection.
2. **Domain Bindings**: Attach one local hermEX domain to one connection (`1:1` per domain). Each binding can start from a preset (`ad` or `inetorgperson`), override the search `BaseDN`, enable up to 20 profile attributes, optionally delegate account aliases (`AliasAttr`), sync directory groups into distribution lists, and sync mail contacts into the Global Address List (GAL).

### Authentication Model (Bind-to-Verify)

When an account is synced from OpenLDAP or Active Directory, hermEX stores the directory's immutable binary identifier (`objectGUID` in Active Directory, `entryUUID` in OpenLDAP) in `users.externid` and leaves the local password hash empty:

- **Live directory verification**: Any login carrying a non-empty `externid` triggers a **bind-to-verify** flow: hermEX binds with the service account, searches for a single entry matching `(<UsernameAttr>=<login>)` under the domain's effective `BaseDN`, and performs a simple LDAP bind as that user DN with the submitted password.
- **Fail-closed across all 11 daemons**: `mta`, `imap`, `pop3`, `sieve`, `webmail`, `activesync`, `ews`, `mapihttp`, `dav`, `jmap`, and `admin` all wire `ldapauth.New()`. There is no silent fallback to a local password hash.
- **Coexistence**: Local accounts (without `externid`) and directory-mastered accounts (with `externid`) can coexist inside the same domain.
- **Mandatory encrypted transport**: hermEX strictly rejects plaintext LDAP sessions (`ErrInsecureLDAP`). Every connection must use `ldaps://` (typically port `636`) or `ldap://` (typically port `389`) with **StartTLS** enabled.
- **Password self-service**: Directory-mastered users cannot change their password in Webmail. Password changes and complexity enforcement remain inside OpenLDAP or Active Directory.

## Prerequisites & TLS Certificate Trust

Before creating a connection in hermEX, ensure the following are ready:

1. **Domain created in hermEX**: The target email domain (for example `example.com`) must already exist in hermEX (`Admin Panel -> Domains` or `hermex-admin create-domain`).
2. **Read-only service account**: Create an unprivileged service account in OpenLDAP or a standard Domain User in Active Directory with read access to user, group, and contact entries under your search bases.
3. **Trusted TLS certificate**: Go validates the directory server certificate against the Linux host CA bundle. If your OpenLDAP server or Active Directory Domain Controller uses an internal CA (such as AD CS), install the root CA certificate on every hermEX host (and all backend pods in a multi-node cluster).

### Trust an Internal CA / AD CS Root Certificate

Copy your CA certificate in PEM format to the host trust store and update the system bundle, then restart the hermEX daemons so they load the updated roots:

**RHEL 9 / AlmaLinux 9 / Rocky Linux 9**:

```bash
cp internal-root-ca.crt /etc/pki/ca-trust/source/anchors/
update-ca-trust extract
systemctl restart 'hermex-*.service'
```

**Debian 12 / Ubuntu 22.04 / 24.04** (extension must be `.crt`):

```bash
cp internal-root-ca.crt /usr/local/share/ca-certificates/internal-root-ca.crt
update-ca-certificates
systemctl restart 'hermex-*.service'
```

:::note Docker deployments
If you run hermEX via Docker containers instead of bare-metal packages, mount the CA bundle or custom `/etc/ssl/certs/ca-certificates.crt` into the containers or use a certificate signed by a publicly trusted CA (such as Let's Encrypt) on the LDAP/AD endpoint.
:::

### Preflight Connectivity Check

Verify network reachability, TLS validation, and service-account bind permissions from the hermEX host before configuring the panel:

```bash
ldapsearch -H ldaps://dc.example.com:636 \
  -D "cn=hermex-svc,cn=Users,dc=example,dc=com" -W \
  -b "dc=example,dc=com" "(mail=*)" mail
```

If using StartTLS over port `389`, pass `-H ldap://dc.example.com:389 -ZZ`.

## Scenario 1: OpenLDAP (`inetorgperson` Preset)

The `inetorgperson` preset targets standard RFC 2798 `inetOrgPerson` OpenLDAP directories.

### OpenLDAP Schema & Requirements

- **User entries**: Must carry `inetOrgPerson` (or an objectClass providing `mail` and your selected profile fields) and OpenLDAP's operational `entryUUID` attribute (generated automatically by `slapd`).
- **Login attribute**: Defaults to `mail` (must contain the full email address in the bound domain, such as `alice@example.com`).
- **Portraits**: Active Directory uses `thumbnailPhoto` by default; for OpenLDAP, override the `photo` field attribute to `jpegPhoto` in the binding mapping.
- **Distribution lists (optional)**: Uses `groupOfNames` with full member DNs in `member` and the list address in `mail`. OpenLDAP `posixGroup` entries using `memberUid` instead of `member` DNs do not resolve members automatically unless mapped via a `member` overlay.

### Example OpenLDAP LDIF Structure

```text
# Read-only service account
dn: cn=hermex-svc,ou=services,dc=example,dc=com
objectClass: simpleSecurityObject
objectClass: organizationalRole
cn: hermex-svc
description: Read-only service account for hermEX
userPassword: {SSHA}...

# Mail user entry
dn: uid=alice,ou=people,dc=example,dc=com
objectClass: inetOrgPerson
uid: alice
cn: Alice Kaya
givenName: Alice
sn: Kaya
displayName: Alice Kaya
mail: alice@example.com
title: Engineering Lead
departmentNumber: Engineering
o: Example Corp
roomNumber: B-204
telephoneNumber: +90 212 555 0101
mobile: +90 532 555 0101

# Mail-enabled distribution group
dn: cn=engineering,ou=groups,dc=example,dc=com
objectClass: groupOfNames
cn: engineering
mail: engineering@example.com
member: uid=alice,ou=people,dc=example,dc=com
```

### OpenLDAP Preset Default Mapping

When you bind a domain with `--preset=inetorgperson`, hermEX enables 9 profile fields with OpenLDAP-specific attribute names:

| Profile Field   | Default LDAP Attribute   | MAPI Target                                 |
|-----------------|--------------------------|---------------------------------------------|
| `displayName`   | `displayName`            | `0x3001001F` (`PidTagDisplayName`)          |
| `givenName`     | `givenName`              | `0x3A06001F` (`PidTagGivenName`)            |
| `surname`       | `sn`                     | `0x3A11001F` (`PidTagSurname`)              |
| `title`         | `title`                  | `0x3A17001F` (`PidTagTitle`)                |
| `department`    | `departmentNumber`       | `0x3A18001F` (`PidTagDepartmentName`)       |
| `company`       | `o`                      | `0x3A16001F` (`PidTagCompanyName`)          |
| `office`        | `roomNumber`             | `0x3A19001F` (`PidTagOfficeLocation`)       |
| `businessPhone` | `telephoneNumber`        | `0x3A08001F` (`PidTagBusinessTelephoneNumber`) |
| `mobile`        | `mobile`                 | `0x3A1C001F` (`PidTagMobileTelephoneNumber`) |

Group sync, contact sync, `photo`, and `aliasAttr` remain disabled by default so operators opt in explicitly. Both the `ad` and `inetorgperson` presets enable **Hide missing or disabled directory users from GAL** (`HideMissingUsers`) by default.

### Configure OpenLDAP in the Admin Panel

1. Sign in to the Admin Panel (`/admin/ui/`) as a system administrator and open **Directory Sync** (`/admin/ui/ldap`).
2. Under **Add a connection**, fill in:
   - **Name**: `openldap-prod`
   - **Directory URI**: `ldaps://ldap.example.com:636` (or `ldap://ldap.example.com:389` with **Upgrade with StartTLS** checked)
   - **Service account DN**: `cn=hermex-svc,ou=services,dc=example,dc=com`
   - **Service account password**: service account password
   - **Search base**: `ou=people,dc=example,dc=com`
   - **Username attribute**: `mail`
3. Click **Add connection**.
4. On the new connection page, under **Bound domains**, choose `example.com` and preset **inetOrgPerson (OpenLDAP)**, then click **Bind domain**.
5. On the domain binding page (`/admin/ui/ldap/bindings/<id>`):
   - Optionally enable **Photo** and set its attribute override to `jpegPhoto`.
   - If you store aliases on OpenLDAP users (for example `mailAlternateAddress`), enter that attribute in **Alias attribute**.
   - To sync distribution lists, enable **Sync groups into distribution lists**, set **Group search base** (`ou=groups,dc=example,dc=com`), and set **Group filter** to `(&(objectClass=groupOfNames)(mail=*))`.
6. Click **Save configuration**, then click **Sync this domain now**.

### Configure OpenLDAP via CLI

```bash
# 1. Create the connection (StartTLS off because URI uses ldaps://)
hermex-admin -config /etc/hermex/config.json create-ldap-connection \
  --name=openldap-prod \
  --uri=ldaps://ldap.example.com:636 \
  --bind-dn="cn=hermex-svc,ou=services,dc=example,dc=com" \
  --bind-pass="SERVICE_PASSWORD" \
  --base-dn="ou=people,dc=example,dc=com" \
  --user-attr=mail

# 2. List connections to confirm the connection ID (assume ID 1)
hermex-admin -config /etc/hermex/config.json list-ldap-connections

# 3. Bind the domain with the inetorgperson preset
hermex-admin -config /etc/hermex/config.json bind-ldap-domain 1 example.com \
  --preset=inetorgperson

# 4. List bindings to confirm the binding ID (assume ID 1), then enable OpenLDAP group sync
hermex-admin -config /etc/hermex/config.json list-ldap-bindings 1
hermex-admin -config /etc/hermex/config.json update-ldap-binding 1 \
  --sync-groups=on \
  --group-base-dn="ou=groups,dc=example,dc=com" \
  --group-filter="(&(objectClass=groupOfNames)(mail=*))"

# 5. Run the initial downsync immediately
hermex-admin -config /etc/hermex/config.json ldap-sync 1
```

## Scenario 2: Microsoft Active Directory (`ad` Preset)

The `ad` preset configures hermEX for Microsoft Active Directory Domain Services (AD DS).

### Active Directory Requirements & Service Account

- **Transport**: Use `ldaps://dc.corp.example.com:636` (requires an LDAPS certificate on your Domain Controllers) or `ldap://dc.corp.example.com:389` with **StartTLS** enabled.
- **Service account**: A standard low-privilege AD user (for example `cn=hermex-svc,ou=Service Accounts,dc=corp,dc=example,dc=com` or UPN `hermex-svc@corp.example.com`). Domain Admin rights are not needed.
- **Identity & attributes**: AD populates binary `objectGUID` on every user and contact automatically. User entries must have `mail` (or the custom attribute configured in `UsernameAttr`) set to the user's primary SMTP address in the bound domain.

:::tip UPN vs `mail` attribute
By default, hermEX queries `mail`. If your AD users sign in with `userPrincipalName` matching their email address and `mail` is empty, set **Username attribute** on the connection to `userPrincipalName`.
:::

### What the `ad` Preset Enables Automatically

When you bind a domain with `--preset=ad`, hermEX enables 9 standard AD profile attributes (`displayName`, `givenName`, `sn`, `title`, `department`, `company`, `physicalDeliveryOfficeName`, `telephoneNumber`, `mobile`), sets **Alias attribute** to `proxyAddresses`, and enables **Hide missing or disabled directory users from GAL** (`HideMissingUsers`).

#### How `proxyAddresses` Alias Sync Works

Active Directory stores all addresses for a mailbox in the multi-valued `proxyAddresses` attribute (`SMTP:primary@example.com`, `smtp:alias@example.com`, plus non-mail schemes such as `x500:...` and `sip:...`):

- hermEX keeps only values with an `SMTP:` or `smtp:` prefix (or bare addresses without a scheme) and strips the prefix.
- Non-SMTP schemes (`x500:`, `sip:`, etc.) are ignored automatically.
- The user's primary login address is excluded so it is not duplicated as an alias.
- **Directory ownership**: While `AliasAttr` is configured, Active Directory owns the user's complete alias set. Every sync replaces the user's aliases in hermEX, removing manually added aliases from Admin Panel. Addresses belonging to unrelated domains or already bound elsewhere are skipped and logged in the sync summary. Leave `AliasAttr` empty if you want to manage aliases manually inside hermEX.

### Profile Photos, Groups & Contacts in Active Directory

- **Profile photo**: Enable the `photo` profile field on the binding; its default attribute is `thumbnailPhoto`, written directly into each user's mailbox store (`SetUserPhoto`) and displayed in Webmail and Outlook GAL.
- **Group sync**: Enable `Sync groups into distribution lists`. The default filter is `(&(objectClass=group)(mail=*))`. hermEX resolves `managedBy` (list owner) and `member` DNs to synced user addresses, creates LDAP-mastered distribution lists under the bound domain, and prunes lists removed from AD on the next sync. If a group includes an AD user whose primary address belongs to a *different* domain present under the same search results, hermEX still records their DN during the user pass so cross-domain group membership resolves cleanly.
- **Contact sync**: Enable `Sync mail contacts into the address book`. The default filter is `(&(objectClass=contact)(mail=*))`. hermEX reads `mail`, `displayName` (falling back to `cn`), and `objectGUID`, and populates external mail contacts in the GAL under the bound domain.

### Multi-Domain Scoping on One AD Forest

A single AD connection (`ldap_connections`) can serve multiple email domains. Leave the connection's `BaseDN` broad (or at the forest/domain root) and override `BaseDN` per domain binding (for example `ou=EU,dc=corp,dc=example,dc=com` for `example.eu` and `ou=US,dc=corp,dc=example,dc=com` for `example.com`). Each binding only creates users and lists for its own bound domain and never prunes another domain's objects.

### Configure Active Directory via Admin Panel or CLI

```bash
# 1. Create the AD connection using LDAPS (or use --uri=ldap://... --starttls=on)
hermex-admin -config /etc/hermex/config.json create-ldap-connection \
  --name=corp-ad \
  --uri=ldaps://dc01.corp.example.com:636 \
  --bind-dn="cn=hermex-svc,ou=Service Accounts,dc=corp,dc=example,dc=com" \
  --bind-pass="SERVICE_PASSWORD" \
  --base-dn="ou=Mail Users,dc=corp,dc=example,dc=com" \
  --user-attr=mail

# 2. Bind example.com using the Active Directory preset
hermex-admin -config /etc/hermex/config.json bind-ldap-domain 1 example.com \
  --preset=ad

# 3. Enable AD group and contact sync on binding ID 1
hermex-admin -config /etc/hermex/config.json update-ldap-binding 1 \
  --sync-groups=on \
  --group-base-dn="ou=Distribution Groups,dc=corp,dc=example,dc=com" \
  --sync-contacts=on \
  --contact-base-dn="ou=External Contacts,dc=corp,dc=example,dc=com"

# 4. Run the sync
hermex-admin -config /etc/hermex/config.json ldap-sync 1
```

To enable `photo` (`thumbnailPhoto`) or any additional profile fields among the 20 supported attributes, toggle them in **Admin Panel -> Directory Sync -> Bound domain**, or send the mapping via REST API or MCP `update_ldap_binding`.

## Reference: REST API, MCP Tools & Profile Fields

### REST API Endpoints

All endpoints require an admin token or Admin Panel session.

| Method & Path                       | RBAC Scope   | Purpose                                                 |
|-------------------------------------|--------------|---------------------------------------------------------|
| `GET /admin/ldap/connections`       | System Read  | List connections (secrets omitted)                      |
| `POST /admin/ldap/connections`      | System Write | Create connection (validates LDAPS/StartTLS)            |
| `GET /admin/ldap/connections/{id}`  | System Read  | Inspect one connection and its bound domains            |
| `PUT /admin/ldap/connections/{id}`  | System Write | Update connection (empty `BindPassword` keeps stored)   |
| `DELETE /admin/ldap/connections/{id}` | System Write | Delete connection and cascade-unbind its domains      |
| `GET /admin/ldap/bindings`          | Domain Read  | List readable domain bindings                           |
| `POST /admin/ldap/bindings`         | System Write | Bind a domain to a connection (`Preset` optional)       |
| `GET /admin/ldap/bindings/{id}`     | Domain Read  | Read binding mapping                                    |
| `PUT /admin/ldap/bindings/{id}`     | Domain Write | Update binding mapping (bases/filters stay system-only) |
| `POST /admin/ldap/bindings/{id}/reset` | Domain Write | Reset field mapping to preset defaults               |
| `DELETE /admin/ldap/bindings/{id}`  | System Write | Unbind domain                                           |
| `POST /admin/ldap/bindings/{id}/sync` | Domain Write | Queue asynchronous `ldapsync` task (`202 Accepted`)   |

### MCP Tools

If you manage hermEX with an AI client connected to the admin MCP endpoint, the same 10 tools are available:

| Tool Name                | Parameters                                                                           |
|--------------------------|--------------------------------------------------------------------------------------|
| `list_ldap_connections`  | none                                                                                 |
| `create_ldap_connection` | `name`, `uri`, `starttls`, `bind_dn`, `bind_password`, `base_dn`, `username_attr`    |
| `update_ldap_connection` | `id`, `name`, `uri`, `starttls`, `bind_dn`, `bind_password`, `base_dn`, `username_attr` |
| `delete_ldap_connection` | `id`                                                                                 |
| `list_ldap_bindings`     | none                                                                                 |
| `bind_ldap_domain`       | `connection_id`, `domain_id`, `preset` (`ad` or `inetorgperson`), `sync_interval_minutes` (`0` or `5`–`10080`), `mapping` |
| `update_ldap_binding`    | `id`, `connection_id`, `sync_interval_minutes`, `mapping` (`baseDN`, `fields`, `aliasAttr`, `syncGroups`, `groupBaseDN`, `groupFilter`, `syncContacts`, `contactBaseDN`, `contactFilter`, `hideMissingUsers`) |
| `reset_ldap_binding`     | `id`                                                                                 |
| `delete_ldap_binding`    | `id`                                                                                 |
| `ldap_sync`              | `id` (binding ID; queues background task)                                            |

### All 20 Syncable Profile Fields

| Field Key       | Default LDAP Attribute       | Local Storage / MAPI Proptag                 |
|-----------------|------------------------------|----------------------------------------------|
| `displayName`   | `displayName`                | `0x3001001F` (`PidTagDisplayName`)           |
| `givenName`     | `givenName`                  | `0x3A06001F` (`PidTagGivenName`)             |
| `surname`       | `sn`                         | `0x3A11001F` (`PidTagSurname`)               |
| `title`         | `title`                      | `0x3A17001F` (`PidTagTitle`)                 |
| `department`    | `department`                 | `0x3A18001F` (`PidTagDepartmentName`)        |
| `company`       | `company`                    | `0x3A16001F` (`PidTagCompanyName`)           |
| `office`        | `physicalDeliveryOfficeName` | `0x3A19001F` (`PidTagOfficeLocation`)        |
| `businessPhone` | `telephoneNumber`            | `0x3A08001F` (`PidTagBusinessTelephoneNumber`) |
| `mobile`        | `mobile`                     | `0x3A1C001F` (`PidTagMobileTelephoneNumber`) |
| `streetAddress` | `streetAddress`              | `0x3A29001F` (`PidTagStreetAddress`)         |
| `locality`      | `l`                          | `0x3A27001F` (`PidTagLocality`)              |
| `state`         | `st`                         | `0x3A28001F` (`PidTagStateOrProvince`)       |
| `postalCode`    | `postalCode`                 | `0x3A2A001F` (`PidTagPostalCode`)            |
| `country`       | `co`                         | `0x3A26001F` (`PidTagCountry`)               |
| `fax`           | `facsimileTelephoneNumber`   | `0x3A24001F` (`PidTagPrimaryFaxNumber`)      |
| `homePhone`     | `homePhone`                  | `0x3A09001F` (`PidTagHomeTelephoneNumber`)   |
| `pager`         | `pager`                      | `0x3A21001F` (`PidTagPagerTelephoneNumber`)  |
| `initials`      | `initials`                   | `0x3A0A001F` (`PidTagInitials`)              |
| `description`   | `description`                | `0x3004001F` (`PidTagComment`)               |
| `photo`         | `thumbnailPhoto`             | Mailbox store (`SetUserPhoto`)               |

## Built-In Periodic Auto-Sync

hermEX includes a built-in periodic sync scheduler inside the `hermex-admin` background worker (`RunTaskWorker`), eliminating the need for external cron jobs.

- **Per-binding schedule (`sync_interval_minutes`)**: Set `0` for manual-only sync, or `5` to `10080` minutes (up to 7 days) for automatic background synchronization.
- **Cluster-safe queuing**: The scheduler queries MariaDB (`ScheduleDueLDAPSyncs`) with `FOR UPDATE` row locking and skips bindings that already have a `pending` or `running` `ldapsync` task, so only one sync task is queued even across multi-node clusters.
- **Last synced tracking**: Each binding records its `last_synced_at` timestamp both in the **Schedule and user visibility** card on `/admin/ui/ldap/bindings/<id>` and via CLI (`list-ldap-bindings`).

Configure scheduled sync and visibility in CLI:

```bash
hermex-admin -config /etc/hermex/config.json update-ldap-binding 1 \
  --sync-interval=15 \
  --hide-missing=on
```

You can also adjust both settings on the binding page in the Admin Panel (`/admin/ui/ldap/bindings/<id>`), via REST (`SyncIntervalMinutes` and `Mapping.hideMissingUsers`), or via MCP (`bind_ldap_domain` / `update_ldap_binding`). For offline maintenance windows, external schedulers such as `systemd` timers can still invoke `hermex-admin -config /etc/hermex/config.json ldap-sync <conn-id>` manually at fixed times.

## RBAC, Lifecycle & Operational Constraints

### Role-Based Access Separation

- **System administrators** manage connections (`create`, `update`, `delete`), create and remove domain bindings, and control privileged routing/scope fields (`ConnectionID`, `BaseDN`, `GroupBaseDN`, `GroupFilter`, `ContactBaseDN`, `ContactFilter`).
- **Domain and organization administrators** can inspect bindings belonging to domains they administer, customize profile attribute mappings, toggle `AliasAttr`, `SyncGroups`, `SyncContacts`, and `HideMissingUsers`, configure `SyncIntervalMinutes`, reset to preset defaults, and queue a domain sync. Protected search bases and filters stay locked to their stored values for non-system admins.

### Lifecycle, GAL Hiding & Pruning Rules

- **Deleted or disabled users (non-destructive)**: Removing an account from OpenLDAP or Active Directory, or setting AD `userAccountControl` disabled (`ADS_UF_ACCOUNTDISABLE`, bit `0x0002`), **never** deletes the user's mailbox or mail data in hermEX, preventing accidental data loss. Authentication fails immediately at bind-to-verify on the next login attempt. When **Hide missing or disabled directory users from GAL** (`HideMissingUsers`) is enabled on the binding:
  - Disabled AD accounts are not newly provisioned and are excluded from active sync results.
  - Existing LDAP-mastered accounts (`externid` set) missing or disabled in the directory are hidden automatically from Global Address List (GAL) and Ambiguous Name Resolution (ANR) lookups (`HideFromGAL | HideFromResolve`, tracked via `users.ldap_hidden = 1`).
  - If an account returns or is re-enabled in OpenLDAP/AD, the next sync restores its GAL visibility without clearing any manual hide bits set by an administrator (`users.ldap_hidden = 0`). Local accounts (`externid IS NULL`) are never modified.
- **Unbound domains or deleted connections**: Unbinding a domain or deleting a connection keeps existing `externid` markers intact and blocks all directory-mastered logins for that domain (fail-closed) until the domain is bound again.
- **Mastered distribution lists and contacts**: Synced groups (`LDAPMastered`) and external GAL contacts carry the directory's identifier. Manual owner/member edits on synced lists and manual edits/deletes on synced contacts are blocked in the Admin Panel, REST API, Webmail, and CLI. Groups and external contacts removed from OpenLDAP/AD are pruned automatically on the next sync (no user mailboxes are ever affected), while manually created local lists and contacts without a directory ID are never touched.
- **Multi-node clusters**: New synced users are provisioned automatically on the `homeserver` assigned to their domain (`provisionForNode`). Make sure at least one `hermex-admin` node can reach both MariaDB and the target directory server.

### Paged Search & Technical Constraints

1. **Paged LDAP search (RFC 2696)**: `ldapauth.Sync`, `SyncGroups`, and `SyncContacts` all execute `SearchWithPaging` with a page size of `500`, so Active Directory domains exceeding AD's `1000`-object default `MaxPageSize` and large OpenLDAP directories sync completely without manual OU splitting.
2. **Simple bind only**: Authentication uses encrypted LDAP simple bind (`LDAPS` or `StartTLS`). Kerberos/GSSAPI pass-through SSO and bidirectional password/attribute write-back to AD/OpenLDAP are not performed.
3. **Direct group membership**: Group sync resolves direct `member` DNs found in the sync's user pass (`dnToEmail`). Nested AD groups are not expanded recursively, and OpenLDAP groups must expose full member DNs (such as `groupOfNames` with `member`).

## Verification & Troubleshooting

### Verify Sync Results & Logins

1. In the Admin Panel, open **Task queue** (`/admin/ui/tasks`) and inspect the completed `ldapsync` row (both manual triggers and `scheduler` runs appear here). A successful run logs a summary like:
   ```text
   example.com: Synced 42 directory entries: 40 created, 2 updated, 0 outside example.com. Hidden from GAL: 1, restored: 0. Groups: 5 created, 0 updated, 0 pruned, 0 outside example.com (of 5).
   ```
2. Verify accounts, intervals, and lists via CLI:
   ```bash
   hermex-admin -config /etc/hermex/config.json list-ldap-bindings
   hermex-admin -config /etc/hermex/config.json list-users
   hermex-admin -config /etc/hermex/config.json show-user alice@example.com
   hermex-admin -config /etc/hermex/config.json list-mlists
   hermex-admin -config /etc/hermex/config.json list-contacts
   ```
3. Confirm that a synced user can sign in to **Webmail** and **IMAP/SMTP** using their OpenLDAP or Active Directory password, verify that changing password in Webmail is blocked for directory-mastered users, and confirm removed/disabled AD users are omitted from GAL searches while retaining their stored mailbox data.

### Common Errors & Fixes

| Symptom / Error                                | Cause                                                                      | Resolution                                                                                     |
|------------------------------------------------|----------------------------------------------------------------------------|------------------------------------------------------------------------------------------------|
| `the directory URI must be ldaps:// or StartTLS must be enabled` | Plaintext `ldap://` without StartTLS rejected by `ErrInsecureLDAP` | Switch URI to `ldaps://host:636` or enable `StartTLS` on `ldap://host:389`.                    |
| `x509: certificate signed by unknown authority` | Internal CA or self-signed cert on AD/OpenLDAP not trusted by host         | Install the CA root certificate into the Linux CA trust store and restart `hermex-*.service`. |
| `Invalid Credentials` on sync or login         | Wrong `BindDN`/`BindPassword`, or wrong login attribute (`mail` vs UPN)    | Verify credentials with `ldapsearch`; check `UsernameAttr` and `BaseDN`.                       |
| `sync interval must be 0 (manual) or between 5 and 10080 minutes` | Out-of-range auto-sync interval passed via UI, REST, CLI, or MCP | Use `0` to disable periodic scheduling or an integer from `5` to `10080`.                      |
| Accounts created count is lower than expected  | Entries disabled in AD (`userAccountControl`), missing `mail`, missing `objectGUID`/`entryUUID`, or different domain | Check `ldapsearch` output for those attributes and verify the domain matches the bound domain. |
| `alias ... skipped: not a local address, or already in use` | Alias domain is not in the user's organization or already claimed | Add the secondary domain to the same organization in hermEX or resolve the duplicate owner.    |
