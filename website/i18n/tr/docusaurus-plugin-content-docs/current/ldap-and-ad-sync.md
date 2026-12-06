---
id: ldap-and-ad-sync
title: OpenLDAP ve Active Directory Eşitleme
sidebar_label: LDAP ve AD Eşitleme
sidebar_position: 8
description: hermEX üzerinde OpenLDAP ve Active Directory kullanıcı, profil, alias, grup ve kişi eşitlemesi ile LDAPS/StartTLS kimlik doğrulamayı yapılandırın.
keywords: [hermEX LDAP, OpenLDAP eşitleme, Active Directory eşitleme, LDAPS, StartTLS, proxyAddresses, inetOrgPerson, GAL]
---

# OpenLDAP ve Active Directory Eşitleme

hermEX, hem **OpenLDAP** (`inetorgperson` preset'i) hem de **Microsoft Active Directory** (`ad` preset'i) için yerleşik **Dizin eşitleme (Directory Sync)** desteği sunar. Dizinden içe aktarılan hesaplar MariaDB içinde parola kopyası tutmadan, bütün e-posta ve Exchange protokollerinde doğrudan dizin sunucunuz üzerinden kimlik doğrular.

## Genel Bakış ve Mimari

Dizin entegrasyonu MariaDB üzerinde iki katmanlı bir yapıyla (`ldap_connections` ve `ldap_bindings`) çalışır:

1. **Bağlantılar (Connections)**: Dizin sunucusunun adresini ve hermEX'in ona nasıl bağlanacağını tanımlar (`URI`, `StartTLS`, servis hesabı `BindDN` değeri, `key_secret` ile AES-GCM şifreli `BindPassword`, varsayılan `BaseDN` ve `UsernameAttr`). Birden fazla alan adı aynı bağlantıyı paylaşabilir.
2. **Alan Adı Bağlantıları (Bindings)**: Yerel bir hermEX alan adını bir bağlantıya bire bir (`1:1`) bağlar. Her binding bir preset (`ad` veya `inetorgperson`) ile başlayabilir, alan adına özel `BaseDN` override değeri alabilir, 20 adet profil alanını seçebilir, isteğe bağlı alias yönetimini (`AliasAttr`), grup eşitlemeyi ve kişi eşitlemeyi etkinleştirebilir.

### Kimlik Doğrulama Modeli (Bind-to-Verify)

OpenLDAP veya Active Directory'den eşitlenen bir hesap için hermEX, dizinin değişmez ikili kimliğini (Active Directory için `objectGUID`, OpenLDAP için `entryUUID`) `users.externid` sütununa yazar ve yerel parola hash alanını boş bırakır:

- **Canlı dizin doğrulaması**: Boş olmayan bir `externid` taşıyan her oturum açma isteğinde **bind-to-verify** akışı çalışır. hermEX önce servis hesabıyla bind olur, alan adının geçerli `BaseDN` ağacı altında `(<UsernameAttr>=<login>)` filtresiyle tekil DN kaydını arar ve ardından kullanıcının girdiği parolayla o DN üzerinden simple bind yapar.
- **11 daemon genelinde fail-closed çalışma**: `mta`, `imap`, `pop3`, `sieve`, `webmail`, `activesync`, `ews`, `mapihttp`, `dav`, `jmap` ve `admin` servislerinin tamamı `ldapauth.New()` doğrulayıcısını kullanır. Yerel parola hash'ine sessiz geri düşüş yoktur.
- **Birlikte çalışma**: Aynı alan adı içinde yerel hesaplar (`externid` boş) ile LDAP/AD hesapları (`externid` dolu) birlikte bulunabilir.
- **Zorunlu şifreli aktarım**: hermEX şifresiz LDAP oturumlarını (`ErrInsecureLDAP`) kesinlikle reddeder. Her bağlantı `ldaps://` (genellikle port `636`) veya **StartTLS** etkin `ldap://` (genellikle port `389`) kullanmalıdır.
- **Parola self-service kuralı**: Dizin kontrollü kullanıcılar Webmail içinden parola değiştiremez. Parola değişiklikleri ve karmaşıklık politikaları OpenLDAP veya Active Directory tarafında yönetilir.

## Ön Koşullar ve TLS Sertifika Güveni

hermEX tarafında bağlantı oluşturmadan önce aşağıdaki adımları tamamlayın:

1. **Alan adını hermEX üzerinde oluşturun**: Eşitlenecek e-posta alan adı (örneğin `example.com`) hermEX içinde zaten kayıtlı olmalıdır (`Admin Panel -> Alan adları` veya `hermex-admin create-domain`).
2. **Salt okunur servis hesabı açın**: OpenLDAP üzerinde veya Active Directory içinde arama tabanlarınızdaki kullanıcı, grup ve kişi kayıtlarını okuyabilen yetkisiz bir servis hesabı oluşturun.
3. **TLS sertifikasını güvenilir yapın**: Go, dizin sunucusunun sertifikasını Linux sistem CA deposundan doğrular. OpenLDAP veya Active Directory Domain Controller sunucunuz kurum içi bir CA (örneğin AD CS) sertifikası kullanıyorsa kök CA sertifikasını her hermEX sunucusuna (ve çok pod'lu kümede her arka plan pod'una) yükleyin.

### Kurum İçi CA / AD CS Kök Sertifikasını Güvenilir Yapma

CA sertifikanızı PEM biçiminde sistem güven deposuna kopyalayın, sertifika paketini güncelleyin ve Go daemon'larının güncel kökleri yüklemesi için hermEX servislerini yeniden başlatın:

**RHEL 9 / AlmaLinux 9 / Rocky Linux 9**:

```bash
cp internal-root-ca.crt /etc/pki/ca-trust/source/anchors/
update-ca-trust extract
systemctl restart 'hermex-*.service'
```

**Debian 12 / Ubuntu 22.04 / 24.04** (dosya uzantısı `.crt` olmalıdır):

```bash
cp internal-root-ca.crt /usr/local/share/ca-certificates/internal-root-ca.crt
update-ca-certificates
systemctl restart 'hermex-*.service'
```

:::note Docker kurulumları
hermEX'i bare-metal yerine Docker container'ları üzerinde çalıştırıyorsanız güncellenmiş `/etc/ssl/certs/ca-certificates.crt` paketini container içine mount edin veya LDAP/AD endpoint'inde genel geçer bir CA (örneğin Let's Encrypt) sertifikası kullanın.
:::

### Ön Bağlantı Testi

Panel yapılandırmasına geçmeden önce hermEX sunucusundan ağ erişimini, TLS doğrulamasını ve servis hesabı bind yetkisini test edin:

```bash
ldapsearch -H ldaps://dc.example.com:636 \
  -D "cn=hermex-svc,cn=Users,dc=example,dc=com" -W \
  -b "dc=example,dc=com" "(mail=*)" mail
```

Port `389` üzerinden StartTLS kullanıyorsanız `-H ldap://dc.example.com:389 -ZZ` parametrelerini kullanın.

## Senaryo 1: OpenLDAP (`inetorgperson` Preset'i)

`inetorgperson` preset'i standart RFC 2798 `inetOrgPerson` OpenLDAP dizinleri için hazırlanmıştır.

### OpenLDAP Schema ve Gereksinimler

- **Kullanıcı kayıtları**: `inetOrgPerson` (veya `mail` ile seçtiğiniz profil alanlarını içeren bir objectClass) ve OpenLDAP tarafından otomatik üretilen işlemsel `entryUUID` özniteliği bulunmalıdır.
- **Oturum açma özniteliği**: Varsayılan değer `mail` olup bağlı alan adındaki tam e-posta adresini (örneğin `alice@example.com`) taşımalıdır.
- **Profil fotoğrafları**: Varsayılan attribute Active Directory için `thumbnailPhoto` değeridir; OpenLDAP için binding ayarında `photo` alanının attribute override kutusuna `jpegPhoto` yazın.
- **Dağıtım listeleri (isteğe bağlı)**: `mail` adresi ve tam üye DN'lerini içeren `member` özniteliğine sahip `groupOfNames` nesnelerini kullanır. `member` DN yerine `memberUid` kullanan `posixGroup` kayıtları, bir `member` overlay kullanılmıyorsa grup üyelerini otomatik çözmez.

### Örnek OpenLDAP LDIF Yapısı

```text
# Salt okunur servis hesabi
dn: cn=hermex-svc,ou=services,dc=example,dc=com
objectClass: simpleSecurityObject
objectClass: organizationalRole
cn: hermex-svc
description: Read-only service account for hermEX
userPassword: {SSHA}...

# Posta kullanicisi kaydi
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

# Posta etkin dagitim grubu
dn: cn=engineering,ou=groups,dc=example,dc=com
objectClass: groupOfNames
cn: engineering
mail: engineering@example.com
member: uid=alice,ou=people,dc=example,dc=com
```

### OpenLDAP Preset Varsayılan Eşlemesi

Bir alan adını `--preset=inetorgperson` ile bağladığınızda hermEX, OpenLDAP öznitelik adlarıyla 9 profil alanını otomatik etkinleştirir:

| Profil Alanı    | Varsayılan LDAP Attribute | MAPI Hedefi                                 |
|-----------------|---------------------------|---------------------------------------------|
| `displayName`   | `displayName`             | `0x3001001F` (`PidTagDisplayName`)          |
| `givenName`     | `givenName`               | `0x3A06001F` (`PidTagGivenName`)            |
| `surname`       | `sn`                      | `0x3A11001F` (`PidTagSurname`)              |
| `title`         | `title`                   | `0x3A17001F` (`PidTagTitle`)                |
| `department`    | `departmentNumber`        | `0x3A18001F` (`PidTagDepartmentName`)       |
| `company`       | `o`                       | `0x3A16001F` (`PidTagCompanyName`)          |
| `office`        | `roomNumber`              | `0x3A19001F` (`PidTagOfficeLocation`)       |
| `businessPhone` | `telephoneNumber`         | `0x3A08001F` (`PidTagBusinessTelephoneNumber`) |
| `mobile`        | `mobile`                  | `0x3A1C001F` (`PidTagMobileTelephoneNumber`) |

Grup eşitleme, kişi eşitleme, `photo` ve `aliasAttr` varsayılan olarak kapalıdır ve operatör tarafından açıkça etkinleştirilir. Hem `ad` hem `inetorgperson` preset'i varsayılan olarak **Dizinde olmayan veya devre dışı bırakılan kullanıcıları GAL'dan gizle** (`HideMissingUsers`) seçeneğini etkinleştirir.

### Admin Panel Üzerinden OpenLDAP Kurulumu

1. Sistem yöneticisi olarak Admin Panel'e (`/admin/ui/`) girin ve **Dizin eşitleme** (`/admin/ui/ldap`) sayfasını açın.
2. **Bağlantı ekle** formunda aşağıdaki alanları doldurun:
   - **Ad**: `openldap-prod`
   - **Dizin URI'si**: `ldaps://ldap.example.com:636` (veya **StartTLS ile yükselt** işaretli şekilde `ldap://ldap.example.com:389`)
   - **Hizmet hesabı DN'si**: `cn=hermex-svc,ou=services,dc=example,dc=com`
   - **Hizmet hesabı parolası**: servis hesabı parolası
   - **Arama tabanı**: `ou=people,dc=example,dc=com`
   - **Kullanıcı adı özniteliği**: `mail`
3. **Bağlantı ekle** düğmesine tıklayın.
4. Açılan bağlantı sayfasında **Bağlı alan adları** bölümünden `example.com` alan adını ve **inetOrgPerson (OpenLDAP)** hazır ayarını seçip **Alan adını bağla** düğmesine tıklayın.
5. Alan adı eşleme sayfasında (`/admin/ui/ldap/bindings/<id>`):
   - İsterseniz **Fotoğraf** alanını etkinleştirip öznitelik kutusuna `jpegPhoto` yazın.
   - OpenLDAP kullanıcılarında alias tutuyorsanız (örneğin `mailAlternateAddress`), **Takma ad özniteliği** alanına girin.
   - Dağıtım listeleri için **Grupları dağıtım listelerine eşitle** kutusunu işaretleyin, **Grup arama tabanı** (`ou=groups,dc=example,dc=com`) ve **Grup filtresi** (`(&(objectClass=groupOfNames)(mail=*))`) değerlerini tanımlayın.
6. **Yapılandırmayı kaydet** ve ardından **Bu alan adını şimdi eşitle** düğmesine tıklayın.

### CLI Üzerinden OpenLDAP Kurulumu

```bash
# 1. Bağlantıyı oluşturun (URI ldaps:// olduğu için StartTLS kapalıdır)
hermex-admin -config /etc/hermex/config.json create-ldap-connection \
  --name=openldap-prod \
  --uri=ldaps://ldap.example.com:636 \
  --bind-dn="cn=hermex-svc,ou=services,dc=example,dc=com" \
  --bind-pass="SERVICE_PASSWORD" \
  --base-dn="ou=people,dc=example,dc=com" \
  --user-attr=mail

# 2. Bağlantı ID değerini doğrulayın (örnekte ID 1)
hermex-admin -config /etc/hermex/config.json list-ldap-connections

# 3. Alan adını inetorgperson preset ile bağlayın
hermex-admin -config /etc/hermex/config.json bind-ldap-domain 1 example.com \
  --preset=inetorgperson

# 4. Binding ID değerini görün (örnekte ID 1) ve OpenLDAP grup eşitlemesini açın
hermex-admin -config /etc/hermex/config.json list-ldap-bindings 1
hermex-admin -config /etc/hermex/config.json update-ldap-binding 1 \
  --sync-groups=on \
  --group-base-dn="ou=groups,dc=example,dc=com" \
  --group-filter="(&(objectClass=groupOfNames)(mail=*))"

# 5. İlk eşitlemeyi hemen çalıştırın
hermex-admin -config /etc/hermex/config.json ldap-sync 1
```

## Senaryo 2: Microsoft Active Directory (`ad` Preset'i)

`ad` preset'i hermEX'i Microsoft Active Directory Domain Services (AD DS) şemasına göre yapılandırır.

### Active Directory Gereksinimleri ve Servis Hesabı

- **Aktarım**: `ldaps://dc.corp.example.com:636` (Domain Controller üzerinde LDAPS sertifikası gerektirir) veya **StartTLS** etkin `ldap://dc.corp.example.com:389` kullanın.
- **Servis hesabı**: Standart, düşük yetkili bir AD kullanıcısı yeterlidir (örneğin `cn=hermex-svc,ou=Service Accounts,dc=corp,dc=example,dc=com` veya UPN `hermex-svc@corp.example.com`). Domain Admin yetkisi gerekmez.
- **Kimlik ve öznitelikler**: AD her kullanıcı ve contact nesnesine ikili `objectGUID` değerini otomatik atar. Kullanıcı kayıtlarında `mail` özniteliğinin (veya `UsernameAttr` ile seçilen özel alanın) bağlı alan adındaki birincil SMTP adresini taşıması gerekir.

:::tip UPN ve `mail` özniteliği farkı
hermEX varsayılan olarak `mail` özniteliğini sorgular. AD kullanıcılarınız e-posta adresleriyle eşleşen `userPrincipalName` değerini kullanıyorsa ve `mail` alanı boşsa bağlantı üzerinde **Kullanıcı adı özniteliği** ayarını `userPrincipalName` yapın.
:::

### `ad` Preset'inin Otomatik Açtığı Ayarlar

Bir alan adını `--preset=ad` ile bağladığınızda hermEX, 9 standart AD profil özniteliğini (`displayName`, `givenName`, `sn`, `title`, `department`, `company`, `physicalDeliveryOfficeName`, `telephoneNumber`, `mobile`) etkinleştirir, **Takma ad özniteliği (`AliasAttr`)** değerini `proxyAddresses` olarak ayarlar ve **Dizinde olmayan veya devre dışı bırakılan kullanıcıları GAL'dan gizle** (`HideMissingUsers`) seçeneğini açar.

#### `proxyAddresses` Alias Eşitlemesi Nasıl Çalışır?

Active Directory bir posta kutusunun tüm adreslerini çok değerli `proxyAddresses` özniteliğinde (`SMTP:primary@example.com`, `smtp:alias@example.com`, ayrıca `x500:...` ve `sip:...` gibi şemalarla) saklar:

- hermEX yalnızca `SMTP:` veya `smtp:` önekine sahip değerleri (veya şema öneki olmayan çıplak adresleri) alır ve öneki temizler.
- SMTP dışındaki şemalar (`x500:`, `sip:` vb.) otomatik olarak yok sayılır.
- Kullanıcının kendi birincil giriş adresi, alias olarak yinelenmemesi için listeden çıkarılır.
- **Dizin sahipliği**: `AliasAttr` tanımlı olduğu sürece Active Directory kullanıcının bütün alias kümesinin sahibidir. Her eşitleme yerel alias kümesini günceller; bu nedenle Admin Panel'den elle eklenen alias'lar kaldırılır. Kuruluşunuz dışındaki veya başka bir kullanıcıya ait adresler atlanır ve eşitleme özetine yazılır. Alias'ları hermEX içinde elle yönetmek istiyorsanız `AliasAttr` alanını boş bırakın.

### Active Directory Profil Fotoğrafı, Gruplar ve Kişiler

- **Profil fotoğrafı**: Binding üzerinde `photo` alanını açın. Varsayılan attribute olan `thumbnailPhoto` doğrudan kullanıcının posta kutusu deposuna (`SetUserPhoto`) yazılır ve Webmail ile Outlook GAL üzerinde görünür.
- **Grup eşitleme**: **Grupları dağıtım listelerine eşitle** seçeneğini etkinleştirin. Varsayılan filtre `(&(objectClass=group)(mail=*))` şeklindedir. hermEX, `managedBy` (liste sahibi) ve `member` DN kayıtlarını eşitlenen kullanıcı adreslerine çözer, alan adı altında LDAP kontrollü dağıtım listeleri oluşturur ve AD'den silinen listeleri sonraki eşitlemede otomatik budar. Aynı arama sonucunda yer alan başka bir alan adına ait kullanıcıların DN kayıtları da kullanıcı adımında toplandığı için alan adları arası grup üyelikleri doğru çözülür.
- **Kişi eşitleme**: **Posta kişilerini adres defterine eşitle** seçeneğini etkinleştirin. Varsayılan filtre `(&(objectClass=contact)(mail=*))` şeklindedir. hermEX `mail`, `displayName` (boşsa `cn`) ve `objectGUID` değerlerini okuyup bağlı alan adı altında GAL harici kişi kayıtlarını oluşturur.

### Tek AD Forest Üzerinde Çoklu Alan Adı Kapsamlama

Tek bir AD bağlantısı (`ldap_connections`) birden fazla e-posta alan adına hizmet verebilir. Bağlantının `BaseDN` değerini üst kökte tutup her alan adı binding kaydında `BaseDN` değerini özelleştirebilirsiniz (örneğin `example.eu` için `ou=EU,dc=corp,dc=example,dc=com` ve `example.com` için `ou=US,dc=corp,dc=example,dc=com`). Her binding yalnızca kendi alan adı için kullanıcı ve liste oluşturur; başka bir alan adının kayıtlarını budamaz.

### CLI ile Active Directory Kurulumu

```bash
# 1. LDAPS ile AD bağlantısı oluşturun (veya --uri=ldap://... --starttls=on kullanın)
hermex-admin -config /etc/hermex/config.json create-ldap-connection \
  --name=corp-ad \
  --uri=ldaps://dc01.corp.example.com:636 \
  --bind-dn="cn=hermex-svc,ou=Service Accounts,dc=corp,dc=example,dc=com" \
  --bind-pass="SERVICE_PASSWORD" \
  --base-dn="ou=Mail Users,dc=corp,dc=example,dc=com" \
  --user-attr=mail

# 2. example.com alan adını ad preset ile bağlayın
hermex-admin -config /etc/hermex/config.json bind-ldap-domain 1 example.com \
  --preset=ad

# 3. Binding ID 1 için grup ve kişi eşitlemesini açın
hermex-admin -config /etc/hermex/config.json update-ldap-binding 1 \
  --sync-groups=on \
  --group-base-dn="ou=Distribution Groups,dc=corp,dc=example,dc=com" \
  --sync-contacts=on \
  --contact-base-dn="ou=External Contacts,dc=corp,dc=example,dc=com"

# 4. Eşitlemeyi başlatın
hermex-admin -config /etc/hermex/config.json ldap-sync 1
```

Desteklenen 20 profilden `photo` (`thumbnailPhoto`) veya ek alanları açmak için **Admin Panel -> Dizin eşitleme -> Bağlı alan adı** ekranını, REST API'yi ya da MCP `update_ldap_binding` tool'unu kullanın.

## Referans: REST API, MCP Tool'ları ve Profil Alanları

### REST API Endpoint'leri

Tüm endpoint'ler yönetici token'ı veya Admin Panel oturumu gerektirir.

| Method ve Path                         | RBAC Kapsamı | İşlev                                                           |
|----------------------------------------|--------------|-----------------------------------------------------------------|
| `GET /admin/ldap/connections`          | System Read  | Bağlantıları listele (parolalar gizlenir)                       |
| `POST /admin/ldap/connections`         | System Write | Bağlantı oluştur (LDAPS/StartTLS doğrulanır)                    |
| `GET /admin/ldap/connections/{id}`     | System Read  | Bağlantıyı ve bağlı alan adlarını görüntüle                     |
| `PUT /admin/ldap/connections/{id}`     | System Write | Bağlantıyı güncelle (boş `BindPassword` mevcut olanı korur)     |
| `DELETE /admin/ldap/connections/{id}`  | System Write | Bağlantıyı sil ve bağlı alan adlarını çöz                       |
| `GET /admin/ldap/bindings`             | Domain Read  | Yetkili olunan binding kayıtlarını listele                      |
| `POST /admin/ldap/bindings`            | System Write | Alan adını bağlantıya bağla (`Preset` isteğe bağlı)             |
| `GET /admin/ldap/bindings/{id}`        | Domain Read  | Binding eşlemesini oku                                          |
| `PUT /admin/ldap/bindings/{id}`        | Domain Write | Binding eşlemesini güncelle (base/filter alanları system-only)  |
| `POST /admin/ldap/bindings/{id}/reset` | Domain Write | Eşlemeyi preset varsayılanlarına sıfırla                        |
| `DELETE /admin/ldap/bindings/{id}`     | System Write | Alan adı bağını kaldır                                          |
| `POST /admin/ldap/bindings/{id}/sync`  | Domain Write | Asenkron `ldapsync` görevini kuyruğa ekle (`202 Accepted`)      |

### MCP Tool Referansı

Admin MCP endpoint'ine bağlı bir AI istemcisi kullanıyorsanız aynı 10 işlem MCP tool'u olarak hazırdır:

| Tool Adı                 | Parametreler                                                                         |
|--------------------------|--------------------------------------------------------------------------------------|
| `list_ldap_connections`  | yok                                                                                  |
| `create_ldap_connection` | `name`, `uri`, `starttls`, `bind_dn`, `bind_password`, `base_dn`, `username_attr`    |
| `update_ldap_connection` | `id`, `name`, `uri`, `starttls`, `bind_dn`, `bind_password`, `base_dn`, `username_attr` |
| `delete_ldap_connection` | `id`                                                                                 |
| `list_ldap_bindings`     | yok                                                                                  |
| `bind_ldap_domain`       | `connection_id`, `domain_id`, `preset` (`ad` veya `inetorgperson`), `sync_interval_minutes` (`0` veya `5`-`10080`), `mapping` |
| `update_ldap_binding`    | `id`, `connection_id`, `sync_interval_minutes`, `mapping` (`baseDN`, `fields`, `aliasAttr`, `syncGroups`, `groupBaseDN`, `groupFilter`, `syncContacts`, `contactBaseDN`, `contactFilter`, `hideMissingUsers`) |
| `reset_ldap_binding`     | `id`                                                                                 |
| `delete_ldap_binding`    | `id`                                                                                 |
| `ldap_sync`              | `id` (binding ID; arka plan görevi kuyruğa ekler)                                    |

### Desteklenen 20 Profil Alanı

| Alan Anahtarı   | Varsayılan LDAP Attribute    | Yerel Hedef / MAPI Proptag                   |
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
| `photo`         | `thumbnailPhoto`             | Posta kutusu deposu (`SetUserPhoto`)         |

## Yerleşik Periyodik Otomatik Eşitleme

hermEX, harici cron veya zamanlayıcı kurulumu gerektirmeden `hermex-admin` arka plan işçisi (`RunTaskWorker`) içinde yerleşik bir periyodik eşitleme zamanlayıcısı içerir.

- **Binding bazlı zamanlama (`sync_interval_minutes`)**: Yalnızca manuel eşitleme için `0`, otomatik arka plan eşitlemesi için `5` ile `10080` dakika (en fazla 7 gün) arası bir değer tanımlayın.
- **Küme uyumlu atomik kuyruk**: Zamanlayıcı MariaDB üzerinde `FOR UPDATE` satır kilidiyle (`ScheduleDueLDAPSyncs`) sorgulama yapar ve halihazırda `pending` veya `running` durumunda `ldapsync` görevi bulunan binding kayıtlarını atlar. Böylece çok pod'lu kümelerde bile aynı dönem için ikinci bir görev açılmaz.
- **Son eşitleme zamanı takibi**: Her binding kaydı `last_synced_at` zaman bilgisini saklar; Admin Panel içinde **Zamanlama ve kullanıcı görünürlüğü** kartında (`/admin/ui/ldap/bindings/<id>`) ve CLI (`list-ldap-bindings`) çıktısında görüntülenir.

CLI üzerinden zamanlama ve GAL gizleme ayarlarını yapılandırın:

```bash
hermex-admin -config /etc/hermex/config.json update-ldap-binding 1 \
  --sync-interval=15 \
  --hide-missing=on
```

Bu ayarları Admin Panel içindeki alan adı binding sayfasından (`/admin/ui/ldap/bindings/<id>`), REST API üzerinden (`SyncIntervalMinutes` ve `Mapping.hideMissingUsers`) veya MCP üzerinden (`bind_ldap_domain` / `update_ldap_binding`) de değiştirebilirsiniz. Sabit bakım pencerelerinde dış zamanlayıcı kullanmak isterseniz `systemd` timer veya cron ile `hermex-admin -config /etc/hermex/config.json ldap-sync <conn-id>` komutunu çalıştırmaya devam edebilirsiniz.

## RBAC, Yaşam Döngüsü ve Bilinen Sınırlar

### Yetki Ayrımı (RBAC)

- **Sistem yöneticileri** bağlantıları yönetir (`create`, `update`, `delete`), alan adı bağlarını oluşturup kaldırır ve yetkili arama/yönlendirme alanlarını (`ConnectionID`, `BaseDN`, `GroupBaseDN`, `GroupFilter`, `ContactBaseDN`, `ContactFilter`) değiştirir.
- **Alan adı ve kuruluş yöneticileri** kendi yetki alanlarındaki binding kayıtlarını görüntüler, profil alan eşlemelerini düzenler, `AliasAttr`, `SyncGroups`, `SyncContacts` ve `HideMissingUsers` seçeneklerini açıp kapatır, `SyncIntervalMinutes` aralığını ayarlar, hazır ayara döner ve eşitleme kuyruğa alır. Sistem seviyesi arama tabanları ve filtreler bu yöneticiler tarafından değiştirilemez.

### Yaşam Döngüsü, GAL Gizleme ve Budama Kuralları

- **Silinen veya devre dışı bırakılan kullanıcılar (veri korunur)**: OpenLDAP veya Active Directory'den bir hesabın silinmesi ya da AD `userAccountControl` değerinde devre dışı bırakılması (`ADS_UF_ACCOUNTDISABLE`, bit `0x0002`), veri kaybını önlemek için hermEX içindeki posta kutusunu ve e-posta dosyalarını **asla silmez**. Bir sonraki giriş denemesinde kimlik doğrulama bind-to-verify aşamasında anında reddedilir. Binding üzerinde **Dizinde olmayan veya devre dışı bırakılan kullanıcıları GAL'dan gizle** (`HideMissingUsers`) etkin olduğunda:
  - AD'de devre dışı bırakılan kullanıcılar yeni hesap olarak açılmaz ve aktif kullanıcı listesine alınmaz.
  - Dizinde artık bulunmayan veya devre dışı bırakılan mevcut LDAP kontrollü hesaplar (`externid` dolu) Global Address List (GAL) ve Ambiguous Name Resolution (ANR) aramalarından otomatik gizlenir (`HideFromGAL | HideFromResolve`, `users.ldap_hidden = 1`).
  - Kullanıcı dizine geri eklendiğinde veya yeniden etkinleştirildiğinde sonraki eşitleme GAL görünürlüğünü otomatik geri açar; operatörün elle uyguladığı gizleme bayraklarına ve yerel hesaplara (`externid IS NULL`) dokunulmaz.
- **Bağı kaldırılan alan adları veya silinen bağlantılar**: Bir bağlantı silindiğinde veya alan adı bağı kaldırıldığında mevcut kullanıcıların `externid` işaretleri korunur ve alan adı yeniden bağlanana kadar bu hesapların girişi (fail-closed) engellenir.
- **Dizin kontrollü listeler ve kişiler**: Eşitlenen gruplar (`LDAPMastered`) ve harici GAL kişileri dizin kimliği taşır. Bu liste ve kişiler üzerinde Admin Panel, REST API, Webmail ve CLI içinden elle sahip/üye düzenleme veya silme işlemleri engellenir. OpenLDAP/AD'den kaldırılan grup ve harici adres defteri kişileri sonraki eşitlemede otomatik budanır (hiçbir kullanıcı posta kutusu etkilenmez), dizin kimliği olmayan elle eklenmiş yerel liste ve kişiler ise korunur.
- **Çoklu sunucu kümeleri**: Eşitlemeyle yeni açılan kullanıcıların posta kutusu, alan adının `homeserver` ayarına göre otomatik provizyonlanır (`provisionForNode`). En az bir `hermex-admin` düğümünün hem MariaDB hem de hedef LDAP/AD sunucusuna erişebildiğinden emin olun.

### Sayfalı Arama ve Teknik Sınırlar

1. **Sayfalı LDAP araması (RFC 2696)**: `ldapauth.Sync`, `SyncGroups` ve `SyncContacts` çağrılarının tamamı `500` kayıtlık sayfa boyutuyla `SearchWithPaging` kullanır. Bu sayede Active Directory'nin varsayılan `1000` nesnelik `MaxPageSize` sınırını aşan dizinler ve büyük OpenLDAP kurulumları ek OU bölme gerektirmeden eksiksiz eşitlenir.
2. **Yalnızca simple bind**: Kimlik doğrulama şifreli LDAP simple bind (`LDAPS` veya `StartTLS`) ile yapılır. Kerberos/GSSAPI SSO veya AD/OpenLDAP yönüne geri parola/öznitelik yazma (upsync) yapılmaz.
3. **Doğrudan grup üyeliği**: Grup eşitlemesi, kullanıcı adımında toplanan `member` DN haritasını (`dnToEmail`) kullanır. İç içe (nested) AD grupları özyinelemeli açılmaz; OpenLDAP gruplarının tam DN içeren `groupOfNames` / `member` yapısını sunması gerekir.

## Doğrulama ve Sorun Giderme

### Eşitleme Sonuçlarını ve Girişleri Doğrulama

1. Admin Panel içinde **Görev kuyruğu (Task queue)** (`/admin/ui/tasks`) sayfasını açın ve tamamlanan `ldapsync` satırını kontrol edin (hem elle tetiklenen hem `scheduler` tarafından açılan görevler burada listelenir):
   ```text
   example.com: Synced 42 directory entries: 40 created, 2 updated, 0 outside example.com. Hidden from GAL: 1, restored: 0. Groups: 5 created, 0 updated, 0 pruned, 0 outside example.com (of 5).
   ```
2. CLI üzerinden kullanıcıları, zamanlama aralıklarını, listeleri ve kişileri doğrulayın:
   ```bash
   hermex-admin -config /etc/hermex/config.json list-ldap-bindings
   hermex-admin -config /etc/hermex/config.json list-users
   hermex-admin -config /etc/hermex/config.json show-user alice@example.com
   hermex-admin -config /etc/hermex/config.json list-mlists
   hermex-admin -config /etc/hermex/config.json list-contacts
   ```
3. Eşitlenmiş bir kullanıcının **Webmail** ve **IMAP/SMTP** üzerinde OpenLDAP veya Active Directory parolasıyla giriş yapabildiğini doğrulayın, Webmail içinde parola değiştirme ekranının bu kullanıcı için engellendiğini kontrol edin ve AD'de silinen/devre dışı bırakılan bir hesabın posta kutusu korunurken GAL aramalarında gizlendiğini teyit edin.

### Sık Karşılaşılan Hatalar ve Çözümleri

| Belirti / Hata                                               | Neden                                                                      | Çözüm                                                                                          |
|--------------------------------------------------------------|----------------------------------------------------------------------------|------------------------------------------------------------------------------------------------|
| `the directory URI must be ldaps:// or StartTLS must be enabled` | StartTLS olmadan şifresiz `ldap://` URI reddedildi (`ErrInsecureLDAP`) | URI değerini `ldaps://host:636` yapın veya `ldap://host:389` için StartTLS seçeneğini açın.    |
| `x509: certificate signed by unknown authority`              | Kurum içi CA veya self-signed sertifika sunucuda güvenilir değil           | Kök CA sertifikasını Linux sistem güven deposuna ekleyin ve `hermex-*.service`leri yeniden başlatın. |
| Eşitlemede veya girişte `Invalid Credentials`                | Hatalı `BindDN`/`BindPassword` veya yanlış giriş attribute'u (`mail`/UPN)  | Kimlik bilgilerini `ldapsearch` ile doğrulayın; `UsernameAttr` ve `BaseDN` ayarlarını gözden geçirin. |
| `sync interval must be 0 (manual) or between 5 and 10080 minutes` | UI, REST, CLI veya MCP üzerinden geçersiz aralık gönderildi          | Periyodik eşitlemeyi kapatmak için `0` veya `5` ile `10080` arası bir tam sayı girin.          |
| Oluşturulan hesap sayısı beklenenden az                      | Kayıtlar AD'de devre dışı (`userAccountControl`), `mail` boş, `objectGUID`/`entryUUID` eksik veya başka domain'de | `ldapsearch` çıktısında alanları kontrol edin; e-posta domain'inin bağlı domain ile eşleştiğinden emin olun. |
| `alias ... skipped: not a local address, or already in use`  | Alias domain'i aynı kuruluşta değil veya başka bir hesapta kayıtlı        | İkincil alan adını aynı kuruluşa bağlayın veya çakışan adresi temizleyin.                      |
