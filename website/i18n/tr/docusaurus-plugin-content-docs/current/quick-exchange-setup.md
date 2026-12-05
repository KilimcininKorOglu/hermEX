---
id: quick-exchange-setup
title: Hızlı Exchange Kurulumu
sidebar_label: Hızlı Exchange Kurulumu
sidebar_position: 6
description: hermEX Admin Panel üzerinden çoklu kuruluş, alan adı, kullanıcı, paylaşılan posta kutusu, delegate, takma ad, oda ve genel klasörleri yapılandırın.
keywords: [hermEX Admin Panel, paylaşılan posta kutusu, delegate, genel klasörler, GAL, Send-As]
---

# Hızlı Exchange Kurulumu (Admin Panel Adımları)

Bu tek sayfalık rehber, **hermEX Yönetim Paneli (Admin Panel)** üzerinden bir alan adı için eksiksiz, çoklu-tenant bir Microsoft Exchange yapısını baştan sona nasıl kuracağınızı adım adım anlatır. Her adımın altında otomasyon tercih edenler için `hermex-admin` CLI karşılığı da yer alır.

## Admin Panel'e Giriş Yapın

1. Tarayıcınızda Admin Panel adresini açın (`https://admin.example.com/admin/ui/`).
   - Kurulum sırasında yalnızca SSH tüneli seçtiyseniz yerel makinenizden tünel açın:
     ```bash
     ssh -L 8608:127.0.0.1:8608 root@SUNUCU_IP_ADRESI
     ```
     Ardından tarayıcıda `https://127.0.0.1:8608/admin/ui/` adresine gidin.
2. Kurulum çıktısında verilen sistem yöneticisi hesabıyla (`postmaster@example.com` ve parola) giriş yapın.

:::tip Admin Panel dili ve tema
Üst çubuktan arayüz dilini **Türkçe** veya **English** olarak değiştirebilir, açık/koyu tema arasında geçiş yapabilirsiniz.
:::

---

## Adım 1: Kuruluş (Organization) Oluşturun

Kuruluşlar, Global Address List (GAL), toplantı odası listeleri ve alan adı yöneticileri açısından tenant izolasyonu sağlar.

1. Sol menüde **Dizin** altında **Kuruluşlar** sayfasını açın.
2. **Kuruluş ekle** formunda alanları doldurun:
   - **Ad**: örneğin `Acme Corp`
   - **Açıklama**: örneğin `Acme Enterprise Exchange Organization`
3. **Kuruluş ekle** düğmesine tıklayın.
4. Oluşan kuruluşa girin, **Alan adları -> Alan adı ekle** bölümünden alan adınızı (örneğin `example.com`) seçip bağlayın. URL veya listede görünen sayısal **Organization ID** değerini not edin.

İsteğe bağlı CLI karşılığı:
```bash
hermex-admin create-org "Acme Corp" "Acme Enterprise Exchange Organization"
hermex-admin attach-org-domain <ORG_ID> example.com
```

---

## Adım 2: Alan Adını Ekleyin ve Yapılandırın

Kurulumda oluşturulan ilk alan adını kullanıyorsanız yeni oluşturma adımını atlayıp **Dizin -> Alan adları** altından mevcut kaydı açın. Yeni bir alan adı için:

1. **Dizin -> Alan adları** sayfasına gidin, **Alan adı ekle** alanına alan adını (örneğin `example.com`) yazın ve ekleyin.
2. Alan adına tıklayarak detay sayfasını açın. Karşınıza altı sekme çıkar:

### Genel (General) Sekmesi
- **Unvan** (kuruluş görünen adı), **Yönetici Adı**, **Adres** ve **Telefon** bilgilerini girin.
- **Plus addressing** (`kullanici+etiket@example.com` teslimatı) ve gateway MTA-STS yayınlıyorsa **MTA-STS** seçeneğini açın.
- **Oluşturma varsayılanları** (veya **Cihazlar ve ilkeler -> Varsayılanlar**) altından bu alan adında açılacak yeni hesaplar için varsayılanları belirleyin:
  - **Depolama kotası**: örneğin `5120` MiB (5 GB)
  - **Alma kotası** / **Gönderme kotası**: örneğin `50` MiB / `25` MiB
  - **Dil**: `tr` veya `en`
  - **Hizmetler**: `POP3/IMAP`, `SMTP`, `Web`, `EAS` (ActiveSync), `DAV`, `Sieve` ve `JMAP` onay kutularını işaretleyin
  - **İlk girişte parola değişimi zorunlu**: önceden açılan hesaplar hemen giriş yapabilsin istiyorsanız kapalı (`off`) bırakın

### Posta işleme (Mail handling) Sekmesi
- **Virüsten koruma**: Hem **Gelen** hem **Giden** ClamAV taramasını etkinleştirin.
- **Giden görünen ad şablonları**: Kuruluş içi ve dışına giden postalarda gönderen adının nasıl görüneceğini belirleyin:
  - İç biçim: `{name} ({title})`
  - Dış biçim: `{name} ({title} - {company})`
- **Giriş markalaması (Branding)**: `https://mail.example.com` açıldığında oturum açma ekranında görünecek marka ayarlarını girin:
  - **Uygulama adı**: örneğin `Acme Mail`
  - **Logo URL**: isteğe bağlı SVG/PNG logo HTTPS adresi
  - **Ana renk**: hex renk kodu (örneğin `#4f46e5`)
  - **Altbilgi metni**: örneğin `Acme Enterprise Mail`

### DNS ve DKIM (DNS and DKIM) Sekmesi
1. Yeni alan adıysa `hermex` seçicisiyle (RSA veya Ed25519) bir DKIM anahtarı üretin.
2. Ekranda gösterilen tüm DNS kayıtlarını DNS panelinizde yayınlayın (Cloudflare'de proxy **DNS only** kalmalıdır).
3. DKIM TXT kaydı DNS'te çözüldüğünde **DKIM etkinleştir** düğmesine basın.
4. **DNS denetimini çalıştır** düğmesine tıklayıp tüm satırların `OK` verdiğini görün.

---

## Adım 3: Kullanıcılar, Alan Adı Yöneticisi ve Paylaşılan Posta Kutusu

1. Sol menüden **Dizin -> Kullanıcılar** sayfasını açın.
2. **Kullanıcı ekle** formuyla hesapları oluşturun:
   - **Alan Adı Yöneticisi (Domain Admin)** (örneğin `admin@example.com`): diğer tenant'lara erişmeden yalnızca bu alan adını yönetir.
   - **Standart Kullanıcılar** (örneğin `alice@example.com`, `bob@example.com`, `charlie@example.com`): **Ad**, **Soyad** ve politika minimum uzunluğunu (**Sistem -> Ayarlar**) sağlayan güçlü parolalar girin.
3. `admin@example.com` hesabına **Alan Adı Yöneticisi** yetkisi vermek için:
   - Listeden `admin@example.com` hesabını açın.
   - **Yönetici rolleri** bölümünde **Rol** olarak **Alan adı** (`Domain`) seçin, bu alan adının sayısal **Scope ID** değerini yazın ve **Rol ver** düğmesine basın.
4. **GAL kişi bilgilerini** doldurmak için (Outlook adres defteri ve `{title}` / `{company}` şablonları için):
   - Kullanıcı detayında **Unvan**, **Departman**, **Şirket** ve telefon alanlarını doldurup kaydedin.
5. **Paylaşılan Posta Kutusu (Shared Mailbox)** oluşturmak için (örneğin `team@example.com`):
   - **Görünen ad** `Team` olarak `team@example.com` kullanıcısını oluşturun.
   - Hesabın detay sayfasında **Durum** alanını **Paylaşılan posta kutusu** (`Shared mailbox`, status `4`) yapıp kaydedin.
   - **Depo sahipleri** (`Store owners`) bölümüne bu posta kutusunu Webmail, Outlook veya IMAP üzerinden açabilecek kullanıcıları (örneğin `alice@example.com` ve `bob@example.com`) ekleyin.

:::info Posta kutularının diskte oluşturulması
Admin Panel'den açılan hesapların posta kutusu dizini otomatik veya ilk teslimatta hazırlanır. CLI ile hesap açtıysanız delegate veya sent-copy ayarından önce `hermex-admin provision-mailboxes` çalıştırın.
:::

---

## Adım 4: Temsilciler (Delegates), Send-As ve Send-on-Behalf

`bob@example.com` kullanıcısının `alice@example.com` adına posta yönetmesi ve göndermesi için:

1. **Dizin -> Kullanıcılar** altında `alice@example.com` hesabını açın.
2. **Temsilciler (Delegates)** bölümüne `bob@example.com` ekleyin ve klasör erişimini (`read` veya `write`) ayarlayın.
3. **Olarak gönder (Send as)** bölümüne `bob@example.com` ekleyin (doğrudan `From: alice@example.com` ile göndermesini sağlar).
4. **Adına gönder (Send on behalf)** bölümüne `bob@example.com` ekleyin (`Sender: bob@example.com` ile adına gönderimi sağlar).
5. **Gönderilmiş kopya (Sent copy)** ayarında hem **Send as** hem **Send on behalf** kopyalamayı açın; böylece Bob'un Alice adına gönderdiği postalar Alice'in **Gönderilmiş Öğeler** klasörüne de kaydedilir.

Aynı **Depo sahipleri**, **Temsilciler** ve **Olarak gönder** yetkilerini `team@example.com` paylaşılan posta kutusu üzerinde de ekip üyelerine verin.

---

## Adım 5: Takma Adlar (Aliases) Ekleyin

Takma adlar ayrı bir hesap gerektirmeden servis adreslerini mevcut bir posta kutusuna yönlendirir.

1. Sol menüde **Dizin -> Takma adlar** sayfasını açın.
2. Önerilen standart takma adları ekleyin:
   - `postmaster@example.com` -> `admin@example.com` (DMARC ve TLS-RPT raporlarının izlenen bir kutuya düşmesi için gereklidir)
   - `info@example.com` -> `admin@example.com`
   - `abuse@example.com` -> `admin@example.com`
   - `support@example.com` -> `alice@example.com`

---

## Adım 6: Posta Listeleri (Mailing Lists) Oluşturun

1. Sol menüde **Dizin -> Posta listeleri** sayfasını açın.
2. Önerilen üç kurumsal liste modeli:
   - **Şirket geneli dinamik liste** (`all@example.com`, görünen ad `All Staff`, tür **Domain**, izin **Domain**): alan adındaki tüm aktif kullanıcıları otomatik kapsar.
   - **Ekip listesi** (`eng@example.com`, görünen ad `Engineering`, tür **Normal**, izin **Yalnızca üyeler**): yalnızca liste üyeleri posta gönderebilir.
   - **Duyuru listesi** (`announce@example.com`, görünen ad `Announcements`, tür **Normal**, izin **Belirli gönderenler**): yalnızca yetkili gönderenler (örneğin `admin@` ve `alice@`) posta gönderebilir.
3. Her listenin detay sayfasına girip **Sahip (Owner)**, **Üyeler** (Normal listelerde her satıra bir adres) ve gerekiyorsa **İzin verilen gönderenler** listesini kaydedin.

---

## Adım 7: Toplantı Odaları ve Ekipman Ekleyin

1. Sol menüde **Dizin -> Odalar** sayfasını açın.
2. Toplantı odalarını ve rezerve edilebilir ekipmanları oluşturun:
   - `boardroom@example.com`, ad `Boardroom`, kapasite `16` (Oda)
   - `meeting-a@example.com`, ad `Meeting Room A`, kapasite `6` (Oda)
   - `projector-1@example.com`, ad `Projector 1`, kapasite `0`, **Ekipman** kutucuğu işaretli
3. Her kaynağın kullanıcı ayarlarında (veya CLI `set-meeting-config` ile) otomatik rezervasyonu etkinleştirin:
   - **Toplantı davetlerini otomatik kabul et** (`Auto-accept`)
   - **Çakışan istekleri reddet** (`Decline conflicting`)
   - **Yanıt sonrası isteği gelen kutusundan kaldır** (`Remove request`)

```bash
hermex-admin set-meeting-config boardroom@example.com --auto-accept=on --decline-conflict=on --remove-request=on
```

---

## Adım 8: Harici GAL Kişileri Ekleyin

Dış iş ortaklarının Outlook ve Webmail otomatik tamamlamasında görünmesi için:

1. **Dizin -> Kişiler** sayfasını açın.
2. **Kişi ekle** bölümünde alan adı olarak `example.com` seçin, dış e-posta adresini (örneğin `partner@vendor.org`) ve görünen adını (`External Partner`) kaydedin.

---

## Adım 9: Genel Klasörler (Public Folders) Oluşturun

Her alan adı, yalnızca kendi kullanıcılarının Outlook, IMAP paylaşımlı ad alanı ve Webmail üzerinden görebildiği izole Public Folder ağacına sahiptir.

1. **Dizin -> Genel klasörler** sayfasını açın.
2. Alan adını (`example.com`) seçin.
3. **Klasör oluştur** altından `Announcements` ve `Operations` gibi üst düzey klasörler açın.
4. Her klasörü seçip izinleri verin:
   - `anyone` için **Author** (alan adındaki herkes okuyabilir ve içerik ekleyebilir)
   - `admin@example.com` (veya ilgili bölüm yöneticisi) için **Owner** (izinleri yönetebilir ve öğe silebilir)

---

## Adım 10: İsteğe Bağlı Özel RBAC Rolleri

Yardım masası veya denetçi ekiplerine tam yönetici vermeden sınırlı yetki tanımlamak için:

1. **Dizin -> Roller** sayfasından **Rol ekle** ile yeni rol oluşturun.
2. Rol detayına girip yetkileri ve kullanıcıları atayın:
   - **Helpdesk**: **Parola sıfırlama** (`ResetPasswd`) yetkisi + `bob@example.com`
   - **Auditor**: **Salt okunur sistem erişimi** (`SystemAdminRO`) yetkisi + `charlie@example.com`

---

## Adım 11: Canlı Doğrulama Yapın

Kurulum tamamlandıktan sonra şu beş kontrolü çalıştırın:

1. **DNS ve DKIM**: **Dizin -> Alan adları -> `<alan adı>` -> DNS ve DKIM -> DNS denetimini çalıştır** adımında tüm kayıtların (`MX`, `SPF`, `DKIM`, `DMARC`, `MTA-STS`, `Autodiscover`, `SRV`) `OK` döndüğünü görün.
2. **TLS Sertifikaları**: **Sistem -> TLS sertifikaları** sayfasını açın. ACME etkinse ve `mail.<domain>`, `autodiscover.<domain>`, `autoconfig.<domain>`, `mta-sts.<domain>` sunucuya çözülüyorsa 15 dakikalık döngüyü bekleyin veya `systemctl restart hermex-gateway.service` ile hemen alın.
3. **Webmail Markalaması**: Gizli tarayıcı penceresinde `https://mail.example.com` adresini açın; daha giriş yapmadan ayarladığınız **Uygulama adı**, **Logo** ve **Altbilgi metni** görünmelidir.
4. **Domain Admin İzolasyonu**: `https://admin.example.com/admin/ui/` adresine `admin@example.com` ile giriş yapın; yalnızca kendi alan adına erişebildiğini, diğer barındırılan alan adlarında `403 Forbidden` aldığını doğrulayın.
5. **İstemci Autodiscovery**: Outlook, Thunderbird, Apple Mail veya mobil ActiveSync istemcisinde yalnızca `alice@example.com` ve parolayı girerek otomatik yapılandırmanın sorunsuz bağlandığını test edin.
