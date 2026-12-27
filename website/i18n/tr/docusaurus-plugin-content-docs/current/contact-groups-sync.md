# Kişisel Kişi Grupları (`IPM.DistList`) Çoklu Protokol Senkronizasyonu

hermEX, kişisel kişi gruplarını (`IPM.DistList`) Webmail, CardDAV (`KIND:group`), EWS (`[MS-OXWSDLIST]`) ve MAPI (`[MS-OXOCNTC]`) arasında kayıpsız senkronize eder ve Exchange ActiveSync (`[MS-ASCNTC]`) tarafında protokol uyumluluğunu korur.

## Kanonik Veri Modeli (`[MS-OXOCNTC]`)

Tüm protokoller Contacts klasöründe standart `[MS-OXOCNTC]` Bölüm 2.2.2 MAPI özelliklerini okur ve yazar:

- `PidTagDisplayName`, `PidTagSubject`, `PidTagNormalizedSubject`, `PidLidDistributionListName` (`PSETID_Address/0x8053`), `PidLidFileUnder` (`0x8005`), `PidLidFileUnderId` (`0x8006` = `0xFFFFFFFF`).
- `PidLidDistributionListMembers` (`0x8055`) ve `PidLidDistributionListOneOffMembers` (`0x8054`): eşzamanlı Unicode One-Off EntryID yapıları (`[MS-OXCDATA]` Bölüm 2.2.5.1, bayrak baytları `0x01 0x80`) veya kişi, GAL ve iç içe liste bağlantıları için opak `WrappedEntryId` değerleri.
- `PidLidDistributionListChecksum` (`0x804C`): `0xEDB88320` IEEE 802.3 CRC-32 polinomu ve `0x00000000` başlangıç değeri ile hesaplanır (`[MS-OXOCNTC]` Bölüm 3.1.5.11).
- `PidLidDistributionListStream` (`0x8064`): üye dizileri 15.000 bayta ulaştığında veya geçtiğinde otomatik kullanılır; altına indiğinde temizlenip satır içi özelliklere dönülür.
- `PidTagBody`: yalnızca insan tarafından okunabilir notları taşır. Eski sürümlerin yazdığı JSON `{"members":[...]}` gövdeleri yalnız okuma fallback'i ile okunur ve dışa aktarılan vCard `NOTE:` alanına yazılmaz.

## Protokol Davranışı

- **Webmail API**: `GET /api/v1/contacts`, `POST /api/v1/contacts`, `PUT /api/v1/contacts/{id}` ve `GET /api/v1/contacts/{id}/expand` kanonik `[MS-OXOCNTC]` özelliklerini kullanır; `members` ile birlikte `member_entries` (`name`, `email`) döndürür, kısmi güncellemede mevcut `WrappedEntryId` baytlarını ve Outlook `PidTagBody` notlarını korur ve RFC 6350 `KIND:group` vCard dışa aktarır.
- **CardDAV**: `PUT`, `GET` ve `REPORT` işlemleri RFC 6350 `KIND:group` (vCard 4.0) ve `X-ADDRESSBOOKSERVER-KIND:group` (vCard 3.0) kartlarını `MEMBER`/`CN`, `NOTE`, `CATEGORIES` ve `UID` ile taşır; eşleşen e-postalarda opak `WrappedEntryId` baytlarını korur.
- **EWS (`[MS-OXWSDLIST]`)**: `<t:DistributionList>` için `CreateItem`, `GetItem`, `FindItem`, `SyncFolderItems` ve `UpdateItem` (`SetItemField`, `AppendToItemField`, `DeleteItemField`) işlemlerini `DisplayName`, `Members`, `Body`, `Categories`, extended property ve `KIND:group` `MimeContent` dahil destekler.
- **MAPI / RPC / `.msg` / `.pst`**: Yerel `[MS-OXOCNTC]` özelliklerini doğrudan depodan okur ve yazar.
- **Exchange ActiveSync (`[MS-ASCNTC]`)**: `[MS-ASCNTC]` dağıtım listesi veya kişi grubu şeması tanımlamadığı için `IPM.DistList` öğeleri EAS `Contacts` `Sync`, `GetItemEstimate` ve `ItemOperations` `Fetch` çıktılarından hariç tutulur; depoda diğer protokoller için bozulmadan kalır.
- **Toplu İçe/Dışa Aktarma (Admin UI, CLI, MCP)**: `export-contacts` ve `import-contacts` otomatik olarak kanonik `[MS-OXOCNTC]` ve RFC 6350 `KIND:group` biçimini kullanır.
