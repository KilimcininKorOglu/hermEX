---
title: Kişisel Kullanıcı MCP Sunucusu (/mcp/user)
description: Kişisel AI istemcilerini kapsamı sınırlandırılmış Bearer token veya OAuth2 PKCE ile tek posta kutusuna audit kaydı ve yönetici kontrolüyle bağlama.
---

# Kişisel Kullanıcı MCP Sunucusu (`/mcp/user`)

`hermEX`, yönetici MCP endpoint'ine (`/admin/mcp`) ek olarak `https://<mail-host>/mcp/user` adresinde kullanıcı kapsamlı bir Model Context Protocol sunucusu sunar. Kullanıcılar AI istemcilerini yönetici yetkisi veya kalıcı silme hakkı vermeden yalnızca kendi posta kutusu, takvim, kişi, görev, yetkili paylaşılan posta kutuları ve Public Folder alanlarına bağlayabilir.

## Kimlik Doğrulama Yöntemleri

1. **Kişisel MCP Token (`hxumcp_`)**: Webmail Ayarlar sayfasından oluşturulur. Token değerleri MariaDB (`user_mcp_tokens`) içinde SHA-256 özetiyle saklanır, `max_token_ttl_days` sınırına tabidir, kullanıcı başına en fazla 25 aktif token tutulabilir ve anında iptal edilebilir. Yönetici token'ları (`hxmcp_`) `/mcp/user` üzerinde, kullanıcı token'ları (`hxumcp_`) `/admin/mcp` üzerinde reddedilir.
2. **OAuth2 Bearer Token (PKCE + RFC 9728)**: Protected Resource Metadata `/.well-known/oauth-protected-resource` ve `/.well-known/oauth-protected-resource/mcp/user` adreslerinde yayınlanır. Kimlik doğrulamasız istekler `WWW-Authenticate: Bearer resource_metadata="..."` başlığıyla `401` döner. `mail` veya `full_access` gibi genel scope değerleri `/mcp/user` yetkisi vermez; açık `mcp:*` scope gerekir.

## Yetki Kapsamları (Scope)

- `mcp:mail.read`: `list_folders`, `list_mail`, `search_mail`, `get_mail`
- `mcp:mail.draft`: `draft_mail`, `reply_draft`
- `mcp:mail.send`: `send_mail` (varsayılan kapalı; hem kullanıcı scope'u hem yönetici `allow_send=true` ayarı gerekir)
- `mcp:mail.organize`: `move_mail`, `flag_mail`, `mark_mail_read`, `delete_mail` (yalnızca geçici silme)
- `mcp:calendar.read` / `mcp:calendar.write`: `list_calendars`, `list_events`, `create_event`, `update_event`, `delete_event`
- `mcp:contacts.read` / `mcp:contacts.write`: `list_contacts`, `create_contact`, `update_contact`, `delete_contact`
- `mcp:tasks.read` / `mcp:tasks.write`: `list_tasks`, `create_task`, `update_task`, `delete_task`
- `mcp:shared`: `list_shared_mailboxes` ve mail/PIM araçlarında yetkili `owner` erişimi
- `mcp:public_folders`: `list_public_folders`, `list_public_messages`, `get_public_message`, `create_public_post`, `update_public_post`, `delete_public_post`

Kalıcı silme ve purge araçları `/mcp/user` kapsamına dahil edilmez. Okuma yanıtları `max_body_bytes` sınırında kırpılır (`body_truncated: true`); sınırı aşan yazma gövdeleri reddedilir.

## Yönetici Denetimi ve Audit

Yöneticiler küresel politikayı **Ayarlar -> Limitler -> Kişisel Kullanıcı MCP**, REST (`/admin/user-mcp-settings`, `/admin/user-mcp-tokens`), CLI (`show-user-mcp-settings`, `set-user-mcp-settings`, `list-user-mcp-tokens`, `revoke-user-mcp-token`), Admin MCP (`show_user_mcp_settings`, `set_user_mcp_settings`, `list_user_mcp_tokens`, `revoke_user_mcp_token`) ve deklaratif yapılandırma (`user_mcp`) üzerinden yönetir.

Her `/mcp/user` araç çağrısı token, kimlik bilgisi veya ileti gövdesi içermeyen değişmez bir audit kaydı (`source="user_mcp"`, `category="user_mcp"`) oluşturur. Kullanıcılar kendi son etkinliklerini Webmail Ayarlar sayfasında görebilir.
