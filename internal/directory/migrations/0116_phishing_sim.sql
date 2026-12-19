-- Built-in Phishing Simulation and Security Awareness Campaign tables.
-- Credential submissions are recorded as event timestamps only; submitted form
-- bodies and passwords are never stored in any table.

CREATE TABLE IF NOT EXISTS phishing_sim_templates (
	id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name           VARCHAR(128) NOT NULL,
	mode           VARCHAR(24) CHARACTER SET ascii NOT NULL DEFAULT 'link_click',
	lang           VARCHAR(8) CHARACTER SET ascii NOT NULL DEFAULT 'en',
	sender_name    VARCHAR(128) NOT NULL DEFAULT '',
	sender_email   VARCHAR(320) NOT NULL DEFAULT '',
	subject        VARCHAR(255) NOT NULL,
	html_body      MEDIUMTEXT NOT NULL,
	text_body      MEDIUMTEXT NOT NULL,
	training_title VARCHAR(255) NOT NULL,
	training_body  MEDIUMTEXT NOT NULL,
	red_flags_json TEXT NOT NULL,
	is_builtin     TINYINT(1) NOT NULL DEFAULT 0,
	scope_type     VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'global',
	scope_id       BIGINT UNSIGNED NOT NULL DEFAULT 0,
	created_by     VARCHAR(320) NOT NULL DEFAULT '',
	created_at     BIGINT NOT NULL,
	updated_at     BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_psim_tpl_scope (scope_type, scope_id, id),
	KEY idx_psim_tpl_builtin (is_builtin, lang)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS phishing_sim_campaigns (
	id                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	name              VARCHAR(128) NOT NULL,
	template_id       BIGINT UNSIGNED NOT NULL,
	scope_type        VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'domain',
	scope_id          BIGINT UNSIGNED NOT NULL DEFAULT 0,
	target_type       VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'domain',
	target_value      VARCHAR(320) NOT NULL DEFAULT '',
	target_users_json MEDIUMTEXT NOT NULL,
	base_url          VARCHAR(255) NOT NULL DEFAULT '',
	lang              VARCHAR(8) CHARACTER SET ascii NOT NULL DEFAULT 'en',
	status            VARCHAR(16) CHARACTER SET ascii NOT NULL DEFAULT 'draft',
	scheduled_at      BIGINT NOT NULL DEFAULT 0,
	started_at        BIGINT NOT NULL DEFAULT 0,
	expires_at        BIGINT NOT NULL DEFAULT 0,
	completed_at      BIGINT NOT NULL DEFAULT 0,
	total_targets     INT NOT NULL DEFAULT 0,
	sent_count        INT NOT NULL DEFAULT 0,
	failed_count      INT NOT NULL DEFAULT 0,
	created_by        VARCHAR(320) NOT NULL DEFAULT '',
	created_at        BIGINT NOT NULL,
	updated_at        BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_psim_camp_scope (scope_type, scope_id, id),
	KEY idx_psim_camp_status (status, scheduled_at, expires_at),
	CONSTRAINT fk_psim_camp_tpl FOREIGN KEY (template_id) REFERENCES phishing_sim_templates (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS phishing_sim_targets (
	id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	campaign_id    BIGINT UNSIGNED NOT NULL,
	recipient_email VARCHAR(320) NOT NULL,
	user_id        BIGINT UNSIGNED NOT NULL DEFAULT 0,
	token          CHAR(64) CHARACTER SET ascii NOT NULL,
	message_id     VARCHAR(255) CHARACTER SET ascii NOT NULL DEFAULT '',
	delivered      TINYINT(1) NOT NULL DEFAULT 0,
	delivery_error VARCHAR(512) NOT NULL DEFAULT '',
	sent_at        BIGINT NOT NULL DEFAULT 0,
	clicked_at     BIGINT NOT NULL DEFAULT 0,
	submitted_at   BIGINT NOT NULL DEFAULT 0,
	reported_at    BIGINT NOT NULL DEFAULT 0,
	created_at     BIGINT NOT NULL,
	PRIMARY KEY (id),
	UNIQUE KEY uq_psim_target_token (token),
	KEY idx_psim_target_camp (campaign_id, id),
	KEY idx_psim_target_msgid (message_id, recipient_email(191)),
	CONSTRAINT fk_psim_target_camp FOREIGN KEY (campaign_id) REFERENCES phishing_sim_campaigns (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS phishing_sim_events (
	id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
	campaign_id BIGINT UNSIGNED NOT NULL,
	target_id   BIGINT UNSIGNED NOT NULL,
	event_type  VARCHAR(24) CHARACTER SET ascii NOT NULL,
	client_ip   VARCHAR(64) CHARACTER SET ascii NOT NULL DEFAULT '',
	user_agent  VARCHAR(255) NOT NULL DEFAULT '',
	detail      VARCHAR(255) NOT NULL DEFAULT '',
	created_at  BIGINT NOT NULL,
	PRIMARY KEY (id),
	KEY idx_psim_ev_camp (campaign_id, id),
	KEY idx_psim_ev_target (target_id, event_type),
	CONSTRAINT fk_psim_ev_camp FOREIGN KEY (campaign_id) REFERENCES phishing_sim_campaigns (id) ON DELETE CASCADE,
	CONSTRAINT fk_psim_ev_target FOREIGN KEY (target_id) REFERENCES phishing_sim_targets (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

INSERT IGNORE INTO phishing_sim_templates (
	id, name, mode, lang, sender_name, sender_email, subject,
	html_body, text_body, training_title, training_body, red_flags_json,
	is_builtin, scope_type, scope_id, created_by, created_at, updated_at
) VALUES
(
	1,
	'Shared Document Notification (EN)',
	'link_click',
	'en',
	'Document Share Service',
	'notifications@docs-review.example',
	'Action Required: Review Q4 Policy Update',
	'<p>Hello,</p><p>A confidential Q4 policy document has been shared with <strong>{{RECIPIENT}}</strong>. Please review and acknowledge receipt today.</p><p><a href="{{LINK}}">Open shared document</a></p><p>Thank you,<br>Operations Support</p>',
	'Hello,\n\nA confidential Q4 policy document has been shared with {{RECIPIENT}}. Please review and acknowledge receipt today:\n{{LINK}}\n\nThank you,\nOperations Support',
	'This was a simulated phishing exercise',
	'You clicked a link inside an authorized security awareness simulation. Real attackers use urgent document requests to lure clicks. Always inspect the sender address and hover over links before opening them. If something looks suspicious, click Report Phishing in Webmail.',
	'["External lookalike sender domain (docs-review.example)","Urgent call to action requiring same-day review","Generic greeting without naming your team or manager"]',
	1, 'global', 0, 'system', 1700000000, 1700000000
),
(
	2,
	'Paylaşılan Belge Bildirimi (TR)',
	'link_click',
	'tr',
	'Belge Paylaşım Servisi',
	'bildirim@dokuman-onay.example',
	'Acil: 4. Çeyrek Politika Güncellemesini İnceleyin',
	'<p>Merhaba,</p><p><strong>{{RECIPIENT}}</strong> adresi ile gizli bir politika belgesi paylaşıldı. Lütfen bugün inceleyip onaylayın.</p><p><a href="{{LINK}}">Paylaşılan belgeyi aç</a></p><p>Teşekkürler,<br>Operasyon Destek</p>',
	'Merhaba,\n\n{{RECIPIENT}} adresi ile gizli bir politika belgesi paylaşıldı. Lütfen bugün inceleyip onaylayın:\n{{LINK}}\n\nTeşekkürler,\nOperasyon Destek',
	'Bu bir oltalama (phishing) simülasyonuydu',
	'Yetkili bir güvenlik farkındalık tatbikatındaki bağlantıya tıkladınız. Gerçek saldırganlar acil belge onayları ile kullanıcıları kandırmaya çalışır. Bağlantılara tıklamadan önce gönderen adresini ve hedef URL adresini mutlaka kontrol edin. Şüpheli iletileri Webmail içindeki Oltalama bildir düğmesiyle raporlayın.',
	'["Kurum dışı benzer gönderen alan adı (dokuman-onay.example)","Aynı gün işlem talep eden aciliyet dili","İsim veya ekip bilgisi içermeyen genel hitap"]',
	1, 'global', 0, 'system', 1700000000, 1700000000
),
(
	3,
	'Password Expiration Notice (EN)',
	'credential_harvest',
	'en',
	'IT Helpdesk Security',
	'helpdesk@account-verify.example',
	'Your mailbox password expires in 2 hours',
	'<p>Dear user,</p><p>The password for <strong>{{RECIPIENT}}</strong> is scheduled to expire in 2 hours. Keep your current password by confirming your session below.</p><p><a href="{{LINK}}">Keep current password</a></p><p>IT Helpdesk</p>',
	'Dear user,\n\nThe password for {{RECIPIENT}} is scheduled to expire in 2 hours. Confirm your session to keep it active:\n{{LINK}}\n\nIT Helpdesk',
	'Awareness Check: Simulated Credential Prompt',
	'You interacted with an authorized phishing simulation login page. No password or form data was read, logged, or stored by this server. Always verify password prompts directly from your official mail portal rather than email links, and report suspicious messages with Report Phishing.',
	'["Unfamiliar sender domain (account-verify.example)","Short countdown creating panic (expires in 2 hours)","Direct link asking you to re-enter your existing password"]',
	1, 'global', 0, 'system', 1700000000, 1700000000
),
(
	4,
	'Parola Süresi Dolum Bildirimi (TR)',
	'credential_harvest',
	'tr',
	'BT Destek Güvenlik',
	'destek@hesap-dogrulama.example',
	'Posta kutusu parolanızın süresi 2 saat içinde doluyor',
	'<p>Değerli kullanıcı,</p><p><strong>{{RECIPIENT}}</strong> hesabına ait parolanın süresi 2 saat içinde dolacaktır. Mevcut parolanızı korumak için oturumunuzu doğrulayın.</p><p><a href="{{LINK}}">Mevcut parolamı koru</a></p><p>BT Destek Ekibi</p>',
	'Değerli kullanıcı,\n\n{{RECIPIENT}} hesabına ait parolanın süresi 2 saat içinde dolacaktır. Mevcut parolanızı korumak için oturumunuzu doğrulayın:\n{{LINK}}\n\nBT Destek Ekibi',
	'Farkındalık Kontrolü: Simüle Giriş Ekranı',
	'Yetkili bir oltalama simülasyonunun giriş ekranını gönderdiniz. Girdiğiniz hiçbir parola veya form verisi okunmadı, günlüğe yazılmadı ve saklanmadı. Parola yenileme işlemlerini e-posta bağlantıları yerine doğrudan resmi Webmail adresinden yapın ve şüpheli iletileri Oltalama bildir düğmesiyle raporlayın.',
	'["Tanınmayan harici gönderen alan adı (hesap-dogrulama.example)","Panik oluşturan kısa süre baskısı (2 saat)","E-posta bağlantısı üzerinden mevcut parola istemi"]',
	1, 'global', 0, 'system', 1700000000, 1700000000
);
