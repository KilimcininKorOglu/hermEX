INSERT IGNORE INTO roles (name, description) VALUES
	('Discovery Management', 'Manage litigation holds and perform eDiscovery held-item searches and exports'),
	('Compliance Admin', 'Manage DLP, transport rules, compliance journaling, moderation, and litigation holds'),
	('Audit Reader', 'Read and export audit trail events and verify the audit hash chain'),
	('Queue Operator', 'Inspect, retry, and remove items in the outbound mail and background task queues'),
	('Quarantine Operator', 'Inspect and release antivirus quarantine, review user junk quarantine, and view spam history'),
	('Backup Operator', 'Manage backup targets, backup policies, execute backups, and verify backup runs');

INSERT IGNORE INTO role_permissions (role_id, permission, params)
SELECT id, 'DiscoveryManagement', '' FROM roles WHERE name = 'Discovery Management';

INSERT IGNORE INTO role_permissions (role_id, permission, params)
SELECT id, 'ComplianceAdmin', '' FROM roles WHERE name = 'Compliance Admin';

INSERT IGNORE INTO role_permissions (role_id, permission, params)
SELECT id, 'AuditReader', '' FROM roles WHERE name = 'Audit Reader';

INSERT IGNORE INTO role_permissions (role_id, permission, params)
SELECT id, 'QueueOperator', '' FROM roles WHERE name = 'Queue Operator';

INSERT IGNORE INTO role_permissions (role_id, permission, params)
SELECT id, 'QuarantineOperator', '' FROM roles WHERE name = 'Quarantine Operator';

INSERT IGNORE INTO role_permissions (role_id, permission, params)
SELECT id, 'BackupOperator', '' FROM roles WHERE name = 'Backup Operator';
