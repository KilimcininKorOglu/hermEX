-- 0180_cleanup_webmail2_targets.sql
-- Remove legacy webmail2 health target duplicate left after renaming webmail2 to webmail.

UPDATE IGNORE health_targets
   SET name = 'webmail'
 WHERE name = 'webmail2';

DELETE FROM health_targets
 WHERE name = 'webmail2';

UPDATE status_components
   SET targets_csv = 'webmail'
 WHERE slug = 'webmail'
   AND targets_csv = 'webmail,webmail2';
